//! Real generic cloud-drive transfer for bounded synthetic canary work.
//!
//! Replaces the deterministic mock with a live transfer through
//! `CloudDriveAdapter`: each content object is derived deterministically from
//! the frozen spec digest, uploaded as sequential multipart, completed,
//! and verified at the frozen verification level. The report keeps the
//! exact shape the mock produced (content objects, plan roots,
//! verification) so the control-plane acceptance pipeline is unchanged,
//! but every digest and identity is real provider evidence.
//!
//! Content derivation rule (restore side must reproduce it):
//!   `seed = sha256(spec_digest_hex || u64be(index))`
//!   `content = repeat(seed)` padded to the object byte length
//!   `content digest = sha256(content)`
//!
//! This is the shadow-mode canary data plane: bounded synthetic objects,
//! refuse-on-conflict keys, and conservative capabilities frozen by the
//! 2026-08-09 live canary.

use std::{
    collections::BTreeMap,
    fs,
    io::{Cursor, Write as _},
    os::unix::fs::OpenOptionsExt as _,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, Result, bail};
use carrack_agent::sync_parent_dir_strict;
use carrack_backup_contract::{MAXIMUM_CANARY_BYTES, MAXIMUM_CANARY_OBJECTS};
use carrack_cloud_drive::{
    AdapterError, CloudDriveAdapter, CloudDriveDriverRegistry, ContentObjectKind, FailureClass,
    PartBody, PlannedPart, UploadPlan, VerificationLevel,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

/// Frozen by the live canary: 20 MiB parts, 1 GiB objects, exact range
/// reads supported, multipart resume/listing/idempotency unsupported.
const PART_BYTES: u64 = 20 * 1024 * 1024;
/// Shadow-mode objects are synthetic and bounded; stream when real data
/// requires it.
const MAXIMUM_MEMORY_OBJECT_BYTES: u64 = 64 * 1024 * 1024;
const READBACK_CHUNK_BYTES: u64 = 4 * 1024 * 1024;

/// Deterministic 32-byte seed for one content object.
pub(crate) fn object_seed(spec_digest_hex: &str, index: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(spec_digest_hex.as_bytes());
    hasher.update(index.to_be_bytes());
    hasher.finalize().into()
}

/// Deterministic content for one object: the seed repeated to the object
/// byte length.
pub(crate) fn object_content(spec_digest_hex: &str, index: u64, bytes: u64) -> Vec<u8> {
    let seed = object_seed(spec_digest_hex, index);
    (0..bytes)
        .map(|position| {
            let slot = position % seed.len() as u64;
            seed[usize::try_from(slot).expect("seed slot fits a usize")]
        })
        .collect()
}

fn planned_parts(bytes: u64) -> Vec<PlannedPart> {
    let mut parts = Vec::new();
    let mut offset = 0u64;
    let mut number = 1u32;
    while offset < bytes {
        let length = (bytes - offset).min(PART_BYTES);
        parts.push(PlannedPart {
            number,
            offset,
            length,
        });
        offset += length;
        number += 1;
    }
    parts
}

pub(crate) fn parse_spec(spec: &Value) -> Result<SpecView<'_>> {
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
    let generation = spec
        .get("destination_generation")
        .and_then(Value::as_str)
        .context("backup spec omitted destination_generation")?;
    if expected_objects == 0 || expected_bytes < expected_objects {
        bail!("backup spec expectations must be positive");
    }
    if expected_objects > MAXIMUM_CANARY_OBJECTS || expected_bytes > MAXIMUM_CANARY_BYTES {
        bail!("backup spec exceeds the canary object or byte bound");
    }
    let base = expected_bytes / expected_objects;
    let remainder = expected_bytes % expected_objects;
    if base
        .checked_add(remainder)
        .is_none_or(|largest| largest > MAXIMUM_MEMORY_OBJECT_BYTES)
    {
        bail!("shadow transfer object exceeds the memory budget; stream instead");
    }
    Ok(SpecView {
        expected_objects,
        destination,
        generation,
        base,
        remainder,
    })
}

pub(crate) struct SpecView<'a> {
    pub(crate) expected_objects: u64,
    pub(crate) destination: &'a str,
    pub(crate) generation: &'a str,
    pub(crate) base: u64,
    pub(crate) remainder: u64,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CanaryTransferCheckpoint {
    spec_digest_hex: String,
    #[serde(default)]
    revision: u64,
    #[serde(default)]
    network_bytes_spent: u64,
    completed_objects: BTreeMap<u64, Value>,
}

fn checkpoint_lock_path(path: &Path) -> Result<std::path::PathBuf> {
    let parent = path
        .parent()
        .context("canary checkpoint path has no parent")?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .context("canary checkpoint path has no filename")?;
    Ok(parent.join(format!(".{name}.lock")))
}

fn acquire_checkpoint_lock(path: &Path) -> Result<fs::File> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let lock_path = checkpoint_lock_path(path)?;
    let lock_file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)?;
    lock_file.lock()?;
    Ok(lock_file)
}

/// H1, H7 & I6: Typed coordination dispositions returned when a runner holding
/// the external attempt lock observes that another runner already selected a
/// durable terminal outcome or superseded this exact lease.
#[derive(Debug, thiserror::Error)]
pub(crate) enum AttemptCoordinationError {
    #[error("canary attempt already completed with persisted result at {0}")]
    AlreadyCompleted(PathBuf),
    #[error("canary attempt already timed out on persisted runtime budget")]
    AlreadyTimedOut,
    #[error("canary attempt already recorded durable terminal failure ({0})")]
    AlreadyFailed(String),
    #[error("canary attempt lease was retired or superseded")]
    AttemptSuperseded,
}

/// I6: Outcome of a guarded transfer returning the held external execution lock
/// so the caller commits one durable terminal outcome with zero lock gap.
pub(crate) struct TransferExecutionOutcome {
    pub(crate) result: Result<Value>,
    pub(crate) held_lock: Option<Arc<fs::File>>,
}

pub(crate) fn read_persisted_runtime_timeout(
    attempt_root: &Path,
    expected_task_id: &str,
    expected_attempt: u64,
) -> bool {
    let Ok(bytes) = fs::read(attempt_root.join("runtime-budget.json")) else {
        return false;
    };
    let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
        return false;
    };
    value.get("task_id").and_then(Value::as_str) == Some(expected_task_id)
        && value.get("attempt").and_then(Value::as_u64) == Some(expected_attempt)
        && value.get("timed_out").and_then(Value::as_bool) == Some(true)
}

pub(crate) fn read_persisted_terminal_failure(
    attempt_root: &Path,
    expected_task_id: &str,
    expected_attempt: u64,
) -> Option<String> {
    let bytes = fs::read(attempt_root.join("terminal-failure.json")).ok()?;
    let value = serde_json::from_slice::<Value>(&bytes).ok()?;
    if value.get("task_id").and_then(Value::as_str) != Some(expected_task_id)
        || value.get("attempt").and_then(Value::as_u64) != Some(expected_attempt)
    {
        return None;
    }
    value
        .get("failure_class")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

#[derive(Clone)]
struct OwnedAttemptGuard {
    attempt_root: PathBuf,
    lease_path: PathBuf,
    expected_task_id: String,
    expected_attempt: u64,
    expected_lease_token: String,
    result_path: PathBuf,
}

impl OwnedAttemptGuard {
    fn from_ref(guard: AttemptExecutionGuard<'_>) -> Self {
        Self {
            attempt_root: guard.attempt_root.to_path_buf(),
            lease_path: guard.lease_path.to_path_buf(),
            expected_task_id: guard.expected_task_id.to_owned(),
            expected_attempt: guard.expected_attempt,
            expected_lease_token: guard.expected_lease_token.to_owned(),
            result_path: guard.result_path.to_path_buf(),
        }
    }

    fn verify_active(&self) -> Result<()> {
        verify_attempt_still_active_fields(
            &self.attempt_root,
            &self.lease_path,
            &self.expected_task_id,
            self.expected_attempt,
            &self.expected_lease_token,
            &self.result_path,
        )
    }
}

/// J6: Shared execution-lock ownership held OUTSIDE the cancellable transfer
/// future so dropping the transfer future on runtime timeout never releases
/// `.canary-attempt.lock` before timeout selection commits, and any in-flight
/// blocking checkpoint job drains cleanly while the lock remains held.
#[derive(Default)]
pub(crate) struct AttemptLockHolder {
    lock: Mutex<Option<Arc<fs::File>>>,
    active_blocking_jobs: AtomicUsize,
    blocking_idle: tokio::sync::Notify,
}

impl AttemptLockHolder {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(crate) fn install(&self, lock: Arc<fs::File>) {
        *self.lock.lock().unwrap_or_else(PoisonError::into_inner) = Some(lock);
    }

    pub(crate) fn begin_blocking_job(self: &Arc<Self>) -> BlockingJobGuard {
        self.active_blocking_jobs.fetch_add(1, Ordering::SeqCst);
        BlockingJobGuard {
            holder: Arc::clone(self),
        }
    }

    pub(crate) async fn drain_and_take(&self) -> Option<Arc<fs::File>> {
        loop {
            let notified = self.blocking_idle.notified();
            if self.active_blocking_jobs.load(Ordering::SeqCst) == 0 {
                break;
            }
            notified.await;
        }
        self.lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }
}

pub(crate) struct BlockingJobGuard {
    holder: Arc<AttemptLockHolder>,
}

impl Drop for BlockingJobGuard {
    fn drop(&mut self) {
        if self
            .holder
            .active_blocking_jobs
            .fetch_sub(1, Ordering::SeqCst)
            == 1
        {
            self.holder.blocking_idle.notify_waiters();
        }
    }
}

/// G6, H7 & J6: External attempt coordination paths bound to the exact
/// `(task_id, attempt, lease_token)` outside the removable attempt directory so
/// initialization, transfer, result commit, timeout commit, and terminal
/// cleanup serialize on one lock and never mistake a successor lease for this attempt.
#[derive(Clone, Copy)]
pub(crate) struct AttemptExecutionGuard<'a> {
    pub(crate) lock_path: &'a Path,
    pub(crate) attempt_root: &'a Path,
    pub(crate) lease_path: &'a Path,
    pub(crate) expected_task_id: &'a str,
    pub(crate) expected_attempt: u64,
    pub(crate) expected_lease_token: &'a str,
    pub(crate) result_path: &'a Path,
    pub(crate) lock_holder: Option<&'a Arc<AttemptLockHolder>>,
}

/// H7: Verify that `active-lease.json` exists and matches the exact
/// `(task_id, attempt, lease_token)` identity.
pub(crate) fn active_lease_matches_exact(
    lease_path: &Path,
    expected_task_id: &str,
    expected_attempt: u64,
    expected_lease_token: &str,
) -> bool {
    let Ok(bytes) = fs::read(lease_path) else {
        return false;
    };
    let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
        return false;
    };
    value.get("task_id").and_then(Value::as_str) == Some(expected_task_id)
        && value.get("attempt").and_then(Value::as_u64) == Some(expected_attempt)
        && value.get("lease_token").and_then(Value::as_str) == Some(expected_lease_token)
}

/// G6: Blocking exclusive acquisition of the external canary attempt lock
/// outside the removable attempt directory (used by result commit and terminal
/// cleanup so they never race an active or waiting transfer runner).
pub(crate) fn acquire_external_attempt_lock_blocking(lock_path: &Path) -> Result<fs::File> {
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let lock_file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(lock_path)?;
    lock_file.lock()?;
    Ok(lock_file)
}

fn try_acquire_lock_file(lock_path: &Path) -> Result<Option<fs::File>> {
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let lock_file = fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(lock_path)?;
    match lock_file.try_lock() {
        Ok(()) => Ok(Some(lock_file)),
        Err(fs::TryLockError::WouldBlock) => Ok(None),
        Err(fs::TryLockError::Error(err)) => Err(err.into()),
    }
}

fn fallback_transfer_lock_path(checkpoint_path: &Path) -> Result<std::path::PathBuf> {
    let parent = checkpoint_path
        .parent()
        .context("canary checkpoint path has no parent")?;
    let name = checkpoint_path
        .file_name()
        .and_then(|s| s.to_str())
        .context("canary checkpoint path has no filename")?;
    Ok(parent.join(format!(".{name}.transfer.lock")))
}

/// F8, G6 & J6: Serialize all provider preflight, upload, and readback I/O for a
/// checkpointed attempt on an exclusive lock (external to the removable attempt
/// directory when `AttemptExecutionGuard` is supplied) while respecting deadlines.
/// Installs the acquired `Arc<fs::File>` into `lock_holder` INSIDE the blocking
/// job immediately upon `try_lock()` success so cancelling the future at any
/// point can never drop an acquired lock before the timeout path consumes it.
async fn acquire_transfer_execution_lock_bounded(
    lock_path: std::path::PathBuf,
    deadlines: Option<&CanaryTransferDeadlines>,
    lock_holder: Option<Arc<AttemptLockHolder>>,
) -> Result<Arc<fs::File>> {
    loop {
        if let Some(guard) = deadlines {
            guard.check()?;
        }
        let owned_path = lock_path.clone();
        let holder_for_job = lock_holder.clone();
        let job_guard = lock_holder
            .as_ref()
            .map(AttemptLockHolder::begin_blocking_job);
        match tokio::task::spawn_blocking(move || -> Result<Option<Arc<fs::File>>> {
            let _job_guard = job_guard;
            if let Some(file) = try_acquire_lock_file(&owned_path)? {
                let arc = Arc::new(file);
                if let Some(holder) = holder_for_job.as_ref() {
                    holder.install(Arc::clone(&arc));
                }
                return Ok(Some(arc));
            }
            Ok(None)
        })
        .await
        .context("canary transfer lock task cancelled")??
        {
            Some(file) => return Ok(file),
            None => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
        }
    }
}

fn verify_attempt_still_active_fields(
    attempt_root: &Path,
    lease_path: &Path,
    expected_task_id: &str,
    expected_attempt: u64,
    expected_lease_token: &str,
    result_path: &Path,
) -> Result<()> {
    if !attempt_root.is_dir()
        || !active_lease_matches_exact(
            lease_path,
            expected_task_id,
            expected_attempt,
            expected_lease_token,
        )
    {
        return Err(AttemptCoordinationError::AttemptSuperseded.into());
    }
    if result_path.exists() {
        return Err(AttemptCoordinationError::AlreadyCompleted(result_path.to_path_buf()).into());
    }
    if read_persisted_runtime_timeout(attempt_root, expected_task_id, expected_attempt) {
        return Err(AttemptCoordinationError::AlreadyTimedOut.into());
    }
    if let Some(class) =
        read_persisted_terminal_failure(attempt_root, expected_task_id, expected_attempt)
    {
        return Err(AttemptCoordinationError::AlreadyFailed(class).into());
    }
    Ok(())
}

fn verify_attempt_still_active_under_lock(guard: AttemptExecutionGuard<'_>) -> Result<()> {
    verify_attempt_still_active_fields(
        guard.attempt_root,
        guard.lease_path,
        guard.expected_task_id,
        guard.expected_attempt,
        guard.expected_lease_token,
        guard.result_path,
    )
}

fn load_checkpoint_locked(path: &Path, spec_digest_hex: &str) -> Result<CanaryTransferCheckpoint> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(CanaryTransferCheckpoint {
                spec_digest_hex: spec_digest_hex.to_owned(),
                revision: 0,
                network_bytes_spent: 0,
                completed_objects: BTreeMap::new(),
            });
        }
        Err(err) => {
            return Err(err)
                .with_context(|| format!("failed to read canary checkpoint {}", path.display()));
        }
    };
    let parsed: CanaryTransferCheckpoint = serde_json::from_slice(&bytes)
        .with_context(|| format!("canary checkpoint {} is corrupt", path.display()))?;
    if parsed.spec_digest_hex != spec_digest_hex {
        bail!(
            "canary checkpoint {} spec digest mismatch (expected {spec_digest_hex})",
            path.display()
        );
    }
    Ok(parsed)
}

fn load_checkpoint(path: &Path, spec_digest_hex: &str) -> Result<CanaryTransferCheckpoint> {
    let _lock = acquire_checkpoint_lock(path)?;
    load_checkpoint_locked(path, spec_digest_hex)
}

/// R3-4: Verify that any existing `progress.json` checkpoint is parseable and
/// bound to the leased spec digest without deleting or resetting its byte ledger.
pub(crate) fn verify_checkpoint_binding(path: &Path, spec_digest_hex: &str) -> Result<()> {
    load_checkpoint(path, spec_digest_hex).map(|_| ())
}

/// Monotonic lease and runtime safety cutoffs rechecked before starting each
/// canary object so an expired deadline never begins another provider call.
#[derive(Clone)]
pub(crate) struct CanaryTransferDeadlines {
    pub(crate) lease_hard_stop_rx: tokio::sync::watch::Receiver<tokio::time::Instant>,
    pub(crate) runtime_hard_stop: tokio::time::Instant,
}

/// Typed deadline-expiry error so callers can map pre-object deadline checks
/// directly onto the exact lease-interrupted vs runtime-limit-exceeded path.
#[derive(Clone, Copy, Debug, thiserror::Error)]
pub(crate) enum TransferWatchdogExpired {
    #[error("backup canary monotonic runtime_limit_ms exceeded before next object")]
    RuntimeLimitExceeded,
    #[error("backup canary lease monotonic hard stop reached before next object")]
    LeaseHardStopReached,
}

impl CanaryTransferDeadlines {
    fn check(&self) -> std::result::Result<(), TransferWatchdogExpired> {
        let now = tokio::time::Instant::now();
        if now >= self.runtime_hard_stop {
            return Err(TransferWatchdogExpired::RuntimeLimitExceeded);
        }
        if now >= *self.lease_hard_stop_rx.borrow() {
            return Err(TransferWatchdogExpired::LeaseHardStopReached);
        }
        Ok(())
    }
}

/// Returns whether a transfer failure is a retryable transient provider error
/// that should preserve the active attempt and checkpoint for resume within the
/// remaining lease and runtime budget.
pub(crate) fn is_retryable_transfer_error(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<AdapterError>(),
            Some(
                AdapterError::Rejected(
                    FailureClass::ProviderUnavailable
                        | FailureClass::ProviderRateLimited
                        | FailureClass::MultipartSessionLost
                        | FailureClass::RemoteReadbackFailed
                ) | AdapterError::Ambiguous(
                    FailureClass::ProviderUnavailable
                        | FailureClass::ProviderRateLimited
                        | FailureClass::MultipartSessionLost
                        | FailureClass::RemoteReadbackFailed
                )
            )
        )
    })
}

fn write_checkpoint_locked(path: &Path, checkpoint: &CanaryTransferCheckpoint) -> Result<()> {
    let parent = path
        .parent()
        .context("canary checkpoint path has no parent")?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("progress.json");
    let tmp = parent.join(format!(".{name}.{}.tmp", uuid::Uuid::new_v4().simple()));
    let write_res = (|| -> Result<()> {
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)?;
        serde_json::to_writer(&mut file, checkpoint)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        sync_parent_dir_strict(path).with_context(|| {
            format!(
                "failed to sync checkpoint parent dir for {}",
                path.display()
            )
        })?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
}

/// R2-11: Perform one exclusive locked read-modify-write debit against the
/// persisted checkpoint total so two concurrent resumes can never spend the
/// same network byte budget twice, and fail closed if an existing checkpoint
/// cannot be recovered.
fn debit_checkpoint_locked(
    path: &Path,
    spec_digest_hex: &str,
    local: &CanaryTransferCheckpoint,
    planned_bytes: u64,
    limit_bytes: Option<u64>,
) -> Result<CanaryTransferCheckpoint> {
    let _lock = acquire_checkpoint_lock(path)?;
    let mut disk = load_checkpoint_locked(path, spec_digest_hex)?;
    let base_spent = disk.network_bytes_spent.max(local.network_bytes_spent);
    let next_spent = base_spent
        .checked_add(planned_bytes)
        .ok_or(AdapterError::Rejected(FailureClass::ResourceBudgetExceeded))?;
    if let Some(limit) = limit_bytes
        && next_spent > limit
    {
        return Err(AdapterError::Rejected(FailureClass::ResourceBudgetExceeded).into());
    }
    disk.network_bytes_spent = next_spent;
    disk.revision = disk.revision.max(local.revision).saturating_add(1);
    for (idx, val) in &local.completed_objects {
        disk.completed_objects
            .entry(*idx)
            .or_insert_with(|| val.clone());
    }
    write_checkpoint_locked(path, &disk)?;
    Ok(disk)
}

fn record_completed_object_locked(
    path: &Path,
    spec_digest_hex: &str,
    local: &CanaryTransferCheckpoint,
    index: u64,
    object: &Value,
) -> Result<CanaryTransferCheckpoint> {
    let _lock = acquire_checkpoint_lock(path)?;
    let mut disk = load_checkpoint_locked(path, spec_digest_hex)?;
    disk.network_bytes_spent = disk.network_bytes_spent.max(local.network_bytes_spent);
    disk.revision = disk.revision.max(local.revision).saturating_add(1);
    for (idx, val) in &local.completed_objects {
        disk.completed_objects
            .entry(*idx)
            .or_insert_with(|| val.clone());
    }
    disk.completed_objects.insert(index, object.clone());
    write_checkpoint_locked(path, &disk)?;
    Ok(disk)
}

#[cfg(test)]
fn save_checkpoint_atomic(path: &Path, checkpoint: &CanaryTransferCheckpoint) -> Result<()> {
    let _lock = acquire_checkpoint_lock(path)?;
    let mut disk = load_checkpoint_locked(path, &checkpoint.spec_digest_hex)?;
    if disk.revision > checkpoint.revision
        || (disk.revision == checkpoint.revision
            && (disk.network_bytes_spent > checkpoint.network_bytes_spent
                || disk.completed_objects.len() > checkpoint.completed_objects.len()))
    {
        return Ok(());
    }
    disk.revision = checkpoint.revision;
    disk.network_bytes_spent = disk.network_bytes_spent.max(checkpoint.network_bytes_spent);
    for (idx, val) in &checkpoint.completed_objects {
        disk.completed_objects.insert(*idx, val.clone());
    }
    write_checkpoint_locked(path, &disk)
}

/// Executes the real cloud-drive transfer for one frozen publish spec without
/// a local checkpoint file (still adopting verified exact existing objects).
struct CachedPreflightEntry {
    plan: UploadPlan,
    existing: Option<carrack_cloud_drive::RemoteObject>,
    cost_bytes: u64,
}

struct NetworkBudgetState<'a> {
    checkpoint: &'a mut CanaryTransferCheckpoint,
    checkpoint_path: Option<&'a Path>,
    limit_bytes: Option<u64>,
    preflight_cache: &'a mut Option<BTreeMap<u64, CachedPreflightEntry>>,
    transfer_lock: Option<Arc<fs::File>>,
    owned_guard: Option<OwnedAttemptGuard>,
    lock_holder: Option<Arc<AttemptLockHolder>>,
}

impl NetworkBudgetState<'_> {
    fn ensure_remaining_at_least(&self, required_bytes: u64) -> Result<()> {
        if let Some(limit) = self.limit_bytes {
            let needed = self
                .checkpoint
                .network_bytes_spent
                .checked_add(required_bytes)
                .ok_or(AdapterError::Rejected(FailureClass::ResourceBudgetExceeded))?;
            if needed > limit {
                return Err(AdapterError::Rejected(FailureClass::ResourceBudgetExceeded).into());
            }
        }
        Ok(())
    }

    async fn reserve_bytes(&mut self, planned_bytes: u64) -> Result<()> {
        if planned_bytes == 0 {
            return Ok(());
        }
        if let Some(path) = self.checkpoint_path {
            let owned_path = path.to_path_buf();
            let owned_digest = self.checkpoint.spec_digest_hex.clone();
            let local_snapshot = self.checkpoint.clone();
            let limit = self.limit_bytes;
            let held_lock = self.transfer_lock.clone();
            let guard_check = self.owned_guard.clone();
            let job_guard = self
                .lock_holder
                .as_ref()
                .map(AttemptLockHolder::begin_blocking_job);
            let committed = tokio::task::spawn_blocking(move || {
                let _job_guard = job_guard;
                let _keep_lock = held_lock;
                if let Some(guard) = guard_check.as_ref() {
                    guard.verify_active()?;
                }
                debit_checkpoint_locked(
                    &owned_path,
                    &owned_digest,
                    &local_snapshot,
                    planned_bytes,
                    limit,
                )
            })
            .await
            .context("canary checkpoint debit task cancelled")??;
            *self.checkpoint = committed;
            return Ok(());
        }
        let next_total = self
            .checkpoint
            .network_bytes_spent
            .checked_add(planned_bytes)
            .ok_or(AdapterError::Rejected(FailureClass::ResourceBudgetExceeded))?;
        if let Some(limit) = self.limit_bytes
            && next_total > limit
        {
            return Err(AdapterError::Rejected(FailureClass::ResourceBudgetExceeded).into());
        }
        self.checkpoint.network_bytes_spent = next_total;
        self.checkpoint.revision = self.checkpoint.revision.saturating_add(1);
        Ok(())
    }
}

fn valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn valid_checkpoint_object_entry(entry: &Value, plan: &UploadPlan, content_digest: &str) -> bool {
    let Some(obj) = entry.as_object() else {
        return false;
    };
    let expected_parts = u64::try_from(plan.parts.len()).unwrap_or(1);
    let remote_upload_id_ok = match obj.get("remote_upload_id") {
        Some(Value::Null) => true,
        Some(Value::String(s)) => (1..=256).contains(&s.len()),
        _ => false,
    };
    obj.get("storage_kind").and_then(Value::as_str) == Some("standalone")
        && obj.get("content_object_digest_hex").and_then(Value::as_str) == Some(content_digest)
        && obj.get("object_bytes").and_then(Value::as_u64) == Some(plan.bytes)
        && obj.get("remote_key").and_then(Value::as_str) == Some(plan.remote_key.as_str())
        && obj
            .get("remote_object_id")
            .and_then(Value::as_str)
            .is_some_and(|id| (1..=256).contains(&id.len()))
        && remote_upload_id_ok
        && obj.get("part_size_bytes").and_then(Value::as_u64) == Some(PART_BYTES)
        && obj.get("parts_uploaded").and_then(Value::as_u64) == Some(expected_parts)
        && obj
            .get("ordered_part_receipts_digest_hex")
            .and_then(Value::as_str)
            .is_some_and(valid_sha256_hex)
}

#[cfg(test)]
pub(crate) async fn run_cloud_drive_transfer(
    spec: &Value,
    spec_digest_hex: &str,
    drivers: &CloudDriveDriverRegistry,
) -> Result<Value> {
    run_cloud_drive_transfer_resumable(spec, spec_digest_hex, drivers, None, None, None, None).await
}

/// Executes the real cloud-drive transfer for one frozen publish spec with
/// serialized per-attempt checkpoint persistence, durable per-attempt network
/// byte budgeting, pre-I/O watchdog deadline checks, and verified adoption of
/// exact existing objects.
#[cfg(test)]
pub(crate) async fn run_cloud_drive_transfer_resumable(
    spec: &Value,
    spec_digest_hex: &str,
    drivers: &CloudDriveDriverRegistry,
    checkpoint_path: Option<&Path>,
    attempt_guard: Option<AttemptExecutionGuard<'_>>,
    deadlines: Option<CanaryTransferDeadlines>,
    network_bytes_limit: Option<u64>,
) -> Result<Value> {
    run_cloud_drive_transfer_resumable_holding_lock(
        spec,
        spec_digest_hex,
        drivers,
        checkpoint_path,
        attempt_guard,
        deadlines,
        network_bytes_limit,
    )
    .await
    .result
}

pub(crate) async fn run_cloud_drive_transfer_resumable_holding_lock(
    spec: &Value,
    spec_digest_hex: &str,
    drivers: &CloudDriveDriverRegistry,
    checkpoint_path: Option<&Path>,
    attempt_guard: Option<AttemptExecutionGuard<'_>>,
    deadlines: Option<CanaryTransferDeadlines>,
    network_bytes_limit: Option<u64>,
) -> TransferExecutionOutcome {
    let open_res = (|| -> Result<_> {
        let view = parse_spec(spec)?;
        let configured = drivers.resolve_destination(view.destination, view.generation)?;
        if let Some(adapter_kind) = spec.get("adapter_kind").and_then(Value::as_str)
            && adapter_kind != configured.endpoint().driver.driver_kind
        {
            bail!("backup spec adapter kind disagrees with configured cloud-drive driver");
        }
        let adapter_version = spec
            .get("adapter_version")
            .and_then(Value::as_str)
            .context("backup spec omitted adapter_version")?;
        if adapter_version != configured.endpoint().driver.driver_version {
            bail!("backup spec adapter version disagrees with configured cloud-drive driver");
        }
        Ok(configured.open()?)
    })();
    let adapter = match open_res {
        Ok(adapter) => adapter,
        Err(err) => {
            return TransferExecutionOutcome {
                result: Err(err),
                held_lock: None,
            };
        }
    };
    run_transfer_with_adapter_holding_lock(
        adapter.as_ref(),
        spec,
        spec_digest_hex,
        checkpoint_path,
        attempt_guard,
        deadlines.as_ref(),
        network_bytes_limit,
    )
    .await
}

#[cfg(test)]
pub(crate) async fn run_transfer_with_adapter(
    adapter: &dyn CloudDriveAdapter,
    spec: &Value,
    spec_digest_hex: &str,
    checkpoint_path: Option<&Path>,
    deadlines: Option<&CanaryTransferDeadlines>,
    network_bytes_limit: Option<u64>,
) -> Result<Value> {
    run_transfer_with_adapter_guarded(
        adapter,
        spec,
        spec_digest_hex,
        checkpoint_path,
        None,
        deadlines,
        network_bytes_limit,
    )
    .await
}

#[cfg(test)]
pub(crate) async fn run_transfer_with_adapter_guarded(
    adapter: &dyn CloudDriveAdapter,
    spec: &Value,
    spec_digest_hex: &str,
    checkpoint_path: Option<&Path>,
    attempt_guard: Option<AttemptExecutionGuard<'_>>,
    deadlines: Option<&CanaryTransferDeadlines>,
    network_bytes_limit: Option<u64>,
) -> Result<Value> {
    run_transfer_with_adapter_holding_lock(
        adapter,
        spec,
        spec_digest_hex,
        checkpoint_path,
        attempt_guard,
        deadlines,
        network_bytes_limit,
    )
    .await
    .result
}

#[expect(
    clippy::too_many_lines,
    reason = "transfer execution lock, post-lock attempt recheck, checkpoint restore, and manifest verification stay cohesive"
)]
async fn run_transfer_with_adapter_holding_lock(
    adapter: &dyn CloudDriveAdapter,
    spec: &Value,
    spec_digest_hex: &str,
    checkpoint_path: Option<&Path>,
    attempt_guard: Option<AttemptExecutionGuard<'_>>,
    deadlines: Option<&CanaryTransferDeadlines>,
    network_bytes_limit: Option<u64>,
) -> TransferExecutionOutcome {
    let (view, verification) = match (
        parse_spec(spec),
        spec.get("verification_level")
            .cloned()
            .context("backup spec omitted verification_level")
            .and_then(|val| serde_json::from_value::<VerificationLevel>(val).map_err(Into::into)),
    ) {
        (Ok(v), Ok(ver)) => (v, ver),
        (Err(e), _) | (_, Err(e)) => {
            return TransferExecutionOutcome {
                result: Err(e),
                held_lock: None,
            };
        }
    };
    let lock_holder = attempt_guard.and_then(|g| g.lock_holder.cloned());
    let transfer_lock: Option<Arc<fs::File>> = if let Some(guard) = attempt_guard {
        let lock = match acquire_transfer_execution_lock_bounded(
            guard.lock_path.to_path_buf(),
            deadlines,
            lock_holder.clone(),
        )
        .await
        {
            Ok(lock) => lock,
            Err(err) => {
                return TransferExecutionOutcome {
                    result: Err(err),
                    held_lock: None,
                };
            }
        };
        if let Err(err) = verify_attempt_still_active_under_lock(guard) {
            return TransferExecutionOutcome {
                result: Err(err),
                held_lock: Some(lock),
            };
        }
        Some(lock)
    } else if let Some(path) = checkpoint_path {
        let lock_path = match fallback_transfer_lock_path(path) {
            Ok(p) => p,
            Err(err) => {
                return TransferExecutionOutcome {
                    result: Err(err),
                    held_lock: None,
                };
            }
        };
        match acquire_transfer_execution_lock_bounded(lock_path, deadlines, None).await {
            Ok(lock) => Some(lock),
            Err(err) => {
                return TransferExecutionOutcome {
                    result: Err(err),
                    held_lock: None,
                };
            }
        }
    } else {
        None
    };
    let owned_guard = attempt_guard.map(OwnedAttemptGuard::from_ref);

    let result = async {
        let mut checkpoint = if let Some(path) = checkpoint_path {
            let owned_path = path.to_path_buf();
            let owned_digest = spec_digest_hex.to_owned();
            let held_lock = transfer_lock.clone();
            let guard_check = owned_guard.clone();
            let job_guard = lock_holder
                .as_ref()
                .map(AttemptLockHolder::begin_blocking_job);
            tokio::task::spawn_blocking(move || {
                let _job_guard = job_guard;
                let _keep_lock = held_lock;
                if let Some(guard) = guard_check.as_ref() {
                    guard.verify_active()?;
                }
                load_checkpoint(&owned_path, &owned_digest)
            })
            .await
            .context("canary checkpoint load task cancelled")??
        } else {
            CanaryTransferCheckpoint {
                spec_digest_hex: spec_digest_hex.to_owned(),
                revision: 0,
                network_bytes_spent: 0,
                completed_objects: BTreeMap::new(),
            }
        };

        let mut preflight_cache: Option<BTreeMap<u64, CachedPreflightEntry>> = None;
        let mut objects = Vec::new();
        let mut digest_input = Vec::new();
        for index in 0..view.expected_objects {
            if let Some(guard) = deadlines {
                guard.check()?;
            }
            let bytes = if index == view.expected_objects - 1 {
                view.base + view.remainder
            } else {
                view.base
            };
            let prior = checkpoint.completed_objects.get(&index).cloned();
            let object = {
                let mut budget = NetworkBudgetState {
                    checkpoint: &mut checkpoint,
                    checkpoint_path,
                    limit_bytes: network_bytes_limit,
                    preflight_cache: &mut preflight_cache,
                    transfer_lock: transfer_lock.clone(),
                    owned_guard: owned_guard.clone(),
                    lock_holder: lock_holder.clone(),
                };
                upload_or_adopt_object(
                    adapter,
                    spec,
                    &view,
                    ObjectRef {
                        spec_digest_hex,
                        index,
                        bytes,
                    },
                    verification,
                    prior.as_ref(),
                    deadlines,
                    &mut budget,
                    &mut digest_input,
                )
                .await?
            };
            checkpoint.completed_objects.insert(index, object.clone());
            if let Some(path) = checkpoint_path {
                let owned_path = path.to_path_buf();
                let owned_digest = spec_digest_hex.to_owned();
                let local_snapshot = checkpoint.clone();
                let owned_object = object.clone();
                let held_lock = transfer_lock.clone();
                let guard_check = owned_guard.clone();
                let job_guard = lock_holder
                    .as_ref()
                    .map(AttemptLockHolder::begin_blocking_job);
                checkpoint = tokio::task::spawn_blocking(move || {
                    let _job_guard = job_guard;
                    let _keep_lock = held_lock;
                    if let Some(guard) = guard_check.as_ref() {
                        guard.verify_active()?;
                    }
                    record_completed_object_locked(
                        &owned_path,
                        &owned_digest,
                        &local_snapshot,
                        index,
                        &owned_object,
                    )
                })
                .await
                .context("canary checkpoint persist task cancelled")??;
            } else {
                checkpoint.revision = checkpoint.revision.saturating_add(1);
            }
            if let Some(guard) = deadlines {
                guard.check()?;
            }
            objects.push(object);
        }

        Ok(json!({
            "content_objects": objects,
            "location_root_hex": spec.get("location_root_hex").and_then(Value::as_str).context("backup spec omitted location_root_hex")?,
            "logical_index_root_hex": spec.get("logical_index_root_hex").and_then(Value::as_str).context("backup spec omitted logical_index_root_hex")?,
            "physical_plan_root_hex": spec.get("physical_plan_root_hex").and_then(Value::as_str).context("backup spec omitted physical_plan_root_hex")?,
            "replica_plan_root_hex": spec.get("replica_plan_root_hex").and_then(Value::as_str).context("backup spec omitted replica_plan_root_hex")?,
            "verification": {
                "evidence_root_hex": hex::encode(Sha256::digest(&digest_input)),
                "level": serde_json::to_value(verification)?,
                "verifier": "hawk",
            },
        }))
    }
    .await;

    TransferExecutionOutcome {
        result,
        held_lock: transfer_lock,
    }
}

/// One derived object's identity inside a frozen spec.
pub(crate) struct ObjectRef<'a> {
    pub(crate) spec_digest_hex: &'a str,
    pub(crate) index: u64,
    pub(crate) bytes: u64,
}

/// Frozen upload plan for one derived object; shared by the transfer and
/// restore sides so keys and plans match byte for byte.
pub(crate) fn object_plan(
    spec: &Value,
    view: &SpecView<'_>,
    object: &ObjectRef<'_>,
    content_digest: &str,
    verification: VerificationLevel,
) -> Result<UploadPlan> {
    Ok(UploadPlan {
        schema: carrack_cloud_drive::UPLOAD_PLAN_SCHEMA.to_owned(),
        attempt_id: format!("transfer-{}-{}", object.spec_digest_hex, object.index),
        destination_id: view.destination.to_owned(),
        destination_generation: view.generation.to_owned(),
        backup_set_id: spec
            .get("backup_set_id")
            .and_then(Value::as_str)
            .context("backup spec omitted backup_set_id")?
            .to_owned(),
        content_object_id: format!("canary-object-{}", object.index),
        object_kind: ContentObjectKind::Standalone,
        remote_key: format!(
            "Carrack/destinations/{}/objects/standalone/{content_digest}",
            view.destination
        ),
        source_version: "canary-v1".to_owned(),
        bytes: object.bytes,
        sha256: content_digest.to_owned(),
        part_bytes: PART_BYTES,
        parts: planned_parts(object.bytes),
        verification,
    })
}

/// Uploads one derived content object through the adapter and returns the
/// report entry; appends the content digest to `digest_input` for the
/// evidence root.
fn deterministic_part_receipts_digest(plan: &UploadPlan, content: &[u8]) -> String {
    let mut input = Vec::new();
    for part in &plan.parts {
        let slice = &content[usize::try_from(part.offset).expect("offset fits")..]
            [..usize::try_from(part.length).expect("length fits")];
        input.extend_from_slice(hex::encode(Sha256::digest(slice)).as_bytes());
    }
    hex::encode(Sha256::digest(&input))
}

#[expect(
    clippy::too_many_arguments,
    reason = "adoption checks metadata, deadlines, network budget, and cached receipt validation together"
)]
async fn verify_and_adopt_existing(
    adapter: &dyn CloudDriveAdapter,
    plan: &UploadPlan,
    existing: &carrack_cloud_drive::RemoteObject,
    verification: VerificationLevel,
    content: &[u8],
    content_digest: &str,
    prior_checkpoint: Option<&Value>,
    deadlines: Option<&CanaryTransferDeadlines>,
    budget: &mut NetworkBudgetState<'_>,
) -> Result<Value> {
    if existing.bytes != plan.bytes {
        bail!(
            "existing remote object byte length {} disagrees with frozen plan {}",
            existing.bytes,
            plan.bytes
        );
    }
    existing
        .validate()
        .context("existing remote object metadata is invalid")?;
    let adoption_verification = if adapter.capabilities().exact_range_reads.is_supported() {
        VerificationLevel::FullReadback
    } else {
        verification
    };
    verify_object(
        adapter,
        plan,
        existing,
        adoption_verification,
        content,
        deadlines,
        budget,
    )
    .await?;
    // F20: Validate cached checkpoint receipt fields before reusing them so
    // corrupt checkpoints cannot poison regenerated result.json payloads.
    let validated_prior =
        prior_checkpoint.filter(|entry| valid_checkpoint_object_entry(entry, plan, content_digest));
    let ordered_part_receipts_digest_hex = validated_prior
        .and_then(|entry| entry.get("ordered_part_receipts_digest_hex"))
        .and_then(Value::as_str)
        .map_or_else(
            || deterministic_part_receipts_digest(plan, content),
            str::to_owned,
        );
    let parts_uploaded = validated_prior
        .and_then(|entry| entry.get("parts_uploaded"))
        .and_then(Value::as_u64)
        .unwrap_or(u64::try_from(plan.parts.len()).unwrap_or(1));
    Ok(json!({
        "content_object_digest_hex": content_digest,
        "object_bytes": existing.bytes,
        "ordered_part_receipts_digest_hex": ordered_part_receipts_digest_hex,
        "part_size_bytes": PART_BYTES,
        "parts_uploaded": parts_uploaded,
        "remote_key": plan.remote_key,
        "remote_object_id": existing.native_id,
        "remote_upload_id": null,
        "storage_kind": "standalone",
    }))
}

#[expect(
    clippy::too_many_arguments,
    reason = "offloaded derivation, pre-I/O deadline checks, budget enforcement, and adoption remain one cohesive flow"
)]
#[expect(
    clippy::too_many_lines,
    reason = "adoption, multipart upload, budget persistence, and verification share one attempt checkpoint"
)]
async fn upload_or_adopt_object(
    adapter: &dyn CloudDriveAdapter,
    spec: &Value,
    view: &SpecView<'_>,
    object: ObjectRef<'_>,
    verification: VerificationLevel,
    prior_checkpoint: Option<&Value>,
    deadlines: Option<&CanaryTransferDeadlines>,
    budget: &mut NetworkBudgetState<'_>,
    digest_input: &mut Vec<u8>,
) -> Result<Value> {
    // F15: Offload up to 64 MiB deterministic content derivation + SHA-256 so it
    // never starves the tokio lease watchdog, then recheck deadlines BEFORE any
    // provider I/O starts.
    let owned_digest = object.spec_digest_hex.to_owned();
    let index = object.index;
    let bytes = object.bytes;
    let (content, content_digest) = tokio::task::spawn_blocking(move || {
        let content = object_content(&owned_digest, index, bytes);
        let content_digest = hex::encode(Sha256::digest(&content));
        (content, content_digest)
    })
    .await
    .context("canary object derivation task cancelled")?;
    if let Some(guard) = deadlines {
        guard.check()?;
    }
    digest_input.extend_from_slice(content_digest.as_bytes());
    let plan = object_plan(spec, view, &object, &content_digest, verification)?;

    let adoption_verification = if adapter.capabilities().exact_range_reads.is_supported() {
        VerificationLevel::FullReadback
    } else {
        verification
    };
    let valid_prior = prior_checkpoint
        .filter(|saved| valid_checkpoint_object_entry(saved, &plan, &content_digest));
    let worst_case_remaining = worst_case_remaining_bytes(view, object.index, verification)?;

    // R2-13 & R3-5: When remaining budget is tighter than worst-case full
    // upload+verification across all remaining objects, determine the exact
    // remaining adoption vs upload cost for every remaining object BEFORE
    // opening any upload session or spending readback bytes.
    if budget
        .ensure_remaining_at_least(worst_case_remaining)
        .is_err()
    {
        let current_existing = preflight_exact_remaining_budget_cached(
            adapter,
            spec,
            view,
            &object,
            &plan,
            verification,
            adoption_verification,
            deadlines,
            budget,
        )
        .await?;
        if let Some(existing) = current_existing {
            let matched_prior = valid_prior.filter(|saved| {
                saved.get("remote_object_id").and_then(Value::as_str)
                    == Some(existing.native_id.as_str())
            });
            return verify_and_adopt_existing(
                adapter,
                &plan,
                &existing,
                verification,
                &content,
                &content_digest,
                matched_prior.or(valid_prior),
                deadlines,
                budget,
            )
            .await;
        }
    } else if let Some(saved) = valid_prior {
        if let Some(guard) = deadlines {
            guard.check()?;
        }
        if let carrack_cloud_drive::RemoteStat::Present(existing) = adapter
            .stat_exact_key(&plan)
            .await
            .context("checkpoint stat failed")?
            && saved.get("remote_object_id").and_then(Value::as_str)
                == Some(existing.native_id.as_str())
        {
            return verify_and_adopt_existing(
                adapter,
                &plan,
                &existing,
                verification,
                &content,
                &content_digest,
                Some(saved),
                deadlines,
                budget,
            )
            .await;
        }
    }

    if let Some(guard) = deadlines {
        guard.check()?;
    }
    let prepared = adapter
        .prepare(&plan)
        .await
        .context("cloud-drive prepare failed")?;
    let session = match prepared {
        carrack_cloud_drive::PrepareOutcome::Session(session) => session,
        carrack_cloud_drive::PrepareOutcome::Existing(existing) => {
            return verify_and_adopt_existing(
                adapter,
                &plan,
                &existing,
                verification,
                &content,
                &content_digest,
                valid_prior,
                deadlines,
                budget,
            )
            .await;
        }
    };
    let current_upload_required = plan
        .bytes
        .checked_add(required_verification_bytes_for_length(
            plan.bytes,
            verification,
        ))
        .ok_or(AdapterError::Rejected(FailureClass::ResourceBudgetExceeded))?;
    budget.ensure_remaining_at_least(current_upload_required)?;

    let mut part_receipt_input = Vec::new();
    let mut receipts = Vec::new();
    for part in &plan.parts {
        if let Some(guard) = deadlines {
            guard.check()?;
        }
        budget.reserve_bytes(part.length).await?;
        let body: PartBody = Box::pin(Cursor::new(
            content[usize::try_from(part.offset).expect("offset fits")..]
                [..usize::try_from(part.length).expect("length fits")]
                .to_vec(),
        ));
        // R2-12: Recheck cutoff AFTER durable debit and synchronous part copy,
        // immediately before invoking the provider adapter.
        if let Some(guard) = deadlines {
            guard.check()?;
        }
        let receipt = adapter
            .upload_part(&plan, &session, part, body)
            .await
            .context("cloud-drive upload_part failed")?;
        part_receipt_input.extend_from_slice(receipt.sha256.as_bytes());
        if let Some(provider_id) = &receipt.provider_part_identity {
            part_receipt_input.extend_from_slice(provider_id.as_bytes());
        }
        receipts.push(receipt);
    }
    if let Some(guard) = deadlines {
        guard.check()?;
    }
    let object = adapter
        .complete(&plan, &session, &receipts)
        .await
        .context("cloud-drive complete failed")?;

    verify_object(
        adapter,
        &plan,
        &object,
        verification,
        &content,
        deadlines,
        budget,
    )
    .await?;

    Ok(json!({
        "content_object_digest_hex": content_digest,
        "object_bytes": object.bytes,
        "ordered_part_receipts_digest_hex": hex::encode(Sha256::digest(&part_receipt_input)),
        "part_size_bytes": PART_BYTES,
        "parts_uploaded": receipts.len(),
        "remote_key": plan.remote_key,
        "remote_object_id": object.native_id,
        "remote_upload_id": null,
        "storage_kind": "standalone",
    }))
}

/// Verifies the completed object at the frozen level: provider stat
/// presence, deterministic bounded ranges, or a full readback compared
/// byte for byte.
async fn verify_object(
    adapter: &dyn CloudDriveAdapter,
    plan: &UploadPlan,
    object: &carrack_cloud_drive::RemoteObject,
    level: VerificationLevel,
    expected: &[u8],
    deadlines: Option<&CanaryTransferDeadlines>,
    budget: &mut NetworkBudgetState<'_>,
) -> Result<()> {
    match level {
        VerificationLevel::ProviderStat => {
            if let Some(guard) = deadlines {
                guard.check()?;
            }
            let stat = adapter.stat_exact_key(plan).await.context("stat failed")?;
            if !matches!(stat, carrack_cloud_drive::RemoteStat::Present(_)) {
                bail!("provider stat did not confirm the completed object");
            }
        }
        VerificationLevel::DeterministicRanges => {
            verify_ranges(adapter, plan, object, expected, deadlines, budget).await?;
        }
        VerificationLevel::FullReadback => {
            let mut offset = 0u64;
            while offset < plan.bytes {
                if let Some(guard) = deadlines {
                    guard.check()?;
                }
                let length = (plan.bytes - offset).min(READBACK_CHUNK_BYTES);
                budget.reserve_bytes(length).await?;
                if let Some(guard) = deadlines {
                    guard.check()?;
                }
                let range = adapter
                    .read_range_single_attempt(object, offset, length)
                    .await
                    .context("readback range failed")?;
                let expected_range = &expected[usize::try_from(offset).expect("offset fits")..]
                    [..usize::try_from(length).expect("length fits")];
                if range.body != expected_range || range.total_object_bytes != plan.bytes {
                    bail!("readback mismatch at offset {offset}");
                }
                offset += length;
            }
        }
    }
    Ok(())
}

/// Header, footer, and digest-seeded range leaves must match, per the
/// deterministic-ranges policy contract.
async fn verify_ranges(
    adapter: &dyn CloudDriveAdapter,
    plan: &UploadPlan,
    object: &carrack_cloud_drive::RemoteObject,
    expected: &[u8],
    deadlines: Option<&CanaryTransferDeadlines>,
    budget: &mut NetworkBudgetState<'_>,
) -> Result<()> {
    for (offset, length) in deterministic_ranges(plan.bytes, &plan.sha256) {
        if let Some(guard) = deadlines {
            guard.check()?;
        }
        budget.reserve_bytes(length).await?;
        if let Some(guard) = deadlines {
            guard.check()?;
        }
        let range = adapter
            .read_range_single_attempt(object, offset, length)
            .await
            .context("deterministic range read failed")?;
        let expected_range = &expected[usize::try_from(offset).expect("offset fits")..]
            [..usize::try_from(length).expect("length fits")];
        if range.body != expected_range || range.total_object_bytes != plan.bytes {
            bail!("deterministic range mismatch at offset {offset}");
        }
    }
    Ok(())
}

const DETERMINISTIC_RANGE_BYTES: u64 = 1024 * 1024;

fn required_verification_bytes_for_length(bytes: u64, level: VerificationLevel) -> u64 {
    match level {
        VerificationLevel::ProviderStat => 0,
        VerificationLevel::DeterministicRanges => {
            bytes.min(DETERMINISTIC_RANGE_BYTES.saturating_mul(3))
        }
        VerificationLevel::FullReadback => bytes,
    }
}

fn object_bytes_for_index(view: &SpecView<'_>, index: u64) -> u64 {
    if index == view.expected_objects - 1 {
        view.base + view.remainder
    } else {
        view.base
    }
}

fn worst_case_remaining_bytes(
    view: &SpecView<'_>,
    current_index: u64,
    verification: VerificationLevel,
) -> Result<u64> {
    let mut total = 0_u64;
    for idx in current_index..view.expected_objects {
        let bytes = object_bytes_for_index(view, idx);
        let obj_worst = bytes
            .checked_add(required_verification_bytes_for_length(bytes, verification))
            .ok_or(AdapterError::Rejected(FailureClass::ResourceBudgetExceeded))?;
        total = total
            .checked_add(obj_worst)
            .ok_or(AdapterError::Rejected(FailureClass::ResourceBudgetExceeded))?;
    }
    Ok(total)
}

fn classify_preflight_stat(
    plan: UploadPlan,
    stat: carrack_cloud_drive::RemoteStat,
    verification: VerificationLevel,
    adoption_verification: VerificationLevel,
) -> Result<CachedPreflightEntry> {
    let bytes = plan.bytes;
    match stat {
        carrack_cloud_drive::RemoteStat::Present(existing)
            if existing.bytes == bytes && existing.validate().is_ok() =>
        {
            Ok(CachedPreflightEntry {
                plan,
                existing: Some(existing),
                cost_bytes: required_verification_bytes_for_length(bytes, adoption_verification),
            })
        }
        // F7: Reject occupied key collisions immediately during preflight
        // instead of pricing them as uploads and wasting earlier sessions.
        carrack_cloud_drive::RemoteStat::Present(_) | carrack_cloud_drive::RemoteStat::Mismatch => {
            Err(AdapterError::Rejected(FailureClass::RemoteIdentityChanged).into())
        }
        carrack_cloud_drive::RemoteStat::Absent => Ok(CachedPreflightEntry {
            plan,
            existing: None,
            cost_bytes: bytes
                .checked_add(required_verification_bytes_for_length(bytes, verification))
                .ok_or(AdapterError::Rejected(FailureClass::ResourceBudgetExceeded))?,
        }),
    }
}

fn sum_cached_remaining_cost(
    cache: &BTreeMap<u64, CachedPreflightEntry>,
    start_index: u64,
    expected_objects: u64,
) -> Result<u64> {
    let mut total = 0_u64;
    for idx in start_index..expected_objects {
        let entry = cache
            .get(&idx)
            .context("preflight cache missing remaining object entry")?;
        total = total
            .checked_add(entry.cost_bytes)
            .ok_or(AdapterError::Rejected(FailureClass::ResourceBudgetExceeded))?;
    }
    Ok(total)
}

/// H8: Before declaring `ResourceBudgetExceeded` using cached future `Absent`
/// entries, check whether those future entries turning `Present` could make the
/// remaining attempt fit; if so, refresh them using their cached `UploadPlan`s
/// (zero content re-derivation).
async fn refresh_future_absences_if_potentially_viable(
    adapter: &dyn CloudDriveAdapter,
    current_index: u64,
    expected_objects: u64,
    verification: VerificationLevel,
    adoption_verification: VerificationLevel,
    deadlines: Option<&CanaryTransferDeadlines>,
    budget: &mut NetworkBudgetState<'_>,
) -> Result<u64> {
    let current_total = {
        let cache = budget
            .preflight_cache
            .as_ref()
            .expect("checked preflight cache present");
        sum_cached_remaining_cost(cache, current_index, expected_objects)?
    };
    if budget.ensure_remaining_at_least(current_total).is_ok() {
        return Ok(current_total);
    }
    let future_absents: Vec<(u64, UploadPlan)> = budget
        .preflight_cache
        .as_ref()
        .expect("checked preflight cache present")
        .iter()
        .filter(|&(&idx, entry)| idx > current_index && entry.existing.is_none())
        .map(|(&idx, entry)| (idx, entry.plan.clone()))
        .collect();
    if future_absents.is_empty() {
        return Ok(current_total);
    }

    let mut refreshed_indices = std::collections::BTreeSet::new();
    let mut total = current_total;
    for (idx, plan) in future_absents {
        // Compute optimistic lower bound assuming all remaining unrefreshed
        // future absences become adoptable; stop immediately if even that fails.
        let optimistic = {
            let cache = budget
                .preflight_cache
                .as_ref()
                .expect("checked preflight cache present");
            let mut sum = 0_u64;
            for k in current_index..expected_objects {
                let entry = cache
                    .get(&k)
                    .context("preflight cache missing remaining object entry")?;
                let min_cost = if k > current_index
                    && entry.existing.is_none()
                    && !refreshed_indices.contains(&k)
                {
                    entry.cost_bytes.min(required_verification_bytes_for_length(
                        entry.plan.bytes,
                        adoption_verification,
                    ))
                } else {
                    entry.cost_bytes
                };
                sum = sum
                    .checked_add(min_cost)
                    .ok_or(AdapterError::Rejected(FailureClass::ResourceBudgetExceeded))?;
            }
            sum
        };
        if budget.ensure_remaining_at_least(optimistic).is_err() {
            return Ok(total);
        }
        if let Some(guard) = deadlines {
            guard.check()?;
        }
        let stat = adapter
            .stat_exact_key(&plan)
            .await
            .context("budget preflight future-absence refresh stat failed")?;
        let updated = classify_preflight_stat(plan, stat, verification, adoption_verification)?;
        refreshed_indices.insert(idx);
        total = {
            let cache = budget
                .preflight_cache
                .as_mut()
                .expect("checked preflight cache present");
            cache.insert(idx, updated);
            sum_cached_remaining_cost(cache, current_index, expected_objects)?
        };
        if budget.ensure_remaining_at_least(total).is_ok() {
            return Ok(total);
        }
    }
    Ok(total)
}

#[expect(
    clippy::too_many_arguments,
    reason = "exact preflight inspects current and remaining object remote state against budget and deadlines"
)]
#[expect(
    clippy::too_many_lines,
    reason = "initial plan caching, O(1) current revalidation, H8 absence refresh, and G7 pre-upload adoption refresh stay cohesive"
)]
async fn preflight_exact_remaining_budget_cached(
    adapter: &dyn CloudDriveAdapter,
    spec: &Value,
    view: &SpecView<'_>,
    current: &ObjectRef<'_>,
    current_plan: &UploadPlan,
    verification: VerificationLevel,
    adoption_verification: VerificationLevel,
    deadlines: Option<&CanaryTransferDeadlines>,
    budget: &mut NetworkBudgetState<'_>,
) -> Result<Option<carrack_cloud_drive::RemoteObject>> {
    // F9, G7 & H8: Reuse already-derived plans (O(N) CPU total), revalidate
    // current in O(1), refresh potentially viable future absences before
    // rejecting on budget, and refresh required future adoptions before opening
    // any new upload session.
    if budget.preflight_cache.is_some() {
        if let Some(guard) = deadlines {
            guard.check()?;
        }
        let stat = adapter
            .stat_exact_key(current_plan)
            .await
            .context("budget preflight revalidation stat failed")?;
        let refreshed = classify_preflight_stat(
            current_plan.clone(),
            stat,
            verification,
            adoption_verification,
        )?;
        let opening_upload_session = refreshed.existing.is_none();
        let current_cost = refreshed.cost_bytes;
        {
            let cache = budget
                .preflight_cache
                .as_mut()
                .expect("checked preflight cache present");
            cache.insert(current.index, refreshed);
        }
        let remaining_cost = refresh_future_absences_if_potentially_viable(
            adapter,
            current.index,
            view.expected_objects,
            verification,
            adoption_verification,
            deadlines,
            budget,
        )
        .await?;
        budget.ensure_remaining_at_least(remaining_cost)?;

        if opening_upload_session && current.index + 1 < view.expected_objects {
            let worst_case_future =
                worst_case_remaining_bytes(view, current.index + 1, verification)?;
            let needs_future_adoption_savings = current_cost
                .checked_add(worst_case_future)
                .is_none_or(|worst| budget.ensure_remaining_at_least(worst).is_err());
            if needs_future_adoption_savings {
                let future_present_plans: Vec<(u64, UploadPlan)> = budget
                    .preflight_cache
                    .as_ref()
                    .expect("checked preflight cache present")
                    .iter()
                    .filter(|&(&idx, entry)| idx > current.index && entry.existing.is_some())
                    .map(|(&idx, entry)| (idx, entry.plan.clone()))
                    .collect();
                for (idx, plan) in future_present_plans {
                    if let Some(guard) = deadlines {
                        guard.check()?;
                    }
                    let future_stat = adapter
                        .stat_exact_key(&plan)
                        .await
                        .context("budget preflight future-adoption refresh stat failed")?;
                    let updated = classify_preflight_stat(
                        plan,
                        future_stat,
                        verification,
                        adoption_verification,
                    )?;
                    {
                        let cache = budget
                            .preflight_cache
                            .as_mut()
                            .expect("checked preflight cache present");
                        cache.insert(idx, updated);
                    }
                    let updated_total = refresh_future_absences_if_potentially_viable(
                        adapter,
                        current.index,
                        view.expected_objects,
                        verification,
                        adoption_verification,
                        deadlines,
                        budget,
                    )
                    .await?;
                    budget.ensure_remaining_at_least(updated_total)?;
                }
            }
        }

        return Ok(budget
            .preflight_cache
            .as_mut()
            .and_then(|cache| cache.remove(&current.index))
            .and_then(|entry| entry.existing));
    }

    let mut exact_total = 0_u64;
    let mut cache = BTreeMap::new();
    for idx in current.index..view.expected_objects {
        if let Some(guard) = deadlines {
            guard.check()?;
        }
        let probed_plan = if idx == current.index {
            current_plan.clone()
        } else {
            let owned_digest = current.spec_digest_hex.to_owned();
            let bytes = object_bytes_for_index(view, idx);
            let content_digest = tokio::task::spawn_blocking(move || {
                let content = object_content(&owned_digest, idx, bytes);
                hex::encode(Sha256::digest(&content))
            })
            .await
            .context("canary preflight object derivation task cancelled")?;
            if let Some(guard) = deadlines {
                guard.check()?;
            }
            let obj_ref = ObjectRef {
                spec_digest_hex: current.spec_digest_hex,
                index: idx,
                bytes,
            };
            object_plan(spec, view, &obj_ref, &content_digest, verification)?
        };
        let stat = adapter
            .stat_exact_key(&probed_plan)
            .await
            .context("budget preflight stat failed")?;
        let entry =
            classify_preflight_stat(probed_plan, stat, verification, adoption_verification)?;
        exact_total = exact_total
            .checked_add(entry.cost_bytes)
            .ok_or(AdapterError::Rejected(FailureClass::ResourceBudgetExceeded))?;
        budget.ensure_remaining_at_least(exact_total)?;
        cache.insert(idx, entry);
    }
    let current_existing = cache
        .remove(&current.index)
        .and_then(|entry| entry.existing);
    *budget.preflight_cache = Some(cache);
    Ok(current_existing)
}

fn deterministic_ranges(bytes: u64, object_sha256: &str) -> Vec<(u64, u64)> {
    if bytes <= DETERMINISTIC_RANGE_BYTES.saturating_mul(2) {
        return vec![(0, bytes)];
    }
    let length = DETERMINISTIC_RANGE_BYTES;
    let mut ranges = vec![(0, length)];
    let seed = object_seed(object_sha256, 0);
    let interior = bytes - 2 * length;
    let sample_length = interior.min(length);
    let possible_starts = interior - sample_length + 1;
    let slot = u64::from_be_bytes(seed[..8].try_into().expect("seed prefix")) % possible_starts;
    ranges.push((length + slot, sample_length));
    ranges.push((bytes - length, length));
    ranges.sort_unstable();
    ranges
}

pub(crate) fn now_ms() -> Result<u64> {
    Ok(u64::try_from(
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis(),
    )?)
}

/// Maps a transfer error to the control-plane failure-class vocabulary by
/// walking the error chain for an adapter rejection; everything else is
/// treated as a local I/O failure.
pub(crate) fn classify_transfer_error(error: &anyhow::Error) -> String {
    for cause in error.chain() {
        if let Some(adapter_error) = cause.downcast_ref::<AdapterError>() {
            let class = match adapter_error {
                AdapterError::Rejected(class) | AdapterError::Ambiguous(class) => *class,
            };
            if let Some(name) = serde_json::to_value(class)
                .ok()
                .and_then(|value| value.as_str().map(str::to_owned))
            {
                return name;
            }
        }
    }
    "local_io_failed".to_owned()
}

pub(crate) fn bounded(error: &anyhow::Error) -> String {
    format!("{error:#}")
        .chars()
        .filter(|value| !value.is_control())
        .take(512)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC_JSON: &str = r#"{"adapter_version":"aliyun-open/v1","artifact_membership_root_hex":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","backup_destination_id":"aliyun-primary","backup_set_id":"set-0001","destination_generation":"canary-v1","expected_bytes":10000,"expected_content_objects":3,"location_root_hex":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","logical_index_root_hex":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","physical_plan_root_hex":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd","replica_plan_root_hex":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee","verification_level":"full_readback"}"#;

    fn spec() -> Value {
        serde_json::from_str(SPEC_JSON).expect("parse spec")
    }

    fn digest() -> String {
        hex::encode(Sha256::digest(SPEC_JSON.as_bytes()))
    }

    #[test]
    fn content_derivation_is_deterministic_and_seeded() {
        let first = object_content(&digest(), 0, 10_000);
        let second = object_content(&digest(), 0, 10_000);
        assert_eq!(first, second);
        let other = object_content(&digest(), 1, 10_000);
        assert_ne!(
            first, other,
            "different indexes must derive different content"
        );
        assert_eq!(first.len(), 10_000);
        assert_eq!(
            hex::encode(Sha256::digest(&first)),
            hex::encode(Sha256::digest(&second))
        );
    }

    #[test]
    fn planned_parts_split_at_the_frozen_part_size() {
        let parts = planned_parts(25 * 1024 * 1024);
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].number, 1);
        assert_eq!(parts[0].offset, 0);
        assert_eq!(parts[0].length, PART_BYTES);
        assert_eq!(parts[1].number, 2);
        assert_eq!(parts[1].offset, PART_BYTES);
        assert_eq!(parts[1].length, 5 * 1024 * 1024);
    }

    #[test]
    fn spec_view_absorbs_the_remainder_in_the_last_object() {
        let mut value = spec();
        value["expected_bytes"] = json!(10_001);
        let view = parse_spec(&value).expect("parse");
        assert_eq!(view.expected_objects, 3);
        assert_eq!(view.base, 3_333);
        assert_eq!(view.remainder, 2);
    }

    #[test]
    fn spec_view_rejects_zero_or_huge_expectations() {
        let mut value = spec();
        value["expected_bytes"] = json!(0);
        assert!(parse_spec(&value).is_err());
        let mut value = spec();
        value["expected_bytes"] = json!(200 * 1024 * 1024);
        assert!(
            parse_spec(&value).is_err(),
            "single object over memory budget"
        );
        let mut value = spec();
        value["expected_bytes"] = json!(2);
        assert!(
            parse_spec(&value).is_err(),
            "every synthetic object must contain at least one byte"
        );
        let mut value = spec();
        value["expected_content_objects"] = json!(2);
        value["expected_bytes"] = json!(128 * 1024 * 1024 + 1);
        assert!(
            parse_spec(&value).is_err(),
            "the remainder-bearing object must fit the memory budget"
        );
    }

    #[test]
    fn deterministic_ranges_are_bounded_for_small_and_large_objects() {
        assert_eq!(
            deterministic_ranges(10_000, &"a".repeat(64)),
            vec![(0, 10_000)]
        );

        let bytes = 5 * 1024 * 1024;
        let ranges = deterministic_ranges(bytes, &"b".repeat(64));
        assert_eq!(ranges.first(), Some(&(0, 1024 * 1024)));
        assert_eq!(ranges.last(), Some(&(4 * 1024 * 1024, 1024 * 1024)));
        assert!(
            ranges
                .iter()
                .all(|(offset, length)| offset + length <= bytes)
        );
        assert!(
            ranges
                .windows(2)
                .all(|pair| pair[0].0 + pair[0].1 <= pair[1].0)
        );
        assert!(ranges.iter().map(|(_, length)| length).sum::<u64>() <= bytes);
    }

    #[test]
    fn transfer_error_classifies_adapter_rejections() {
        use carrack_cloud_drive::FailureClass;

        let rejected =
            anyhow::Error::new(AdapterError::Rejected(FailureClass::ProviderRateLimited));
        assert_eq!(classify_transfer_error(&rejected), "provider_rate_limited");
        let wrapped = rejected.context("transfer context");
        assert_eq!(classify_transfer_error(&wrapped), "provider_rate_limited");
        let ambiguous =
            anyhow::Error::new(AdapterError::Ambiguous(FailureClass::RemoteIdentityChanged));
        assert_eq!(
            classify_transfer_error(&ambiguous),
            "remote_identity_changed"
        );
        let local = anyhow::anyhow!("no adapter error in the chain");
        assert_eq!(classify_transfer_error(&local), "local_io_failed");
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "in-memory CloudDriveAdapter fixture proving checkpoint resume and existing-object adoption"
    )]
    async fn interrupted_multi_object_canary_resumes_from_checkpoint_and_adopts_existing_objects() {
        use std::sync::Mutex;

        use carrack_cloud_drive::{
            AdapterCapabilities, CapabilitySupport, FailureClass, PayloadTransportRoute,
            PrepareOutcome, RangeRead, RemoteObject, RemoteStat, SessionObservation, UploadSession,
            UploadedPartReceipt,
        };
        use tokio::io::AsyncReadExt as _;

        struct FakeResumableAdapter {
            caps: AdapterCapabilities,
            stored_by_key: Mutex<BTreeMap<String, (String, Vec<u8>)>>,
            stored_by_id: Mutex<BTreeMap<String, Vec<u8>>>,
            staging: Mutex<BTreeMap<String, Vec<u8>>>,
            fail_on_second_prepare: std::sync::atomic::AtomicBool,
            uploads_started: std::sync::atomic::AtomicUsize,
        }

        impl FakeResumableAdapter {
            fn new(fail_second: bool) -> Self {
                Self {
                    caps: AdapterCapabilities {
                        adapter_kind: "fake".to_owned(),
                        generation: "canary-v1".to_owned(),
                        payload_transport_route: PayloadTransportRoute::DirectNoAmbientProxy,
                        maximum_object_bytes: 64 * 1024 * 1024,
                        minimum_non_final_part_bytes: 1,
                        maximum_part_bytes: PART_BYTES,
                        maximum_parts: 100,
                        resumable_multipart: CapabilitySupport::Unsupported,
                        authoritative_part_listing: CapabilitySupport::Unsupported,
                        listed_part_sha256: CapabilitySupport::Unsupported,
                        idempotent_part_upload: CapabilitySupport::Unsupported,
                        idempotent_complete: CapabilitySupport::Unsupported,
                        exact_range_reads: CapabilitySupport::Supported,
                        maximum_exact_range_read_bytes: Some(64 * 1024 * 1024),
                    },
                    stored_by_key: Mutex::new(BTreeMap::new()),
                    stored_by_id: Mutex::new(BTreeMap::new()),
                    staging: Mutex::new(BTreeMap::new()),
                    fail_on_second_prepare: std::sync::atomic::AtomicBool::new(fail_second),
                    uploads_started: std::sync::atomic::AtomicUsize::new(0),
                }
            }

            fn remote_obj(native_id: &str, bytes: &[u8]) -> RemoteObject {
                RemoteObject {
                    native_id: native_id.to_owned(),
                    provider_version: "v1".to_owned(),
                    bytes: bytes.len() as u64,
                    remote_identity_digest: hex::encode(Sha256::digest(native_id.as_bytes())),
                }
            }
        }

        #[async_trait::async_trait]
        impl CloudDriveAdapter for FakeResumableAdapter {
            fn capabilities(&self) -> &AdapterCapabilities {
                &self.caps
            }

            async fn prepare(
                &self,
                plan: &UploadPlan,
            ) -> std::result::Result<PrepareOutcome, AdapterError> {
                if let Some((native_id, bytes)) = self
                    .stored_by_key
                    .lock()
                    .expect("lock stored")
                    .get(&plan.remote_key)
                {
                    return Ok(PrepareOutcome::Existing(Self::remote_obj(native_id, bytes)));
                }
                let count = self
                    .uploads_started
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if count == 1
                    && self
                        .fail_on_second_prepare
                        .swap(false, std::sync::atomic::Ordering::SeqCst)
                {
                    return Err(AdapterError::Rejected(FailureClass::ProviderUnavailable));
                }
                let upload_id = format!("sess-{count}");
                self.staging
                    .lock()
                    .expect("lock staging")
                    .insert(upload_id.clone(), Vec::new());
                Ok(PrepareOutcome::Session(UploadSession {
                    native_object_id: format!("obj-{}", plan.content_object_id),
                    native_upload_id: upload_id,
                    expires_at_unix_ms: None,
                }))
            }

            async fn upload_part(
                &self,
                _plan: &UploadPlan,
                session: &UploadSession,
                part: &PlannedPart,
                mut body: PartBody,
            ) -> std::result::Result<UploadedPartReceipt, AdapterError> {
                let mut buf = Vec::new();
                body.read_to_end(&mut buf)
                    .await
                    .map_err(|_| AdapterError::Rejected(FailureClass::LocalIoFailed))?;
                self.staging
                    .lock()
                    .expect("lock staging")
                    .get_mut(&session.native_upload_id)
                    .expect("session")
                    .extend_from_slice(&buf);
                Ok(UploadedPartReceipt {
                    number: part.number,
                    bytes: buf.len() as u64,
                    sha256: hex::encode(Sha256::digest(&buf)),
                    provider_part_identity: Some(format!("etag-{}", part.number)),
                })
            }

            async fn inspect_session(
                &self,
                _plan: &UploadPlan,
                _session: &UploadSession,
            ) -> std::result::Result<SessionObservation, AdapterError> {
                Err(AdapterError::Rejected(FailureClass::ProviderUnavailable))
            }

            async fn complete(
                &self,
                plan: &UploadPlan,
                session: &UploadSession,
                _receipts: &[UploadedPartReceipt],
            ) -> std::result::Result<RemoteObject, AdapterError> {
                let bytes = self
                    .staging
                    .lock()
                    .expect("lock staging")
                    .remove(&session.native_upload_id)
                    .expect("staged bytes");
                let native_id = session.native_object_id.clone();
                self.stored_by_key
                    .lock()
                    .expect("lock stored")
                    .insert(plan.remote_key.clone(), (native_id.clone(), bytes.clone()));
                self.stored_by_id
                    .lock()
                    .expect("lock stored_by_id")
                    .insert(native_id.clone(), bytes.clone());
                Ok(Self::remote_obj(&native_id, &bytes))
            }

            async fn stat_exact_key(
                &self,
                plan: &UploadPlan,
            ) -> std::result::Result<RemoteStat, AdapterError> {
                if let Some((native_id, bytes)) = self
                    .stored_by_key
                    .lock()
                    .expect("lock stored")
                    .get(&plan.remote_key)
                {
                    return Ok(RemoteStat::Present(Self::remote_obj(native_id, bytes)));
                }
                Ok(RemoteStat::Absent)
            }

            async fn read_range(
                &self,
                object: &RemoteObject,
                offset: u64,
                length: u64,
            ) -> std::result::Result<RangeRead, AdapterError> {
                let guard = self.stored_by_id.lock().expect("lock stored_by_id");
                let bytes = guard
                    .get(&object.native_id)
                    .ok_or(AdapterError::Rejected(FailureClass::RemoteIdentityChanged))?;
                let start = usize::try_from(offset).expect("offset");
                let len = usize::try_from(length).expect("length");
                Ok(RangeRead {
                    offset,
                    total_object_bytes: bytes.len() as u64,
                    body: bytes[start..start + len].to_vec(),
                })
            }
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let checkpoint_path = dir.path().join("progress.json");
        let adapter = FakeResumableAdapter::new(true);
        let d = digest();

        let first_err = run_transfer_with_adapter(
            &adapter,
            &spec(),
            &d,
            Some(&checkpoint_path),
            None,
            Some(30_000),
        )
        .await
        .expect_err("simulated ProviderUnavailable on second object");
        assert!(
            is_retryable_transfer_error(&first_err),
            "ProviderUnavailable must be classified as retryable so canary preserves checkpoint"
        );
        assert!(checkpoint_path.exists());

        let report_with_ckpt = run_transfer_with_adapter(
            &adapter,
            &spec(),
            &d,
            Some(&checkpoint_path),
            None,
            Some(30_000),
        )
        .await
        .expect("resume with checkpoint must succeed");
        assert_eq!(
            report_with_ckpt["content_objects"]
                .as_array()
                .expect("objects")
                .len(),
            3
        );

        // F17: Tight network_bytes_limit MUST fail with ResourceBudgetExceeded before exceeding allowance across resumes!
        let budget_err = run_transfer_with_adapter(
            &adapter,
            &spec(),
            &d,
            Some(&checkpoint_path),
            None,
            Some(10_000),
        )
        .await
        .expect_err("exhausted persisted network budget must stop before provider I/O");
        assert_eq!(
            classify_transfer_error(&budget_err),
            "resource_budget_exceeded"
        );
        assert!(!is_retryable_transfer_error(&budget_err));

        // F16: A stale/older checkpoint revision MUST NOT overwrite newer progress.
        let mut stale_ckpt = load_checkpoint(&checkpoint_path, &d).unwrap();
        let newest_rev = stale_ckpt.revision;
        stale_ckpt.revision = newest_rev.saturating_sub(1);
        stale_ckpt.completed_objects.clear();
        save_checkpoint_atomic(&checkpoint_path, &stale_ckpt).unwrap();
        let after_stale = load_checkpoint(&checkpoint_path, &d).unwrap();
        assert_eq!(after_stale.revision, newest_rev);
        assert_eq!(after_stale.completed_objects.len(), 3);

        // F20: Corrupt cached receipt fields in checkpoint are ignored so adoption regenerates valid receipts.
        let mut corrupt_ckpt = after_stale;
        corrupt_ckpt.revision = newest_rev + 1;
        corrupt_ckpt.network_bytes_spent = 0;
        if let Some(first_obj) = corrupt_ckpt.completed_objects.get_mut(&0) {
            first_obj["ordered_part_receipts_digest_hex"] = json!("not-a-valid-sha256");
            first_obj["parts_uploaded"] = json!(0);
        }
        save_checkpoint_atomic(&checkpoint_path, &corrupt_ckpt).unwrap();
        let regenerated = run_transfer_with_adapter(
            &adapter,
            &spec(),
            &d,
            Some(&checkpoint_path),
            None,
            Some(60_000),
        )
        .await
        .expect("corrupt checkpoint receipt fields must be regenerated cleanly");
        assert!(valid_sha256_hex(
            regenerated["content_objects"][0]["ordered_part_receipts_digest_hex"]
                .as_str()
                .unwrap()
        ));
        assert_eq!(regenerated["content_objects"][0]["parts_uploaded"], 1);

        let _ = fs::remove_file(&checkpoint_path);
        let report_adopt_existing = run_transfer_with_adapter(
            &adapter,
            &spec(),
            &d,
            Some(&checkpoint_path),
            None,
            Some(30_000),
        )
        .await
        .expect("resume without checkpoint must verify and adopt existing objects");

        // R2-11: Two concurrent resumes sharing one checkpoint MUST NOT spend the same
        // budget twice, and a corrupt checkpoint MUST fail closed instead of resetting to 0.
        let r2_dir = tempfile::tempdir().unwrap();
        let r2_path = r2_dir.path().join("progress.json");
        let empty = CanaryTransferCheckpoint {
            spec_digest_hex: d.clone(),
            revision: 0,
            network_bytes_spent: 0,
            completed_objects: BTreeMap::new(),
        };
        let committed1 = debit_checkpoint_locked(&r2_path, &d, &empty, 600, Some(1000)).unwrap();
        assert_eq!(committed1.network_bytes_spent, 600);
        let err_double = debit_checkpoint_locked(&r2_path, &d, &empty, 600, Some(1000)).expect_err(
            "R2-11: concurrent resume must not double-spend persisted checkpoint budget",
        );
        assert_eq!(
            classify_transfer_error(&err_double),
            "resource_budget_exceeded"
        );
        fs::write(&r2_path, b"{corrupt json").unwrap();
        assert!(
            load_checkpoint(&r2_path, &d).is_err(),
            "corrupt checkpoint must fail closed"
        );
        assert!(
            debit_checkpoint_locked(&r2_path, &d, &empty, 100, Some(1000)).is_err(),
            "debit against corrupt checkpoint must fail closed"
        );

        // R2-13: Pre-upgrade full_readback canary with 1x limit == expected_bytes MUST
        // fail fast BEFORE uploading a single part (0 upload_part calls).
        let fresh_adapter = FakeResumableAdapter::new(false);
        let under_err =
            run_transfer_with_adapter(&fresh_adapter, &spec(), &d, None, None, Some(10_000))
                .await
                .expect_err("1x full_readback canary must fail fast before upload");
        assert_eq!(
            classify_transfer_error(&under_err),
            "resource_budget_exceeded"
        );
        assert_eq!(
            fresh_adapter
                .uploads_started
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "R2-13: insufficient budget for upload+readback must abort before first upload_part"
        );
        // Pure-adoption resume (all objects already present remotely) MUST still
        // succeed under a 1x (10_000-byte) remaining budget without starting uploads!
        let prior_starts = adapter
            .uploads_started
            .load(std::sync::atomic::Ordering::SeqCst);
        let adopt_only_report =
            run_transfer_with_adapter(&adapter, &spec(), &d, None, None, Some(10_000))
                .await
                .expect("pure-adoption resume with 1x verification budget must succeed");
        assert_eq!(
            adopt_only_report["content_objects"]
                .as_array()
                .map(Vec::len),
            Some(3)
        );
        assert_eq!(
            adapter
                .uploads_started
                .load(std::sync::atomic::Ordering::SeqCst),
            prior_starts,
            "pure-adoption resume must not open new upload sessions"
        );

        // R5-M6: Expired deadline MUST prevent starting any object!
        let expired_now = tokio::time::Instant::now();
        let (_tx, rx) = tokio::sync::watch::channel(expired_now);
        let expired_deadlines = CanaryTransferDeadlines {
            lease_hard_stop_rx: rx,
            runtime_hard_stop: expired_now + std::time::Duration::from_mins(1),
        };
        let deadline_err = run_transfer_with_adapter(
            &adapter,
            &spec(),
            &d,
            Some(&checkpoint_path),
            Some(&expired_deadlines),
            Some(30_000),
        )
        .await
        .expect_err("elapsed lease hard stop must stop before next object");
        assert!(matches!(
            deadline_err.downcast_ref::<TransferWatchdogExpired>(),
            Some(TransferWatchdogExpired::LeaseHardStopReached)
        ));

        // Non-transient Rejected error is NOT retryable!
        let rejected = anyhow::Error::new(AdapterError::Rejected(FailureClass::LocalSourceChanged));
        assert!(!is_retryable_transfer_error(&rejected));
        assert_eq!(
            report_adopt_existing["content_objects"]
                .as_array()
                .expect("objects")
                .len(),
            3
        );
        assert_eq!(
            report_adopt_existing["verification"]["evidence_root_hex"],
            report_with_ckpt["verification"]["evidence_root_hex"]
        );
    }

    /// Live probe of the real transfer path, run explicitly with
    /// `cargo test -p carrack-agent -- --ignored real_transfer_round_trip`.
    /// Requires a real generic config in `CLOUD_DRIVE_CONFIG`. Every run
    /// adopts unique remote keys, so a
    /// rerun needs a fresh root folder (or a new spec digest).
    #[tokio::test]
    #[ignore = "requires real Aliyun vault and destination environment"]
    async fn real_transfer_round_trip() {
        let config = std::path::PathBuf::from(
            std::env::var("CLOUD_DRIVE_CONFIG").expect("CLOUD_DRIVE_CONFIG"),
        );
        let drivers = crate::backup_driver::production_driver_registry(&config)
            .expect("cloud-drive registry");
        let digest = digest();
        let report = run_cloud_drive_transfer(&spec(), &digest, &drivers)
            .await
            .expect("real transfer");
        let objects = report
            .get("content_objects")
            .and_then(Value::as_array)
            .expect("objects");
        assert_eq!(objects.len(), 3);
        let total: u64 = objects
            .iter()
            .map(|object| {
                object
                    .get("object_bytes")
                    .and_then(Value::as_u64)
                    .expect("bytes")
            })
            .sum();
        assert_eq!(total, 10_000);
        for (index, object) in objects.iter().enumerate() {
            let expected_digest = hex::encode(Sha256::digest(object_content(
                &digest,
                index as u64,
                object
                    .get("object_bytes")
                    .and_then(Value::as_u64)
                    .expect("bytes"),
            )));
            assert_eq!(
                object
                    .get("content_object_digest_hex")
                    .and_then(Value::as_str)
                    .expect("digest"),
                expected_digest
            );
            let remote_id = object
                .get("remote_object_id")
                .and_then(Value::as_str)
                .expect("remote id");
            assert!(
                !remote_id.starts_with("mock-"),
                "real transfer must report provider identities"
            );
        }
        assert_eq!(
            report
                .get("verification")
                .and_then(|v| v.get("level"))
                .and_then(Value::as_str),
            Some("full_readback")
        );
    }

    #[tokio::test]
    #[expect(
        clippy::too_many_lines,
        reason = "in-memory adapter fixture proving exact mixed adoption and upload preflight"
    )]
    async fn mixed_adoption_and_upload_preflight_is_exact_before_opening_sessions() {
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use carrack_cloud_drive::{
            AdapterCapabilities, CapabilitySupport, FailureClass, PartBody, PayloadTransportRoute,
            PlannedPart, PrepareOutcome, RangeRead, RemoteObject, RemoteStat, SessionObservation,
            UploadPlan, UploadSession, UploadedPartReceipt,
        };
        use tokio::io::AsyncReadExt as _;

        struct MixedAdapter {
            caps: AdapterCapabilities,
            stored_by_key: Mutex<BTreeMap<String, (String, Vec<u8>)>>,
            stored_by_id: Mutex<BTreeMap<String, Vec<u8>>>,
            mismatched_keys: Mutex<std::collections::BTreeSet<String>>,
            evict_key_on_read: Mutex<Option<String>>,
            seed_on_read: Mutex<Option<(String, String, Vec<u8>)>>,
            staging: Mutex<BTreeMap<String, Vec<u8>>>,
            uploads_started: AtomicUsize,
            stat_calls: AtomicUsize,
        }

        impl MixedAdapter {
            fn new() -> Self {
                Self {
                    caps: AdapterCapabilities {
                        adapter_kind: "fake".to_owned(),
                        generation: "canary-v1".to_owned(),
                        payload_transport_route: PayloadTransportRoute::DirectNoAmbientProxy,
                        maximum_object_bytes: 64 * 1024 * 1024,
                        minimum_non_final_part_bytes: 1,
                        maximum_part_bytes: PART_BYTES,
                        maximum_parts: 100,
                        resumable_multipart: CapabilitySupport::Unsupported,
                        authoritative_part_listing: CapabilitySupport::Unsupported,
                        listed_part_sha256: CapabilitySupport::Unsupported,
                        idempotent_part_upload: CapabilitySupport::Unsupported,
                        idempotent_complete: CapabilitySupport::Unsupported,
                        exact_range_reads: CapabilitySupport::Supported,
                        maximum_exact_range_read_bytes: Some(64 * 1024 * 1024),
                    },
                    stored_by_key: Mutex::new(BTreeMap::new()),
                    stored_by_id: Mutex::new(BTreeMap::new()),
                    mismatched_keys: Mutex::new(std::collections::BTreeSet::new()),
                    evict_key_on_read: Mutex::new(None),
                    seed_on_read: Mutex::new(None),
                    staging: Mutex::new(BTreeMap::new()),
                    uploads_started: AtomicUsize::new(0),
                    stat_calls: AtomicUsize::new(0),
                }
            }

            fn seed(&self, key: String, id: String, bytes: Vec<u8>) {
                self.stored_by_key
                    .lock()
                    .expect("lock")
                    .insert(key, (id.clone(), bytes.clone()));
                self.stored_by_id.lock().expect("lock").insert(id, bytes);
            }

            fn remote_obj(native_id: &str, bytes: &[u8]) -> RemoteObject {
                RemoteObject {
                    native_id: native_id.to_owned(),
                    provider_version: "v1".to_owned(),
                    bytes: bytes.len() as u64,
                    remote_identity_digest: hex::encode(Sha256::digest(native_id.as_bytes())),
                }
            }
        }

        #[async_trait::async_trait]
        impl CloudDriveAdapter for MixedAdapter {
            fn capabilities(&self) -> &AdapterCapabilities {
                &self.caps
            }

            async fn prepare(
                &self,
                plan: &UploadPlan,
            ) -> std::result::Result<PrepareOutcome, AdapterError> {
                if let Some((native_id, bytes)) = self
                    .stored_by_key
                    .lock()
                    .expect("lock")
                    .get(&plan.remote_key)
                {
                    return Ok(PrepareOutcome::Existing(Self::remote_obj(native_id, bytes)));
                }
                let n = self.uploads_started.fetch_add(1, Ordering::SeqCst);
                let upload_id = format!("mixed-sess-{n}");
                self.staging
                    .lock()
                    .expect("lock")
                    .insert(upload_id.clone(), Vec::new());
                Ok(PrepareOutcome::Session(UploadSession {
                    native_object_id: format!("mixed-obj-{}", plan.content_object_id),
                    native_upload_id: upload_id,
                    expires_at_unix_ms: None,
                }))
            }

            async fn upload_part(
                &self,
                _plan: &UploadPlan,
                session: &UploadSession,
                part: &PlannedPart,
                mut body: PartBody,
            ) -> std::result::Result<UploadedPartReceipt, AdapterError> {
                let mut buf = Vec::new();
                body.read_to_end(&mut buf)
                    .await
                    .map_err(|_| AdapterError::Rejected(FailureClass::LocalIoFailed))?;
                self.staging
                    .lock()
                    .expect("lock")
                    .get_mut(&session.native_upload_id)
                    .expect("session")
                    .extend_from_slice(&buf);
                Ok(UploadedPartReceipt {
                    number: part.number,
                    bytes: buf.len() as u64,
                    sha256: hex::encode(Sha256::digest(&buf)),
                    provider_part_identity: Some(format!("etag-{}", part.number)),
                })
            }

            async fn inspect_session(
                &self,
                _plan: &UploadPlan,
                _session: &UploadSession,
            ) -> std::result::Result<SessionObservation, AdapterError> {
                Err(AdapterError::Rejected(FailureClass::ProviderUnavailable))
            }

            async fn complete(
                &self,
                plan: &UploadPlan,
                session: &UploadSession,
                _receipts: &[UploadedPartReceipt],
            ) -> std::result::Result<RemoteObject, AdapterError> {
                let bytes = self
                    .staging
                    .lock()
                    .expect("lock")
                    .remove(&session.native_upload_id)
                    .expect("staged");
                let native_id = session.native_object_id.clone();
                self.seed(plan.remote_key.clone(), native_id.clone(), bytes.clone());
                Ok(Self::remote_obj(&native_id, &bytes))
            }

            async fn stat_exact_key(
                &self,
                plan: &UploadPlan,
            ) -> std::result::Result<RemoteStat, AdapterError> {
                self.stat_calls.fetch_add(1, Ordering::SeqCst);
                if self
                    .mismatched_keys
                    .lock()
                    .expect("lock")
                    .contains(&plan.remote_key)
                {
                    return Ok(RemoteStat::Mismatch);
                }
                if let Some((native_id, bytes)) = self
                    .stored_by_key
                    .lock()
                    .expect("lock")
                    .get(&plan.remote_key)
                {
                    return Ok(RemoteStat::Present(Self::remote_obj(native_id, bytes)));
                }
                Ok(RemoteStat::Absent)
            }

            async fn read_range(
                &self,
                object: &RemoteObject,
                offset: u64,
                length: u64,
            ) -> std::result::Result<RangeRead, AdapterError> {
                if let Some(evict_key) = self.evict_key_on_read.lock().expect("lock").take() {
                    self.stored_by_key.lock().expect("lock").remove(&evict_key);
                }
                if let Some((seed_key, seed_id, seed_bytes)) =
                    self.seed_on_read.lock().expect("lock").take()
                {
                    self.seed(seed_key, seed_id, seed_bytes);
                }
                let guard = self.stored_by_id.lock().expect("lock");
                let bytes = guard
                    .get(&object.native_id)
                    .ok_or(AdapterError::Rejected(FailureClass::RemoteIdentityChanged))?;
                let start = usize::try_from(offset).expect("offset");
                let len = usize::try_from(length).expect("length");
                Ok(RangeRead {
                    offset,
                    total_object_bytes: bytes.len() as u64,
                    body: bytes[start..start + len].to_vec(),
                })
            }
        }

        let d = digest();
        let adapter = MixedAdapter::new();
        let obj1_content = object_content(&d, 1, 3_333);
        let obj1_digest = hex::encode(Sha256::digest(&obj1_content));
        adapter.seed(
            format!("Carrack/destinations/aliyun-primary/objects/standalone/{obj1_digest}"),
            "obj-existing-1".to_owned(),
            obj1_content,
        );

        // Obj 0 absent (6_666) + Obj 1 present (3_333) + Obj 2 absent (6_668) = 16_667 > 15_000.
        let unviable_err =
            run_transfer_with_adapter(&adapter, &spec(), &d, None, None, Some(15_000))
                .await
                .expect_err("unviable mixed upload+adopt attempt must abort before first session");
        assert_eq!(
            classify_transfer_error(&unviable_err),
            "resource_budget_exceeded"
        );
        assert_eq!(adapter.uploads_started.load(Ordering::SeqCst), 0);

        // Seed Obj 2 as well: Obj 0 absent (6_666) + Obj 1 present (3_333) + Obj 2 present (3_334) = 13_333.
        let obj2_content = object_content(&d, 2, 3_334);
        let obj2_digest = hex::encode(Sha256::digest(&obj2_content));
        adapter.seed(
            format!("Carrack/destinations/aliyun-primary/objects/standalone/{obj2_digest}"),
            "obj-existing-2".to_owned(),
            obj2_content,
        );
        // F7: Remote collision on obj 2 MUST fail fast with remote_identity_changed
        // BEFORE opening any upload session for obj 0!
        let colliding = MixedAdapter::new();
        colliding
            .mismatched_keys
            .lock()
            .expect("lock")
            .insert(format!(
                "Carrack/destinations/aliyun-primary/objects/standalone/{obj2_digest}"
            ));
        let coll_err = run_transfer_with_adapter(&colliding, &spec(), &d, None, None, Some(19_999))
            .await
            .expect_err("F7: preflight must reject RemoteStat::Mismatch before opening sessions");
        assert_eq!(
            classify_transfer_error(&coll_err),
            "remote_identity_changed"
        );
        assert_eq!(colliding.uploads_started.load(Ordering::SeqCst), 0);

        adapter.stat_calls.store(0, Ordering::SeqCst);
        let mixed_ok = run_transfer_with_adapter(&adapter, &spec(), &d, None, None, Some(13_333))
            .await
            .expect("viable mixed attempt (1 upload + 2 adoptions = 13_333) must succeed");
        assert_eq!(
            mixed_ok["content_objects"].as_array().map(Vec::len),
            Some(3)
        );
        assert_eq!(adapter.uploads_started.load(Ordering::SeqCst), 1);
        assert_eq!(
            adapter.stat_calls.load(Ordering::SeqCst),
            5,
            "F9: initial scan (3) + O(1) current-entry revalidations (2) must remain linear O(N)"
        );

        // F9 revalidation: verify an 8-object tight-budget run stays linear (8 + 7 = 15, NOT 36)
        // and if a later cached object disappears mid-run, revalidation catches it immediately.
        let mut spec8 = spec();
        spec8["expected_bytes"] = json!(8_000);
        spec8["expected_content_objects"] = json!(8);
        let adapter8 = MixedAdapter::new();
        let mut keys8 = Vec::new();
        for idx in 0..8_u64 {
            let content = object_content(&d, idx, 1_000);
            let dig = hex::encode(Sha256::digest(&content));
            let key = format!("Carrack/destinations/aliyun-primary/objects/standalone/{dig}");
            adapter8.seed(key.clone(), format!("obj-8-{idx}"), content);
            keys8.push(key);
        }
        let ok8 = run_transfer_with_adapter(&adapter8, &spec8, &d, None, None, Some(8_000))
            .await
            .expect("8-object full-readback adoption at exact budget must succeed");
        assert_eq!(ok8["content_objects"].as_array().map(Vec::len), Some(8));
        assert_eq!(adapter8.uploads_started.load(Ordering::SeqCst), 0);
        assert_eq!(
            adapter8.stat_calls.load(Ordering::SeqCst),
            15,
            "F9: 8-object resume must stay O(N) (8 initial + 7 revalidations = 15, not 36)"
        );

        // F9 remote-change revalidation: evict obj 1 right after obj 0 is read;
        // obj 1's revalidation detects RemoteStat::Absent, updates its cost to
        // upload+readback (2_000), and aborts before opening any upload session!
        *adapter8.evict_key_on_read.lock().expect("lock") = Some(keys8[1].clone());
        let drifted_err = run_transfer_with_adapter(&adapter8, &spec8, &d, None, None, Some(8_000))
            .await
            .expect_err(
                "F9: cached entry deleted mid-run must revalidate and reject before upload",
            );
        assert_eq!(
            classify_transfer_error(&drifted_err),
            "resource_budget_exceeded"
        );
        assert_eq!(adapter8.uploads_started.load(Ordering::SeqCst), 0);

        // G7: Three equal-sized objects initially priced as [adopt, upload, adopt]
        // with exact budget = 4 * len (1000 + 2000 + 1000 = 4000). When object 2
        // disappears during object 0's readback, object 1 MUST refresh future
        // required adoption entry #2 BEFORE opening an upload session and reject!
        let mut spec3 = spec();
        spec3["expected_bytes"] = json!(3_000);
        spec3["expected_content_objects"] = json!(3);
        let g7_adapter = MixedAdapter::new();
        let c0 = object_content(&d, 0, 1_000);
        let k0 = format!(
            "Carrack/destinations/aliyun-primary/objects/standalone/{}",
            hex::encode(Sha256::digest(&c0))
        );
        g7_adapter.seed(k0, "g7-obj-0".to_owned(), c0);
        let c2 = object_content(&d, 2, 1_000);
        let k2 = format!(
            "Carrack/destinations/aliyun-primary/objects/standalone/{}",
            hex::encode(Sha256::digest(&c2))
        );
        g7_adapter.seed(k2.clone(), "g7-obj-2".to_owned(), c2);
        *g7_adapter.evict_key_on_read.lock().expect("lock") = Some(k2);
        let g7_err = run_transfer_with_adapter(&g7_adapter, &spec3, &d, None, None, Some(4_000))
            .await
            .expect_err("G7: vanished future required adoption must block opening upload session");
        assert_eq!(classify_transfer_error(&g7_err), "resource_budget_exceeded");
        assert_eq!(
            g7_adapter.uploads_started.load(Ordering::SeqCst),
            0,
            "G7: runner must NOT open an upload session for obj 1 after obj 2 vanished"
        );

        // H8: Three equal objects initially priced as [adopt, adopt, upload] with
        // exact budget = 4 * len (1000 + 1000 + 2000 = 4000). During object 0's
        // readback, object 1 disappears AND object 2 becomes adoptable! Refreshing
        // object 2's stale absence makes the attempt fit (1000 + 2000 + 1000 = 4000)!
        let h8_adapter = MixedAdapter::new();
        let first_payload = object_content(&d, 0, 1_000);
        let first_remote_key = format!(
            "Carrack/destinations/aliyun-primary/objects/standalone/{}",
            hex::encode(Sha256::digest(&first_payload))
        );
        h8_adapter.seed(first_remote_key, "h8-obj-0".to_owned(), first_payload);
        let second_payload = object_content(&d, 1, 1_000);
        let second_remote_key = format!(
            "Carrack/destinations/aliyun-primary/objects/standalone/{}",
            hex::encode(Sha256::digest(&second_payload))
        );
        h8_adapter.seed(
            second_remote_key.clone(),
            "h8-obj-1".to_owned(),
            second_payload,
        );
        let third_payload = object_content(&d, 2, 1_000);
        let third_remote_key = format!(
            "Carrack/destinations/aliyun-primary/objects/standalone/{}",
            hex::encode(Sha256::digest(&third_payload))
        );
        *h8_adapter.evict_key_on_read.lock().expect("lock") = Some(second_remote_key);
        *h8_adapter.seed_on_read.lock().expect("lock") =
            Some((third_remote_key, "h8-obj-2".to_owned(), third_payload));
        let h8_ok = run_transfer_with_adapter(&h8_adapter, &spec3, &d, None, None, Some(4_000))
            .await
            .expect("H8: refreshing stale future absence must recover viable transfer");
        assert_eq!(h8_ok["content_objects"].as_array().map(Vec::len), Some(3));
        assert_eq!(h8_adapter.uploads_started.load(Ordering::SeqCst), 1);

        // H1 & H7: External lock bound to exact (task_id, attempt, lease_token).
        let state_dir = tempfile::tempdir().expect("tempdir");
        let external_lock = state_dir.path().join(".canary-attempt.lock");
        let attempt_dir = state_dir.path().join("task-1-1");
        let lease_file = state_dir.path().join("active-lease.json");
        let result_file = attempt_dir.join("result.json");
        let ckpt_file = attempt_dir.join("progress.json");
        fs::create_dir_all(&attempt_dir).expect("mkdir attempt");
        fs::write(
            &lease_file,
            br#"{"task_id":"task-1","attempt":1,"lease_token":"tok-1"}"#,
        )
        .expect("write lease");
        fs::write(&result_file, br#"{"schema":"ok"}"#).expect("write result");

        // H1: Active exact lease + existing result.json MUST return AlreadyCompleted!
        let h1_adapter = MixedAdapter::new();
        let guard = AttemptExecutionGuard {
            lock_path: &external_lock,
            attempt_root: &attempt_dir,
            lease_path: &lease_file,
            expected_task_id: "task-1",
            expected_attempt: 1,
            expected_lease_token: "tok-1",
            result_path: &result_file,
            lock_holder: None,
        };
        let h1_err = run_transfer_with_adapter_guarded(
            &h1_adapter,
            &spec3,
            &d,
            Some(&ckpt_file),
            Some(guard),
            None,
            Some(4_000),
        )
        .await
        .expect_err("H1: waiting runner observing result.json must return AlreadyCompleted");
        assert!(
            matches!(
                h1_err.downcast_ref::<AttemptCoordinationError>(),
                Some(AttemptCoordinationError::AlreadyCompleted(p)) if p == &result_file
            ),
            "H1: must return typed AlreadyCompleted, not generic failure: {h1_err:?}"
        );
        assert_eq!(h1_adapter.stat_calls.load(Ordering::SeqCst), 0);

        // H7: Successor lease replacing active-lease.json MUST fail stale runner
        // with AttemptSuperseded even if stale attempt_dir exists!
        fs::remove_file(&result_file).expect("rm result");
        fs::write(
            &lease_file,
            br#"{"task_id":"task-2","attempt":1,"lease_token":"tok-successor"}"#,
        )
        .expect("write successor lease");
        let h7_err = run_transfer_with_adapter_guarded(
            &h1_adapter,
            &spec3,
            &d,
            Some(&ckpt_file),
            Some(guard),
            None,
            Some(4_000),
        )
        .await
        .expect_err("H7: successor lease must reject stale runner");
        assert!(matches!(
            h7_err.downcast_ref::<AttemptCoordinationError>(),
            Some(AttemptCoordinationError::AttemptSuperseded)
        ));
        assert_eq!(h1_adapter.stat_calls.load(Ordering::SeqCst), 0);
        assert_eq!(h1_adapter.uploads_started.load(Ordering::SeqCst), 0);

        // I6: Persisted runtime timeout and terminal-failure markers MUST return
        // AlreadyTimedOut / AlreadyFailed under lock without running any provider I/O!
        fs::write(
            &lease_file,
            br#"{"task_id":"task-1","attempt":1,"lease_token":"tok-1"}"#,
        )
        .expect("restore lease");
        fs::write(
            attempt_dir.join("runtime-budget.json"),
            br#"{"task_id":"task-1","attempt":1,"started_server_now_ms":1,"runtime_deadline_ms":2,"timed_out":true}"#,
        )
        .expect("write timed out budget");
        let i6_timeout_err = run_transfer_with_adapter_guarded(
            &h1_adapter,
            &spec3,
            &d,
            Some(&ckpt_file),
            Some(guard),
            None,
            Some(4_000),
        )
        .await
        .expect_err("I6: persisted timeout must block transfer");
        assert!(matches!(
            i6_timeout_err.downcast_ref::<AttemptCoordinationError>(),
            Some(AttemptCoordinationError::AlreadyTimedOut)
        ));
        fs::remove_file(attempt_dir.join("runtime-budget.json")).expect("rm budget");
        fs::write(
            attempt_dir.join("terminal-failure.json"),
            br#"{"task_id":"task-1","attempt":1,"failure_class":"resource_budget_exceeded"}"#,
        )
        .expect("write terminal failure");
        let i6_fail_err = run_transfer_with_adapter_guarded(
            &h1_adapter,
            &spec3,
            &d,
            Some(&ckpt_file),
            Some(guard),
            None,
            Some(4_000),
        )
        .await
        .expect_err("I6: persisted terminal failure must block transfer");
        assert!(matches!(
            i6_fail_err.downcast_ref::<AttemptCoordinationError>(),
            Some(AttemptCoordinationError::AlreadyFailed(c)) if c == "resource_budget_exceeded"
        ));
        assert_eq!(h1_adapter.stat_calls.load(Ordering::SeqCst), 0);

        // I10: A fenced checkpoint guard after attempt_dir removal MUST fail
        // with AttemptSuperseded and NEVER recreate attempt_dir!
        fs::remove_dir_all(&attempt_dir).expect("remove retired attempt dir");
        let fenced_guard = OwnedAttemptGuard::from_ref(guard);
        assert!(matches!(
            fenced_guard
                .verify_active()
                .expect_err("I10: retired attempt dir must fail fence")
                .downcast_ref::<AttemptCoordinationError>(),
            Some(AttemptCoordinationError::AttemptSuperseded)
        ));
        assert!(!attempt_dir.exists());
    }
}
