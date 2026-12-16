//! Shared executor identity, enrollment, and signed-request primitives.

pub mod command_inbox;
pub mod command_socket;

use std::{
    fs::{self, OpenOptions},
    io::Write as _,
    os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use p256::elliptic_curve::Generate as _;
use p256::{
    ecdsa::{Signature, SigningKey, signature::Signer as _},
    pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _, EncodePublicKey as _, LineEnding},
};
use reqwest::{Client, Method, Request, Response, Url};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Persistent executor P-256 private identity.
pub struct ExecutorPrivateKey {
    signing_key: SigningKey,
}

impl ExecutorPrivateKey {
    /// Loads an existing root-only PKCS#8 PEM identity.
    ///
    /// # Errors
    ///
    /// Returns an error when the file or P-256 key is invalid or insufficiently private.
    pub fn load(path: &Path) -> Result<Self, Error> {
        let pem = read_root_only(path)?;
        let signing_key =
            SigningKey::from_pkcs8_pem(pem.trim()).map_err(|_| Error::InvalidPrivateKey)?;
        Ok(Self { signing_key })
    }

    /// Loads an identity from systemd's read-only service credential mount.
    ///
    /// # Errors
    ///
    /// Returns an error unless the path is an exact root-owned credential below
    /// `CREDENTIALS_DIRECTORY` with no write or world permissions.
    pub fn load_systemd_credential(path: &Path) -> Result<Self, Error> {
        let directory = std::env::var_os("CREDENTIALS_DIRECTORY").ok_or(Error::InvalidKeyPath)?;
        if path.parent() != Some(Path::new(&directory)) {
            return Err(Error::InvalidKeyPath);
        }
        let metadata = fs::metadata(path)?;
        let mode = metadata.permissions().mode();
        if !metadata.is_file() || metadata.uid() != 0 || mode & 0o222 != 0 || mode & 0o007 != 0 {
            return Err(Error::UnsafePrivateKeyPermissions);
        }
        let pem = Zeroizing::new(fs::read_to_string(path)?);
        if pem.trim().is_empty() {
            return Err(Error::InvalidPrivateKey);
        }
        let signing_key =
            SigningKey::from_pkcs8_pem(pem.trim()).map_err(|_| Error::InvalidPrivateKey)?;
        Ok(Self { signing_key })
    }

    /// Loads an identity or atomically creates a new root-only one without replacement.
    ///
    /// # Errors
    ///
    /// Returns an error for unsafe paths, I/O, or key encoding failures.
    pub fn load_or_generate(path: &Path) -> Result<Self, Error> {
        if path.exists() {
            return Self::load(path);
        }
        let parent = path.parent().ok_or(Error::InvalidKeyPath)?;
        fs::create_dir_all(parent)?;
        let signing_key = SigningKey::generate();
        let pem = signing_key
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|_| Error::InvalidPrivateKey)?;
        let partial = parent.join(format!(".executor-key-{}.partial", Uuid::new_v4().simple()));
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&partial)?;
        output.write_all(pem.as_bytes())?;
        output.sync_all()?;
        drop(output);
        fs::hard_link(&partial, path)?;
        fs::remove_file(&partial)?;
        sync_parent(path)?;
        Ok(Self { signing_key })
    }

    /// Returns canonical DER SPKI encoded as standard padded base64.
    ///
    /// # Errors
    ///
    /// Returns an error if public-key encoding fails.
    pub fn public_key_spki_base64(&self) -> Result<String, Error> {
        let der = self
            .signing_key
            .verifying_key()
            .to_public_key_der()
            .map_err(|_| Error::InvalidPrivateKey)?;
        Ok(STANDARD.encode(der.as_bytes()))
    }

    /// Binds this key to one active executor generation.
    ///
    /// # Errors
    ///
    /// Returns an error for unsafe executor identity.
    pub fn signer(
        self,
        executor_id: String,
        executor_generation: u64,
    ) -> Result<ExecutorSigner, Error> {
        if !safe_executor_id(&executor_id) || executor_generation == 0 {
            return Err(Error::InvalidExecutorIdentity);
        }
        Ok(ExecutorSigner {
            signing_key: self.signing_key,
            executor_id,
            executor_generation,
        })
    }
}

/// P-256 signer bound to exactly one executor generation.
#[derive(Clone)]
pub struct ExecutorSigner {
    signing_key: SigningKey,
    executor_id: String,
    executor_generation: u64,
}

impl ExecutorSigner {
    /// Signs exact request bytes with a fresh nonce and current timestamp.
    ///
    /// # Errors
    ///
    /// Returns an error if the local clock cannot produce a safe Unix timestamp.
    pub fn sign(
        &self,
        method: &str,
        path_and_query: &str,
        body: &[u8],
    ) -> Result<SignedRequest, Error> {
        let timestamp_ms = unix_millis(SystemTime::now())?;
        let nonce = Uuid::new_v4().simple().to_string();
        let body_sha256_hex = hex::encode(Sha256::digest(body));
        let canonical = canonical_request(
            method,
            path_and_query,
            &self.executor_id,
            self.executor_generation,
            timestamp_ms,
            &nonce,
            &body_sha256_hex,
        );
        let signature: Signature = self.signing_key.sign(canonical.as_bytes());
        Ok(SignedRequest {
            executor_id: self.executor_id.clone(),
            executor_generation: self.executor_generation,
            timestamp_ms,
            nonce,
            body_sha256_hex,
            signature_base64url: URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        })
    }

    /// Signs exact request bytes with V2 in-place replay bitmap coordinates
    /// (`boot_epoch`, `seq`) and caller-provided timestamp (immune to clock skew).
    ///
    /// # Errors
    ///
    /// Returns an error if `boot_epoch` or `seq` is zero.
    pub fn sign_v2(
        &self,
        boot_epoch: u64,
        seq: u64,
        timestamp_ms: u64,
        method: &str,
        path_and_query: &str,
        body: &[u8],
    ) -> Result<SignedRequestV2, Error> {
        if boot_epoch == 0 || seq == 0 {
            return Err(Error::InvalidExecutorIdentity);
        }
        let body_sha256_hex = hex::encode(Sha256::digest(body));
        let canonical = format!(
            "carrack-executor-request-v2\n{}\n{path_and_query}\n{}\n{}\n{boot_epoch}\n{seq}\n{timestamp_ms}\n{body_sha256_hex}",
            method.to_ascii_uppercase(),
            self.executor_id,
            self.executor_generation,
        );
        let signature: Signature = self.signing_key.sign(canonical.as_bytes());
        Ok(SignedRequestV2 {
            executor_id: self.executor_id.clone(),
            executor_generation: self.executor_generation,
            boot_epoch,
            seq,
            timestamp_ms,
            body_sha256_hex,
            signature_base64url: URL_SAFE_NO_PAD.encode(signature.to_bytes()),
        })
    }
}

/// V2 replay-bitmap Carrack executor authentication headers for one exact request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedRequestV2 {
    /// Registered executor identity.
    pub executor_id: String,
    /// Active executor generation.
    pub executor_generation: u64,
    /// Monotonic executor boot epoch (`>= 1`).
    pub boot_epoch: u64,
    /// Monotonic per-boot sequence number (`>= 1`).
    pub seq: u64,
    /// Diagnostic request timestamp in milliseconds (not clock-skew gated).
    pub timestamp_ms: u64,
    /// SHA-256 of the exact body bytes.
    pub body_sha256_hex: String,
    /// Raw P-256 `r || s` signature encoded as unpadded base64url.
    pub signature_base64url: String,
}

/// Carrack executor authentication headers for one exact request.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedRequest {
    /// Registered executor identity.
    pub executor_id: String,
    /// Active executor generation.
    pub executor_generation: u64,
    /// Unix request time in milliseconds.
    pub timestamp_ms: u64,
    /// One-time random request nonce.
    pub nonce: String,
    /// SHA-256 of the exact body bytes.
    pub body_sha256_hex: String,
    /// Raw P-256 `r || s` signature encoded as unpadded base64url.
    pub signature_base64url: String,
}

const MAX_D1_SAFE_SEQ: u64 = 9_007_199_254_740_991;

/// Default local safety margin subtracted from server lease grants before
/// stopping work monotonically.
pub const DEFAULT_LEASE_SAFETY_MARGIN_MS: u64 = 30_000;

/// Compute the bounded local safety margin for a lease grant duration.
#[must_use]
pub fn lease_hard_stop_margin_ms(granted_or_requested_ms: u64) -> u64 {
    DEFAULT_LEASE_SAFETY_MARGIN_MS.min((granted_or_requested_ms / 4).max(2_000))
}

/// Parse the authoritative server timestamp header (`carrack-server-time-ms`)
/// returned on `:lease`, `:claim`, and `:renew` responses.
#[must_use]
pub fn parse_server_time_header(headers: &reqwest::header::HeaderMap) -> Option<u64> {
    headers
        .get("carrack-server-time-ms")
        .and_then(|value| value.to_str().ok())
        .and_then(|raw| raw.trim().parse::<u64>().ok())
}

/// Monotonic execution and renewal schedule anchored to the instant captured
/// BEFORE sending `:claim`, `:lease`, or `:renew`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LeaseWindow {
    /// Monotonic instant at which execution MUST stop unless extended by a renewal.
    pub hard_stop: tokio::time::Instant,
    /// Monotonic instant at which the next renewal attempt should run (anchored
    /// to `request_started_at`, not response arrival).
    pub next_renewal_at: tokio::time::Instant,
    /// Effective server-granted duration in milliseconds.
    pub granted_ms: u64,
}

/// Deterministic testable core of [`compute_monotonic_hard_stop`].
///
/// Uses authoritative `server_now_ms` whenever available so host wall-clock
/// skew cannot extend execution past a server-capped lease expiry, and rejects
/// (`None`) whenever `hard_stop <= now` (for example after slow request RTT or
/// pre-work setup).
#[must_use]
pub fn compute_monotonic_hard_stop_at(
    request_started_at: tokio::time::Instant,
    now: tokio::time::Instant,
    server_now_ms: Option<u64>,
    local_wall_now_ms: u64,
    lease_expires_at_ms: u64,
    task_deadline_ms: u64,
    requested_lease_duration_ms: u64,
) -> Option<LeaseWindow> {
    let effective_expiry_ms = lease_expires_at_ms.min(task_deadline_ms);
    let reference_now_ms = server_now_ms.unwrap_or(local_wall_now_ms);
    let granted_ms = effective_expiry_ms
        .saturating_sub(reference_now_ms)
        .min(requested_lease_duration_ms);
    let margin_ms = lease_hard_stop_margin_ms(granted_ms);
    let usable_ms = granted_ms.checked_sub(margin_ms).filter(|ms| *ms > 0)?;
    let hard_stop = request_started_at + Duration::from_millis(usable_ms);
    if hard_stop <= now {
        return None;
    }
    let next_renewal_at = (request_started_at + lease_renewal_interval(granted_ms)).min(hard_stop);
    Some(LeaseWindow {
        hard_stop,
        next_renewal_at,
        granted_ms,
    })
}

/// Compute a conservative monotonic lease window anchored to the monotonic
/// instant captured BEFORE sending `:claim`, `:lease`, or `:renew`.
///
/// Rejects (`None`) whenever the remaining budget does not exceed the safety
/// margin OR the monotonic `hard_stop` has already elapsed by the current instant.
#[must_use]
pub fn compute_monotonic_hard_stop(
    request_started_at: tokio::time::Instant,
    server_now_ms: Option<u64>,
    local_wall_now_ms: u64,
    lease_expires_at_ms: u64,
    task_deadline_ms: u64,
    requested_lease_duration_ms: u64,
) -> Option<LeaseWindow> {
    compute_monotonic_hard_stop_at(
        request_started_at,
        tokio::time::Instant::now(),
        server_now_ms,
        local_wall_now_ms,
        lease_expires_at_ms,
        task_deadline_ms,
        requested_lease_duration_ms,
    )
}

/// Compute the renewal sleep interval from the actual granted lease duration.
#[must_use]
pub fn lease_renewal_interval(granted_ms: u64) -> Duration {
    Duration::from_millis((granted_ms / 3).max(1_000))
}

/// Publishes an extended monotonic hard-stop deadline ONLY if the previous
/// monotonic safety cutoff has not already elapsed.
///
/// Returns `false` if the previous cutoff was reached or passed before the
/// renewal could publish, preventing a late renewal from reviving an elapsed
/// local hard stop.
#[must_use]
pub fn publish_monotonic_hard_stop_extension(
    deadline_tx: &tokio::sync::watch::Sender<tokio::time::Instant>,
    next_hard_stop: tokio::time::Instant,
) -> bool {
    let now = tokio::time::Instant::now();
    if next_hard_stop <= now {
        return false;
    }
    let mut accepted = false;
    deadline_tx.send_if_modified(|current| {
        if now >= *current {
            false
        } else {
            *current = next_hard_stop;
            accepted = true;
            true
        }
    });
    accepted
}

/// Sleep strictly on the monotonic clock until the watched hard-stop deadline
/// elapses without being extended by a fresh server lease renewal.
///
/// Gives an elapsed local hard stop strict priority over a ready renewal and
/// rejects any renewal update observed at or after the previous monotonic cutoff.
pub async fn wait_for_monotonic_hard_stop(
    mut deadline_rx: tokio::sync::watch::Receiver<tokio::time::Instant>,
) {
    let mut deadline = *deadline_rx.borrow_and_update();
    loop {
        if tokio::time::Instant::now() >= deadline {
            return;
        }
        let sleep = tokio::time::sleep_until(deadline);
        tokio::pin!(sleep);
        tokio::select! {
            biased;
            () = &mut sleep => return,
            changed = deadline_rx.changed() => {
                if tokio::time::Instant::now() >= deadline {
                    return;
                }
                if changed.is_err() {
                    tokio::time::sleep_until(deadline).await;
                    return;
                }
                deadline = *deadline_rx.borrow_and_update();
            }
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct HostBootIdentity {
    boot_id: Option<String>,
    boot_btime: Option<String>,
}

impl HostBootIdentity {
    fn matches_persisted(&self, previous: &PersistedReplayState) -> bool {
        if let (Some(curr_id), Some(prev_id)) =
            (self.boot_id.as_deref(), previous.host_boot_id.as_deref())
        {
            if curr_id != prev_id {
                return false;
            }
            if let (Some(curr_bt), Some(prev_bt)) = (
                self.boot_btime.as_deref(),
                previous.host_boot_btime.as_deref(),
            ) {
                return curr_bt == prev_bt;
            }
            return true;
        }
        // R2-17: When one sibling client lacks /proc/sys/kernel/random/boot_id
        // visibility and falls back to /proc/stat btime, compare the shared
        // host_boot_btime so alternating siblings stay on the same boot_epoch.
        if let (Some(curr_bt), Some(prev_bt)) = (
            self.boot_btime.as_deref(),
            previous.host_boot_btime.as_deref(),
        ) {
            return curr_bt == prev_bt;
        }
        if let (Some(curr_bt), Some(prev_id)) =
            (self.boot_btime.as_deref(), previous.host_boot_id.as_deref())
            && prev_id == curr_bt
        {
            return true;
        }
        false
    }
}

#[derive(serde::Deserialize, serde::Serialize)]
struct PersistedReplayState {
    boot_epoch: u64,
    #[serde(default)]
    seq: u64,
    #[serde(default)]
    host_boot_id: Option<String>,
    #[serde(default)]
    host_boot_btime: Option<String>,
}

fn parse_proc_stat_btime(raw: &str) -> Option<String> {
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("btime ") {
            let trimmed = rest.trim();
            if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Some(format!("proc-stat-btime:{trimmed}"));
            }
        }
    }
    None
}

fn resolve_host_boot_identity_from(
    boot_id_path: &Path,
    proc_stat_path: &Path,
) -> Result<HostBootIdentity, Error> {
    let boot_id = fs::read_to_string(boot_id_path)
        .ok()
        .map(|raw| raw.trim().to_owned())
        .filter(|s| !s.is_empty());
    let boot_btime = fs::read_to_string(proc_stat_path)
        .ok()
        .and_then(|raw| parse_proc_stat_btime(&raw));
    if boot_id.is_none() && boot_btime.is_none() {
        return Err(Error::HostBootIdUnavailable);
    }
    Ok(HostBootIdentity {
        boot_id,
        boot_btime,
    })
}

#[cfg(test)]
fn resolve_host_boot_id_from(boot_id_path: &Path, proc_stat_path: &Path) -> Result<String, Error> {
    let ident = resolve_host_boot_identity_from(boot_id_path, proc_stat_path)?;
    ident
        .boot_id
        .or(ident.boot_btime)
        .ok_or(Error::HostBootIdUnavailable)
}

fn current_host_boot_identity() -> Result<HostBootIdentity, Error> {
    resolve_host_boot_identity_from(
        Path::new("/proc/sys/kernel/random/boot_id"),
        Path::new("/proc/stat"),
    )
}

struct ReplayWindowInner {
    path: PathBuf,
    lock_path: PathBuf,
    last_boot_epoch: u64,
}

fn replay_lock_path(path: &Path) -> Result<PathBuf, Error> {
    let parent = path.parent().ok_or(Error::InvalidKeyPath)?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or(Error::InvalidKeyPath)?;
    Ok(parent.join(format!(".{name}.lock")))
}

fn read_replay_state_locked(path: &Path) -> Result<PersistedReplayState, Error> {
    if !path.exists() {
        return Ok(PersistedReplayState {
            boot_epoch: 0,
            seq: 0,
            host_boot_id: None,
            host_boot_btime: None,
        });
    }
    let raw = fs::read_to_string(path)?;
    serde_json::from_str(&raw).map_err(|_| Error::InvalidPrivateKey)
}

fn write_replay_state_locked(path: &Path, state: &PersistedReplayState) -> Result<(), Error> {
    let parent = path.parent().ok_or(Error::InvalidKeyPath)?;
    let encoded = serde_json::to_vec(state).map_err(|_| Error::InvalidPrivateKey)?;
    let tmp_path = parent.join(format!(".replay-epoch-{}.tmp", Uuid::new_v4().simple()));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&tmp_path)?;
    file.write_all(&encoded)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp_path, path)?;
    sync_parent(path)?;
    Ok(())
}

fn acquire_replay_lock(lock_path: &Path) -> Result<fs::File, Error> {
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(lock_path)?;
    lock_file.lock()?;
    Ok(lock_file)
}

/// Durable, clock-independent `(boot_epoch, seq)` allocator for V2 in-place
/// executor replay-bitmap authentication.
///
/// Serializes BOTH boot-epoch advancement (`open_next_boot`) and sequence
/// allocation (`next_coordinate`) across threads AND concurrent OS processes
/// via an exclusive POSIX advisory lock on a sibling `.lock` file plus atomic
/// write-fsync-rename updates, preventing duplicate coordinates or boot-epoch
/// regressions even when multiple agent subcommands share one state file.
#[derive(Clone)]
pub struct ReplayWindowStore {
    inner: Arc<Mutex<ReplayWindowInner>>,
}

impl ReplayWindowStore {
    /// Opens or joins the active host boot's shared replay epoch so starting a
    /// second V2 client (such as a one-shot `heartbeat`) alongside a running
    /// agent shares the same `boot_epoch` with strictly monotonic `seq`
    /// allocation instead of bumping `boot_epoch` and fencing in-flight
    /// requests. Advances `boot_epoch` automatically once per OS host boot
    /// (detected via `/proc/sys/kernel/random/boot_id`).
    ///
    /// # Errors
    ///
    /// Returns an error if no verified host-boot identity can be read, the
    /// parent directory cannot be created, the state file is corrupt, or
    /// locking/fsync fails. Never falls back to silent per-process epoch bumps.
    pub fn open_or_join_boot(path: &Path) -> Result<Self, Error> {
        let identity = current_host_boot_identity()?;
        Self::open_with_boot_identity(path, &identity)
    }

    /// Opens or joins the replay state bound to an explicit host boot identity.
    ///
    /// Joining the same `host_boot_id` preserves `(boot_epoch, seq)` and shares
    /// process-safe monotonic sequence allocation; observing a new
    /// `host_boot_id` (or exhausted sequence space) atomically advances
    /// `boot_epoch` and resets `seq` to `0`.
    ///
    /// # Errors
    ///
    /// Returns an error if the parent directory cannot be created, the state
    /// file is corrupt, or locking/fsync fails.
    pub fn open_with_host_boot_id(path: &Path, host_boot_id: &str) -> Result<Self, Error> {
        if host_boot_id.trim().is_empty() {
            return Err(Error::InvalidExecutorIdentity);
        }
        Self::open_with_boot_identity(
            path,
            &HostBootIdentity {
                boot_id: Some(host_boot_id.to_owned()),
                boot_btime: None,
            },
        )
    }

    fn open_with_boot_identity(path: &Path, identity: &HostBootIdentity) -> Result<Self, Error> {
        let parent = path.parent().ok_or(Error::InvalidKeyPath)?;
        fs::create_dir_all(parent)?;
        let lock_path = replay_lock_path(path)?;
        let _lock = acquire_replay_lock(&lock_path)?;
        let previous = read_replay_state_locked(path)?;
        // R3-8: Refuse to open a legacy UUID-only persisted state from a
        // btime-only client; without a shared field, opening would bump
        // boot_epoch and fence in-flight UUID-visible clients on the same boot.
        // A UUID-visible startup enriches host_boot_btime in place first.
        if previous.boot_epoch > 0
            && identity.boot_id.is_none()
            && previous.host_boot_btime.is_none()
            && previous
                .host_boot_id
                .as_deref()
                .is_some_and(|id| !id.starts_with("proc-stat-btime:"))
        {
            return Err(Error::HostBootIdUnavailable);
        }
        let boot_epoch = if previous.boot_epoch > 0
            && identity.matches_persisted(&previous)
            && previous.seq < MAX_D1_SAFE_SEQ
        {
            let merged_id = previous
                .host_boot_id
                .clone()
                .or_else(|| identity.boot_id.clone());
            let merged_btime = previous
                .host_boot_btime
                .clone()
                .or_else(|| identity.boot_btime.clone());
            if merged_id != previous.host_boot_id || merged_btime != previous.host_boot_btime {
                write_replay_state_locked(
                    path,
                    &PersistedReplayState {
                        boot_epoch: previous.boot_epoch,
                        seq: previous.seq,
                        host_boot_id: merged_id,
                        host_boot_btime: merged_btime,
                    },
                )?;
            }
            previous.boot_epoch
        } else {
            let next_epoch = previous
                .boot_epoch
                .checked_add(1)
                .ok_or(Error::InvalidExecutorIdentity)?;
            write_replay_state_locked(
                path,
                &PersistedReplayState {
                    boot_epoch: next_epoch,
                    seq: 0,
                    host_boot_id: identity.boot_id.clone(),
                    host_boot_btime: identity.boot_btime.clone(),
                },
            )?;
            next_epoch
        };
        Ok(Self {
            inner: Arc::new(Mutex::new(ReplayWindowInner {
                path: path.to_path_buf(),
                lock_path,
                last_boot_epoch: boot_epoch,
            })),
        })
    }

    /// Opens or creates the durable replay state file and atomically advances
    /// `boot_epoch` by one (resetting `seq` to `0`) under an exclusive OS lock.
    ///
    /// # Errors
    ///
    /// Returns an error if the parent directory cannot be created, the state
    /// file is corrupt, or locking/fsync fails.
    pub fn open_next_boot(path: &Path) -> Result<Self, Error> {
        let parent = path.parent().ok_or(Error::InvalidKeyPath)?;
        fs::create_dir_all(parent)?;
        let lock_path = replay_lock_path(path)?;
        let _lock = acquire_replay_lock(&lock_path)?;
        let previous = read_replay_state_locked(path)?;
        let boot_epoch = previous
            .boot_epoch
            .checked_add(1)
            .ok_or(Error::InvalidExecutorIdentity)?;
        let identity = current_host_boot_identity().ok();
        write_replay_state_locked(
            path,
            &PersistedReplayState {
                boot_epoch,
                seq: 0,
                host_boot_id: identity.as_ref().and_then(|i| i.boot_id.clone()),
                host_boot_btime: identity.as_ref().and_then(|i| i.boot_btime.clone()),
            },
        )?;
        Ok(Self {
            inner: Arc::new(Mutex::new(ReplayWindowInner {
                path: path.to_path_buf(),
                lock_path,
                last_boot_epoch: boot_epoch,
            })),
        })
    }

    /// Returns the most recently observed persisted boot epoch.
    #[must_use]
    pub fn boot_epoch(&self) -> u64 {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Ok(_lock) = acquire_replay_lock(&guard.lock_path)
            && let Ok(state) = read_replay_state_locked(&guard.path)
            && state.boot_epoch >= guard.last_boot_epoch
        {
            return state.boot_epoch;
        }
        guard.last_boot_epoch
    }

    /// Allocates and durably commits the next strictly monotonic
    /// `(boot_epoch, seq)` coordinate under the shared exclusive OS lock.
    ///
    /// # Errors
    ///
    /// Returns an error if the state file cannot be locked/updated or `seq`
    /// reaches the D1 safe-integer ceiling without a new boot epoch.
    pub fn next_coordinate(&self) -> Result<(u64, u64), Error> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _lock = acquire_replay_lock(&guard.lock_path)?;
        let mut state = read_replay_state_locked(&guard.path)?;
        if state.boot_epoch < guard.last_boot_epoch {
            return Err(Error::InvalidExecutorIdentity);
        }
        let next_seq = state
            .seq
            .checked_add(1)
            .filter(|seq| *seq > 0 && *seq <= MAX_D1_SAFE_SEQ)
            .ok_or(Error::InvalidExecutorIdentity)?;
        state.seq = next_seq;
        write_replay_state_locked(&guard.path, &state)?;
        guard.last_boot_epoch = state.boot_epoch;
        Ok((state.boot_epoch, next_seq))
    }

    /// Allocates the next monotonic `(boot_epoch, seq)` pair on Tokio's blocking
    /// thread pool so contended POSIX file locks or fsync latency never stall
    /// async timers or monotonic lease hard-stop guards.
    ///
    /// # Errors
    ///
    /// Returns an error if the blocking task is cancelled or coordinate
    /// allocation fails.
    pub async fn next_coordinate_async(&self) -> Result<(u64, u64), Error> {
        let store = self.clone();
        tokio::task::spawn_blocking(move || store.next_coordinate())
            .await
            .map_err(|_| {
                Error::Io(std::io::Error::other(
                    "replay coordinate allocation task cancelled",
                ))
            })?
    }
}

/// Bounded HTTPS client that signs every request as one executor generation.
#[derive(Clone)]
pub struct SignedHttpClient {
    base_url: Url,
    signer: ExecutorSigner,
    replay_v2: Option<ReplayWindowStore>,
    client: Client,
}

impl SignedHttpClient {
    fn validate_endpoint(base_url: &Url) -> Result<(), Error> {
        let loopback_http = base_url.scheme() == "http"
            && base_url
                .host_str()
                .is_some_and(|host| matches!(host, "127.0.0.1" | "::1" | "localhost"));
        if (base_url.scheme() != "https" && !loopback_http)
            || base_url.host_str().is_none()
            || !base_url.username().is_empty()
            || base_url.password().is_some()
        {
            return Err(Error::InvalidControlEndpoint);
        }
        Ok(())
    }

    /// Creates a V1 nonce-signing control-plane client with bounded connect
    /// and response timeouts.
    ///
    /// # Errors
    ///
    /// Returns an error unless the endpoint is HTTPS — or plain HTTP on a
    /// loopback address for local development and pipeline verification —
    /// and contains no credentials.
    pub fn new(base_url: Url, signer: ExecutorSigner) -> Result<Self, Error> {
        Self::validate_endpoint(&base_url)?;
        Ok(Self {
            base_url,
            signer,
            replay_v2: None,
            client: Client::builder()
                .connect_timeout(Duration::from_secs(10))
                .read_timeout(Duration::from_secs(30))
                .build()?,
        })
    }

    /// Creates a V2 in-place replay-bitmap signing control-plane client backed
    /// by a durable, clock-independent [`ReplayWindowStore`].
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid endpoint or HTTP client failure.
    pub fn new_v2(
        base_url: Url,
        signer: ExecutorSigner,
        replay_store: ReplayWindowStore,
    ) -> Result<Self, Error> {
        Self::validate_endpoint(&base_url)?;
        Ok(Self {
            base_url,
            signer,
            replay_v2: Some(replay_store),
            client: Client::builder()
                .connect_timeout(Duration::from_secs(10))
                .read_timeout(Duration::from_secs(30))
                .build()?,
        })
    }

    fn build_with_coordinate(
        &self,
        method: Method,
        path_and_query: &str,
        content_type: Option<&str>,
        body: Vec<u8>,
        v2_coordinate: Option<(u64, u64)>,
    ) -> Result<Request, Error> {
        if !path_and_query.starts_with('/') || path_and_query.starts_with("//") {
            return Err(Error::InvalidRequestTarget);
        }
        let url = self
            .base_url
            .join(path_and_query)
            .map_err(|_| Error::InvalidRequestTarget)?;
        if url.origin() != self.base_url.origin() || url.fragment().is_some() {
            return Err(Error::InvalidRequestTarget);
        }
        let canonical_target = match url.query() {
            Some(query) => format!("{}?{query}", url.path()),
            None => url.path().to_owned(),
        };
        let mut request = if let Some((boot_epoch, seq)) = v2_coordinate {
            // V2 replay-bitmap mode is immune to host clock skew; fall back to
            // 0 if the local wall clock is uninitialized/pre-epoch.
            let timestamp_ms = unix_millis(SystemTime::now()).unwrap_or(0);
            let signed_v2 = self.signer.sign_v2(
                boot_epoch,
                seq,
                timestamp_ms,
                method.as_str(),
                &canonical_target,
                &body,
            )?;
            self.client
                .request(method, url)
                .header("carrack-executor-id", signed_v2.executor_id)
                .header("carrack-executor-generation", signed_v2.executor_generation)
                .header("carrack-boot-epoch", signed_v2.boot_epoch)
                .header("carrack-seq", signed_v2.seq)
                .header("carrack-timestamp", signed_v2.timestamp_ms)
                .header("carrack-body-sha256", signed_v2.body_sha256_hex)
                .header("carrack-signature", signed_v2.signature_base64url)
        } else {
            let signed = self
                .signer
                .sign(method.as_str(), &canonical_target, &body)?;
            self.client
                .request(method, url)
                .header("carrack-executor-id", signed.executor_id)
                .header("carrack-executor-generation", signed.executor_generation)
                .header("carrack-timestamp", signed.timestamp_ms)
                .header("carrack-nonce", signed.nonce)
                .header("carrack-body-sha256", signed.body_sha256_hex)
                .header("carrack-signature", signed.signature_base64url)
        };
        if let Some(value) = content_type {
            request = request.header("content-type", value);
        }
        Ok(request.body(body).build()?)
    }

    /// Builds a signed request whose canonical target exactly matches its URL.
    ///
    /// # Errors
    ///
    /// Returns an error for a non-absolute API path, invalid URL, clock, or headers.
    pub fn build(
        &self,
        method: Method,
        path_and_query: &str,
        content_type: Option<&str>,
        body: Vec<u8>,
    ) -> Result<Request, Error> {
        let v2_coordinate = self
            .replay_v2
            .as_ref()
            .map(ReplayWindowStore::next_coordinate)
            .transpose()?;
        self.build_with_coordinate(method, path_and_query, content_type, body, v2_coordinate)
    }

    /// Asynchronously builds a signed request, offloading V2 replay-state file
    /// locking and fsync onto Tokio's blocking pool so async timers remain responsive.
    ///
    /// # Errors
    ///
    /// Returns an error for a non-absolute API path, invalid URL, replay state
    /// failure, clock, or headers.
    pub async fn build_async(
        &self,
        method: Method,
        path_and_query: &str,
        content_type: Option<&str>,
        body: Vec<u8>,
    ) -> Result<Request, Error> {
        let v2_coordinate = match &self.replay_v2 {
            Some(store) => Some(store.next_coordinate_async().await?),
            None => None,
        };
        self.build_with_coordinate(method, path_and_query, content_type, body, v2_coordinate)
    }

    /// Builds and executes one signed request without blocking the async reactor
    /// on V2 replay-state locking or disk fsync.
    ///
    /// # Errors
    ///
    /// Returns an error for request construction or HTTP transport failure.
    pub async fn send(
        &self,
        method: Method,
        path_and_query: &str,
        content_type: Option<&str>,
        body: Vec<u8>,
    ) -> Result<Response, Error> {
        let request = self
            .build_async(method, path_and_query, content_type, body)
            .await?;
        Ok(self.client.execute(request).await?)
    }

    /// Builds one signed WebSocket upgrade target without opening a connection.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid path, endpoint, or local clock.
    pub fn websocket_upgrade(&self, path: &str) -> Result<(Url, SignedRequest), Error> {
        if !path.starts_with('/') || path.starts_with("//") {
            return Err(Error::InvalidRequestTarget);
        }
        let mut url = self
            .base_url
            .join(path)
            .map_err(|_| Error::InvalidRequestTarget)?;
        if url.origin() != self.base_url.origin() || url.fragment().is_some() {
            return Err(Error::InvalidRequestTarget);
        }
        url.set_scheme("wss")
            .map_err(|()| Error::InvalidControlEndpoint)?;
        let canonical_target = match url.query() {
            Some(query) => format!("{}?{query}", url.path()),
            None => url.path().to_owned(),
        };
        let signed = self.signer.sign("GET", &canonical_target, &[])?;
        Ok((url, signed))
    }
}

/// Builds the canonical request format verified by the control Worker.
#[must_use]
pub fn canonical_request(
    method: &str,
    path_and_query: &str,
    executor_id: &str,
    executor_generation: u64,
    timestamp_ms: u64,
    nonce: &str,
    body_sha256_hex: &str,
) -> String {
    format!(
        "carrack-executor-request-v1\n{}\n{path_and_query}\n{executor_id}\n{executor_generation}\n{timestamp_ms}\n{nonce}\n{body_sha256_hex}",
        method.to_uppercase()
    )
}

fn read_root_only(path: &Path) -> Result<Zeroizing<String>, Error> {
    let metadata = fs::metadata(path)?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
        return Err(Error::UnsafePrivateKeyPermissions);
    }
    let value = Zeroizing::new(fs::read_to_string(path)?);
    if value.trim().is_empty() {
        return Err(Error::InvalidPrivateKey);
    }
    Ok(value)
}

fn safe_executor_id(value: &str) -> bool {
    (3..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index != 0,
            _ => false,
        })
}

fn unix_millis(time: SystemTime) -> Result<u64, Error> {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .map_err(|_| Error::InvalidClock)?
        .as_millis()
        .try_into()
        .map_err(|_| Error::InvalidClock)
}

fn sync_parent(path: &Path) -> Result<(), Error> {
    let parent = path.parent().ok_or(Error::InvalidKeyPath)?;
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

/// Executor identity failure.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Private key path has no parent.
    #[error("invalid executor private key path")]
    InvalidKeyPath,
    /// Key file is accessible to group or other users.
    #[error("executor private key permissions are not root-only")]
    UnsafePrivateKeyPermissions,
    /// Private key is not PKCS#8 P-256 PEM.
    #[error("invalid executor P-256 private key")]
    InvalidPrivateKey,
    /// Executor ID or generation is unsafe.
    #[error("invalid executor identity")]
    InvalidExecutorIdentity,
    /// System clock cannot produce a valid Unix timestamp.
    #[error("invalid system clock")]
    InvalidClock,
    /// Control endpoint is not a credential-free HTTPS origin.
    #[error("invalid Carrack control endpoint")]
    InvalidControlEndpoint,
    /// Host boot identity could not be read from kernel procfs sources.
    #[error("unable to verify host boot identity for V2 replay epoch sharing")]
    HostBootIdUnavailable,
    /// Request target is not one safe same-origin absolute path and query.
    #[error("invalid Carrack request target")]
    InvalidRequestTarget,
    /// Local I/O failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// HTTP client construction, request building, or transport failed.
    #[error(transparent)]
    Http(#[from] reqwest::Error),
}

/// Best-effort parent directory fsync after an atomic rename so the directory
/// entry survives a sudden power loss.
pub fn sync_parent_dir(path: &Path) {
    let _ = sync_parent_dir_strict(path);
}

/// Strictly fsync the parent directory of `path` after an atomic rename so
/// terminal-marker persistence fails closed instead of reporting before durable.
///
/// # Errors
///
/// Returns an I/O error if opening or syncing the parent directory fails.
pub fn sync_parent_dir_strict(path: &Path) -> std::io::Result<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let dir = fs::File::open(parent)?;
    dir.sync_all()
}

/// Attempt-scoped lease renewal metadata persisted separately from the
/// immutable active lease file.
///
/// Storing renewal metadata under an attempt-specific path guarantees an
/// in-flight background flush can never resurrect a deleted terminal lease or
/// overwrite the bearer token of a subsequent claimed task.
#[derive(Clone, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
pub struct LeaseRenewalMetadata {
    /// Leased task identifier.
    pub task_id: String,
    /// Leased attempt number.
    pub attempt: u64,
    /// Latest server-granted lease expiry timestamp in epoch milliseconds.
    pub lease_expires_at_ms: u64,
    /// Authoritative server timestamp observed during renewal, if present.
    pub server_now_ms: Option<u64>,
}

/// Returns the attempt-specific path for optional background renewal metadata
/// under `<state_root>/lease-renewals/<task_id>-<attempt>.json`.
#[must_use]
pub fn attempt_lease_renewal_path(state_root: &Path, task_id: &str, attempt: u64) -> PathBuf {
    state_root
        .join("lease-renewals")
        .join(format!("{task_id}-{attempt}.json"))
}

/// Non-blocking latest-wins background lease metadata persister.
///
/// Periodic lease-metadata updates (`write` + `fsync` + `rename`) MUST NOT run
/// synchronously on the Tokio watchdog / `select!` task, and MUST target an
/// attempt-specific path rather than the shared immutable active lease file.
pub struct LeasePersister<T> {
    tx: tokio::sync::watch::Sender<Option<T>>,
    cancelled: Arc<std::sync::atomic::AtomicBool>,
}

impl<T> Drop for LeasePersister<T> {
    fn drop(&mut self) {
        self.cancelled
            .store(true, std::sync::atomic::Ordering::Release);
    }
}

impl<T> LeasePersister<T>
where
    T: Clone + Send + Sync + 'static,
{
    /// Spawns one serialized latest-wins background persistence worker on
    /// Tokio's blocking pool. Dropping the handle marks the persister cancelled
    /// so no subsequent enqueued write begins.
    pub fn spawn<F>(persist_fn: F) -> Self
    where
        F: Fn(T) -> anyhow::Result<()> + Send + Sync + 'static,
    {
        let (tx, mut rx) = tokio::sync::watch::channel::<Option<T>>(None);
        let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let worker_cancelled = Arc::clone(&cancelled);
        let persist_fn = Arc::new(persist_fn);
        tokio::spawn(async move {
            while rx.changed().await.is_ok() {
                if worker_cancelled.load(std::sync::atomic::Ordering::Acquire) {
                    break;
                }
                let snapshot = rx.borrow_and_update().clone();
                if let Some(value) = snapshot {
                    let f = Arc::clone(&persist_fn);
                    let flag = Arc::clone(&worker_cancelled);
                    let _ = tokio::task::spawn_blocking(move || {
                        if !flag.load(std::sync::atomic::Ordering::Acquire) {
                            let _ = (f)(value);
                        }
                    })
                    .await;
                }
            }
        });
        Self { tx, cancelled }
    }

    /// Enqueues the latest renewal metadata snapshot without awaiting disk I/O.
    pub fn enqueue(&self, value: T) {
        if !self.cancelled.load(std::sync::atomic::Ordering::Acquire) {
            self.tx.send_replace(Some(value));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_identity_is_private_stable_and_signs_worker_format() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("identity/key.pem");
        let first = ExecutorPrivateKey::load_or_generate(&path).unwrap();
        let public = first.public_key_spki_base64().unwrap();
        let signed = first
            .signer("tokyo-1".to_owned(), 3)
            .unwrap()
            .sign("POST", "/api/v1/executor-telemetry:report", b"{}")
            .unwrap();
        assert_eq!(signed.signature_base64url.len(), 86);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            ExecutorPrivateKey::load(&path)
                .unwrap()
                .public_key_spki_base64()
                .unwrap(),
            public
        );
    }

    #[test]
    fn canonical_request_matches_worker_vector() {
        assert_eq!(
            canonical_request(
                "post",
                "/api/v1/executors/tokyo-1/tasks/task_abc:lease?x=1",
                "tokyo-1",
                3,
                1234,
                "abcdefghijklmnopqrstuv",
                &"ab".repeat(32),
            ),
            [
                "carrack-executor-request-v1",
                "POST",
                "/api/v1/executors/tokyo-1/tasks/task_abc:lease?x=1",
                "tokyo-1",
                "3",
                "1234",
                "abcdefghijklmnopqrstuv",
                &"ab".repeat(32),
            ]
            .join("\n")
        );
    }

    #[test]
    fn signed_http_client_binds_the_normalized_target_and_exact_body() {
        let directory = tempfile::tempdir().unwrap();
        let signer = ExecutorPrivateKey::load_or_generate(&directory.path().join("key.pem"))
            .unwrap()
            .signer("tokyo-1".to_owned(), 3)
            .unwrap();
        let client =
            SignedHttpClient::new(Url::parse("https://control.example/base").unwrap(), signer)
                .unwrap();
        let request = client
            .build(
                Method::POST,
                "/api/v1/executor-telemetry:report?signal=logs",
                Some("application/json"),
                b"{}".to_vec(),
            )
            .unwrap();
        assert_eq!(
            request.url().as_str(),
            "https://control.example/api/v1/executor-telemetry:report?signal=logs"
        );
        assert_eq!(request.headers()["carrack-executor-id"], "tokyo-1");
        assert_eq!(request.headers()["carrack-executor-generation"], "3");
        assert_eq!(
            request.headers()["carrack-body-sha256"],
            hex::encode(Sha256::digest(b"{}"))
        );
        assert!(
            client
                .build(Method::GET, "//attacker.example/path", None, Vec::new())
                .is_err()
        );
    }

    #[test]
    fn replay_window_store_advances_boot_epoch_and_signs_v2_headers_without_nonce() {
        let directory = tempfile::tempdir().unwrap();
        let state_path = directory.path().join("state/replay-epoch.json");
        let first_boot = ReplayWindowStore::open_next_boot(&state_path).unwrap();
        assert_eq!(first_boot.boot_epoch(), 1);
        assert_eq!(first_boot.next_coordinate().unwrap(), (1, 1));
        assert_eq!(first_boot.next_coordinate().unwrap(), (1, 2));

        let second_boot = ReplayWindowStore::open_next_boot(&state_path).unwrap();
        assert_eq!(second_boot.boot_epoch(), 2);
        let signer = ExecutorPrivateKey::load_or_generate(&directory.path().join("key.pem"))
            .unwrap()
            .signer("tokyo-1".to_owned(), 3)
            .unwrap();
        let client = SignedHttpClient::new_v2(
            Url::parse("https://control.example/base").unwrap(),
            signer,
            second_boot,
        )
        .unwrap();
        let req = client
            .build(
                Method::POST,
                "/api/v1/executors/tokyo-1/observations",
                Some("application/json"),
                b"{}".to_vec(),
            )
            .unwrap();
        assert_eq!(req.headers().get("carrack-boot-epoch").unwrap(), "2");
        assert_eq!(req.headers().get("carrack-seq").unwrap(), "1");
        assert!(req.headers().get("carrack-nonce").is_none());
        assert!(req.headers().get("carrack-signature").is_some());
    }

    #[test]
    fn replay_window_store_serializes_concurrent_openers_and_allocations_without_duplicates() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay-state.json");
        let handles: Vec<_> = (0..6)
            .map(|_| {
                let p = path.clone();
                std::thread::spawn(move || {
                    let store = ReplayWindowStore::open_next_boot(&p).unwrap();
                    let mut coords = Vec::new();
                    for _ in 0..8 {
                        coords.push(store.next_coordinate().unwrap());
                    }
                    coords
                })
            })
            .collect();
        let mut all_coords = Vec::new();
        for handle in handles {
            all_coords.extend(handle.join().unwrap());
        }
        assert_eq!(all_coords.len(), 48);
        let unique: std::collections::BTreeSet<(u64, u64)> = all_coords.iter().copied().collect();
        assert_eq!(
            unique.len(),
            48,
            "concurrent V2 signers must never allocate duplicate (boot_epoch, seq) coordinates"
        );
        // After 6 boots, the final persisted boot_epoch must be exactly 6.
        let final_store = ReplayWindowStore::open_next_boot(&path).unwrap();
        assert_eq!(final_store.boot_epoch(), 7);
        assert_eq!(final_store.next_coordinate().unwrap(), (7, 1));
    }

    #[test]
    fn monotonic_hard_stop_uses_server_grant_and_ignores_slow_local_wall_clock() {
        let req_start = tokio::time::Instant::now();
        // Host wall clock is 1 hour slow (10_000 vs server 3_610_000),
        // caller requested 60s, but placement capped actual grant to 10s!
        let window = compute_monotonic_hard_stop_at(
            req_start,
            req_start + Duration::from_millis(1_500),
            Some(3_610_000),
            10_000,
            3_620_000,
            4_000_000,
            60_000,
        )
        .expect("10s server grant must produce a bounded monotonic window");
        assert_eq!(window.granted_ms, 10_000);
        assert_eq!(
            window.hard_stop.duration_since(req_start),
            Duration::from_millis(7_500),
            "slow local wall clock must NOT inflate a 10s server grant into 45s"
        );
        // R3-H5: next_renewal_at is anchored to request_started_at, not response arrival!
        assert_eq!(
            window.next_renewal_at.duration_since(req_start),
            Duration::from_millis(3_333)
        );

        // R3-H5: Already-elapsed window (now >= hard_stop) MUST be rejected!
        assert!(
            compute_monotonic_hard_stop_at(
                req_start,
                req_start + Duration::from_millis(7_500),
                Some(3_610_000),
                10_000,
                3_620_000,
                4_000_000,
                60_000,
            )
            .is_none()
        );
        assert!(
            compute_monotonic_hard_stop_at(
                req_start,
                req_start + Duration::from_secs(9),
                Some(3_610_000),
                10_000,
                3_620_000,
                4_000_000,
                60_000,
            )
            .is_none()
        );

        // Grant within safety margin (<= 2s) rejects immediately.
        assert!(
            compute_monotonic_hard_stop_at(
                req_start,
                req_start,
                Some(3_610_000),
                10_000,
                3_612_000,
                4_000_000,
                60_000,
            )
            .is_none()
        );
    }

    #[tokio::test]
    async fn replay_window_store_next_coordinate_async_does_not_block_tokio_reactor() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("replay-state.json");
        let store = ReplayWindowStore::open_next_boot(&state_path).unwrap();
        let lock_path = replay_lock_path(&state_path).unwrap();
        let held_lock = acquire_replay_lock(&lock_path).unwrap();

        let store_clone = store.clone();
        let alloc_task = tokio::spawn(async move { store_clone.next_coordinate_async().await });

        // Yield so spawn_blocking begins waiting on the held OS lock, then prove
        // a Tokio timer on this single-threaded current_thread runtime still fires promptly!
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            !alloc_task.is_finished(),
            "allocation should still be waiting on the held OS lock"
        );

        drop(held_lock);
        let coord = tokio::time::timeout(Duration::from_secs(2), alloc_task)
            .await
            .expect("allocation completes once lock is released")
            .unwrap()
            .unwrap();
        assert_eq!(coord, (1, 1));
    }

    #[test]
    fn replay_window_store_shares_boot_epoch_within_same_host_boot_and_advances_across_reboots() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("replay-state.json");

        let agent = ReplayWindowStore::open_with_host_boot_id(&path, "boot-uuid-1").unwrap();
        assert_eq!(agent.boot_epoch(), 1);
        assert_eq!(agent.next_coordinate().unwrap(), (1, 1));

        let heartbeat = ReplayWindowStore::open_with_host_boot_id(&path, "boot-uuid-1").unwrap();
        assert_eq!(heartbeat.boot_epoch(), 1);
        assert_eq!(heartbeat.next_coordinate().unwrap(), (1, 2));
        assert_eq!(agent.next_coordinate().unwrap(), (1, 3));

        let after_reboot = ReplayWindowStore::open_with_host_boot_id(&path, "boot-uuid-2").unwrap();
        assert_eq!(after_reboot.boot_epoch(), 2);
        assert_eq!(after_reboot.next_coordinate().unwrap(), (2, 1));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn late_renewal_cannot_revive_an_elapsed_monotonic_hard_stop() {
        let start = tokio::time::Instant::now();
        let initial_stop = start + Duration::from_millis(20);
        let (tx, _rx) = tokio::sync::watch::channel(initial_stop);

        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            !publish_monotonic_hard_stop_extension(&tx, initial_stop + Duration::from_secs(30)),
            "publisher must reject renewal extension at or after elapsed hard stop"
        );

        // Arm wait_for_monotonic_hard_stop, wait until the cutoff has elapsed on a
        // current_thread runtime while holding the thread briefly, then push a late
        // renewal BEFORE yielding to the waiter so BOTH sleep and changed() are ready!
        let base = tokio::time::Instant::now();
        let stop2 = base + Duration::from_millis(20);
        let (tx2, rx2) = tokio::sync::watch::channel(stop2);
        let waiter2 = tokio::spawn(wait_for_monotonic_hard_stop(rx2));
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_millis(30));
        tx2.send_replace(stop2 + Duration::from_mins(1));
        tokio::time::timeout(Duration::from_millis(100), waiter2)
            .await
            .expect("simultaneously ready late renewal must lose to elapsed hard stop")
            .unwrap();
    }

    #[tokio::test]
    async fn stalled_background_renewal_metadata_write_cannot_overwrite_next_active_lease() {
        let dir = tempfile::tempdir().unwrap();
        let active_lease_path = dir.path().join("active-lease.json");
        fs::write(&active_lease_path, r#"{"task_id":"task-1","bearer":"old"}"#).unwrap();

        let meta_path = attempt_lease_renewal_path(dir.path(), "task-1", 1);
        fs::create_dir_all(meta_path.parent().unwrap()).unwrap();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let release_rx = std::sync::Mutex::new(release_rx);
        let write_path = meta_path.clone();
        let persister = LeasePersister::spawn(move |meta: LeaseRenewalMetadata| {
            let _ = entered_tx.send(());
            let _ = release_rx
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(5));
            fs::write(&write_path, serde_json::to_vec(&meta)?)?;
            Ok(())
        });
        persister.enqueue(LeaseRenewalMetadata {
            task_id: "task-1".to_owned(),
            attempt: 1,
            lease_expires_at_ms: 9_999,
            server_now_ms: Some(1_000),
        });
        tokio::task::spawn_blocking(move || {
            entered_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        })
        .await
        .unwrap();

        drop(persister);
        fs::remove_file(&active_lease_path).unwrap();
        fs::write(&active_lease_path, r#"{"task_id":"task-2","bearer":"new"}"#).unwrap();

        let _ = release_tx.send(());
        tokio::time::sleep(Duration::from_millis(30)).await;

        assert_eq!(
            fs::read_to_string(&active_lease_path).unwrap(),
            r#"{"task_id":"task-2","bearer":"new"}"#,
            "stalled renewal flush for task-1 must never overwrite task-2 active-lease.json"
        );
    }

    #[test]
    fn unreadable_boot_id_uses_proc_stat_btime_or_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing-boot-id");
        let stat_path = dir.path().join("stat");
        fs::write(
            &stat_path,
            "cpu  1 2 3
btime 1795900000
processes 42
",
        )
        .unwrap();
        let resolved = resolve_host_boot_id_from(&missing, &stat_path).unwrap();
        assert_eq!(resolved, "proc-stat-btime:1795900000");

        let missing_stat = dir.path().join("missing-stat");
        let err = resolve_host_boot_id_from(&missing, &missing_stat).unwrap_err();
        assert!(matches!(err, Error::HostBootIdUnavailable));

        // R2-17: Sibling client with boot_id + btime and sibling with btime-only
        // on the SAME boot MUST share boot_epoch without oscillating; a new btime
        // (host reboot) MUST advance boot_epoch.
        let state_path = dir.path().join("replay-epoch.json");
        let full_boot = HostBootIdentity {
            boot_id: Some("uuid-boot-1".to_owned()),
            boot_btime: Some("proc-stat-btime:1700000123".to_owned()),
        };
        let btime_only = HostBootIdentity {
            boot_id: None,
            boot_btime: Some("proc-stat-btime:1700000123".to_owned()),
        };
        let next_boot = HostBootIdentity {
            boot_id: None,
            boot_btime: Some("proc-stat-btime:1700099999".to_owned()),
        };
        let w1 = ReplayWindowStore::open_with_boot_identity(&state_path, &full_boot).unwrap();
        let w2 = ReplayWindowStore::open_with_boot_identity(&state_path, &btime_only).unwrap();
        let w3 = ReplayWindowStore::open_with_boot_identity(&state_path, &full_boot).unwrap();
        assert_eq!(w1.boot_epoch(), 1);
        assert_eq!(
            w2.boot_epoch(),
            1,
            "btime-only sibling must stay on boot_epoch 1"
        );
        assert_eq!(
            w3.boot_epoch(),
            1,
            "alternating back to UUID sibling must stay on boot_epoch 1"
        );
        let w4 = ReplayWindowStore::open_with_boot_identity(&state_path, &next_boot).unwrap();
        assert_eq!(
            w4.boot_epoch(),
            2,
            "real host reboot with new btime must advance boot_epoch"
        );
    }

    #[test]
    fn btime_only_client_fails_closed_on_legacy_uuid_only_replay_state_until_enriched() {
        let dir = tempfile::tempdir().expect("tempdir");
        let legacy_path = dir.path().join("legacy-uuid-only-replay.json");
        fs::write(
            &legacy_path,
            r#"{"boot_epoch":7,"seq":4,"host_boot_id":"boot-legacy-uuid"}"#,
        )
        .expect("write legacy state");
        let btime_only = HostBootIdentity {
            boot_id: None,
            boot_btime: Some("proc-stat-btime:1700000123".to_owned()),
        };
        assert!(
            matches!(
                ReplayWindowStore::open_with_boot_identity(&legacy_path, &btime_only),
                Err(Error::HostBootIdUnavailable)
            ),
            "R3-8: btime-only client must fail closed on un-enriched legacy UUID-only state"
        );
        let unchanged: PersistedReplayState =
            serde_json::from_str(&fs::read_to_string(&legacy_path).expect("read legacy"))
                .expect("parse legacy");
        assert_eq!(unchanged.boot_epoch, 7);

        let uuid_and_btime = HostBootIdentity {
            boot_id: Some("boot-legacy-uuid".to_owned()),
            boot_btime: Some("proc-stat-btime:1700000123".to_owned()),
        };
        let enriched = ReplayWindowStore::open_with_boot_identity(&legacy_path, &uuid_and_btime)
            .expect("UUID+btime startup enriches legacy UUID-only state in place");
        assert_eq!(enriched.next_coordinate().expect("seq"), (7, 5));

        let joined_btime = ReplayWindowStore::open_with_boot_identity(&legacy_path, &btime_only)
            .expect("btime-only client joins enriched state on same boot_epoch");
        assert_eq!(joined_btime.next_coordinate().expect("seq"), (7, 6));
    }
}
