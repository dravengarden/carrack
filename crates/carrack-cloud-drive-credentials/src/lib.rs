//! Hawk-local encrypted credential persistence for cloud-drive adapters.
//!
//! The vault stores only provider credential material. Control-plane state,
//! task payloads, logs, and metrics receive [`CredentialMetadata`] instead.
//! State replacement is lock-serialized, authenticated, atomically renamed,
//! and durably synchronized before a rotation is reported as committed.

#![forbid(unsafe_code)]

use aes_gcm::aead::{Aead as _, AeadCore as _, KeyInit as _, OsRng, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use fs2::FileExt as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use thiserror::Error;
use zeroize::{Zeroize as _, Zeroizing};

/// Authenticated envelope schema written to Hawk private state.
pub const CREDENTIAL_ENVELOPE_SCHEMA: &str = "carrack-cloud-drive-credential-envelope/v1";
/// Encrypted provider-state schema.
pub const CREDENTIAL_STATE_SCHEMA: &str = "carrack-cloud-drive-credential-state/v1";

const ALGORITHM: &str = "aes-256-gcm";
const KEY_BYTES: usize = 32;
const MAXIMUM_SECRET_BYTES: usize = 64 * 1024;
const MAXIMUM_ENVELOPE_BYTES: usize = 512 * 1024;
const MAXIMUM_IDENTITY_BYTES: usize = 256;

/// Stable non-secret identity bound into authenticated encryption.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CredentialIdentity {
    /// Statically compiled provider adapter kind.
    pub provider_kind: String,
    /// Registered logical backup destination.
    pub destination_id: String,
    /// Immutable destination authorization and capability generation.
    pub destination_generation: String,
}

impl CredentialIdentity {
    /// Constructs and validates one credential identity.
    ///
    /// # Errors
    ///
    /// Returns [`CredentialVaultError::InvalidInput`] for empty, unbounded, or
    /// unsafe identity components.
    pub fn new(
        provider_kind: impl Into<String>,
        destination_id: impl Into<String>,
        destination_generation: impl Into<String>,
    ) -> Result<Self, CredentialVaultError> {
        let identity = Self {
            provider_kind: provider_kind.into(),
            destination_id: destination_id.into(),
            destination_generation: destination_generation.into(),
        };
        identity.validate()?;
        Ok(identity)
    }

    fn validate(&self) -> Result<(), CredentialVaultError> {
        validate_identity("provider kind", &self.provider_kind)?;
        validate_identity("destination id", &self.destination_id)?;
        validate_identity("destination generation", &self.destination_generation)
    }
}

/// AEAD key supplied by a systemd credential.
///
/// This type deliberately implements neither `Debug` nor serialization.
pub struct VaultKey(Zeroizing<[u8; KEY_BYTES]>);

impl VaultKey {
    /// Wraps exactly 256 bits of key material.
    #[must_use]
    pub fn new(bytes: [u8; KEY_BYTES]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Reads a root-managed binary systemd credential.
    ///
    /// # Errors
    ///
    /// Rejects symlinks, non-regular files, permissive file modes, and values
    /// whose length is not exactly 32 bytes.
    pub fn read_systemd_credential(path: &Path) -> Result<Self, CredentialVaultError> {
        let metadata = secure_regular_file(path, "inspect vault key")?;
        if metadata.len() != KEY_BYTES as u64 {
            return Err(CredentialVaultError::InvalidKey);
        }
        let mut bytes =
            Zeroizing::new(fs::read(path).map_err(|source| CredentialVaultError::Io {
                operation: "read vault key",
                source,
            })?);
        let key: [u8; KEY_BYTES] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| CredentialVaultError::InvalidKey)?;
        bytes.zeroize();
        Ok(Self::new(key))
    }

    fn expose(&self) -> &[u8; KEY_BYTES] {
        &self.0
    }
}

/// Zeroizing opaque provider credential bytes.
///
/// This type deliberately implements neither `Debug`, `Clone`, nor
/// serialization.
pub struct SecretMaterial(Zeroizing<Vec<u8>>);

impl SecretMaterial {
    /// Constructs bounded non-empty secret material.
    ///
    /// # Errors
    ///
    /// Rejects empty or excessively large values.
    pub fn new(bytes: Vec<u8>) -> Result<Self, CredentialVaultError> {
        validate_secret(&bytes)?;
        Ok(Self(Zeroizing::new(bytes)))
    }

    /// Exposes the value only to the local credential protocol implementation.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        self.0.as_slice()
    }

    fn into_inner(mut self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(std::mem::take(&mut *self.0))
    }
}

/// Non-secret state suitable for health observations and audit evidence.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CredentialMetadata {
    /// Stable credential identity.
    pub identity: CredentialIdentity,
    /// Monotonic state revision.
    pub revision: u64,
    /// Last durable state update in Unix milliseconds.
    pub updated_at_unix_ms: i64,
    /// Whether a provider rotation awaits a successful probe.
    pub candidate_pending: bool,
    /// Whether one prior active value remains available for bounded recovery.
    pub previous_retained: bool,
    /// SHA-256 of the encrypted envelope, never of plaintext credential bytes.
    pub revision_digest: String,
}

/// Decrypted Hawk-local snapshot.
///
/// This type deliberately implements neither `Debug`, `Clone`, nor
/// serialization.
pub struct CredentialSnapshot {
    identity: CredentialIdentity,
    revision: u64,
    updated_at_unix_ms: i64,
    active: SecretMaterial,
    candidate: Option<SecretMaterial>,
    previous: Option<SecretMaterial>,
    revision_digest: String,
}

impl CredentialSnapshot {
    /// Stable non-secret destination identity.
    #[must_use]
    pub fn identity(&self) -> &CredentialIdentity {
        &self.identity
    }

    /// Monotonic state revision used for compare-and-swap writes.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Current active provider credential.
    #[must_use]
    pub const fn active(&self) -> &SecretMaterial {
        &self.active
    }

    /// Candidate returned by a provider rotation but not yet promoted.
    #[must_use]
    pub const fn candidate(&self) -> Option<&SecretMaterial> {
        self.candidate.as_ref()
    }

    /// Immediately previous active value retained for bounded recovery.
    #[must_use]
    pub const fn previous(&self) -> Option<&SecretMaterial> {
        self.previous.as_ref()
    }

    /// Returns only non-secret health and audit metadata.
    #[must_use]
    pub fn metadata(&self) -> CredentialMetadata {
        CredentialMetadata {
            identity: self.identity.clone(),
            revision: self.revision,
            updated_at_unix_ms: self.updated_at_unix_ms,
            candidate_pending: self.candidate.is_some(),
            previous_retained: self.previous.is_some(),
            revision_digest: self.revision_digest.clone(),
        }
    }
}

/// Lock-serialized encrypted credential file.
pub struct CredentialVault {
    state_path: PathBuf,
    lock_path: PathBuf,
    key: VaultKey,
    identity: CredentialIdentity,
}

impl CredentialVault {
    /// Binds a vault to one exact state path, key, and destination generation.
    ///
    /// # Errors
    ///
    /// Rejects an unsafe identity or a missing, symlinked, or permissively
    /// accessible parent directory.
    pub fn new(
        state_path: impl Into<PathBuf>,
        key: VaultKey,
        identity: CredentialIdentity,
    ) -> Result<Self, CredentialVaultError> {
        identity.validate()?;
        let state_path = state_path.into();
        if state_path.file_name().is_none() {
            return Err(CredentialVaultError::InvalidInput("vault state path"));
        }
        let parent = state_path
            .parent()
            .ok_or(CredentialVaultError::InvalidInput("vault parent path"))?;
        secure_private_directory(parent)?;
        let mut lock_name = state_path
            .file_name()
            .ok_or(CredentialVaultError::InvalidInput("vault state path"))?
            .to_os_string();
        lock_name.push(".lock");
        let lock_path = state_path.with_file_name(lock_name);
        Ok(Self {
            state_path,
            lock_path,
            key,
            identity,
        })
    }

    /// Returns the exact non-secret identity bound to this vault.
    #[must_use]
    pub const fn identity(&self) -> &CredentialIdentity {
        &self.identity
    }

    /// Creates the initial active provider credential without overwrite.
    ///
    /// # Errors
    ///
    /// Returns `Conflict` when state already exists and otherwise propagates
    /// validation, encryption, and durable-write failures.
    pub fn initialize(
        &self,
        active: SecretMaterial,
        now_unix_ms: i64,
    ) -> Result<CredentialMetadata, CredentialVaultError> {
        validate_now(now_unix_ms)?;
        self.with_lock(|| {
            if self
                .state_path
                .try_exists()
                .map_err(|source| CredentialVaultError::Io {
                    operation: "inspect credential state",
                    source,
                })?
            {
                return Err(CredentialVaultError::Conflict);
            }
            let state = PlainState {
                schema: CREDENTIAL_STATE_SCHEMA.to_owned(),
                identity: self.identity.clone(),
                revision: 1,
                updated_at_unix_ms: now_unix_ms,
                active: active.into_inner(),
                candidate: None,
                previous: None,
            };
            self.write_state(&state)
        })
    }

    /// Authenticates and decrypts the current credential state.
    ///
    /// # Errors
    ///
    /// Fails closed for missing, corrupt, unauthenticated, wrong-identity, or
    /// insecurely permissioned state.
    pub fn load(&self) -> Result<CredentialSnapshot, CredentialVaultError> {
        self.with_lock(|| self.load_unlocked())
    }

    /// Durably stages a provider-returned refresh credential for validation.
    ///
    /// A newer candidate may replace an older pending candidate after a
    /// successful provider refresh, but the active value is retained until an
    /// explicit promotion. An identical active value is a no-op.
    ///
    /// # Errors
    ///
    /// Enforces compare-and-swap revision and identity checks.
    pub fn stage_candidate(
        &self,
        expected_revision: u64,
        candidate: SecretMaterial,
        now_unix_ms: i64,
    ) -> Result<CredentialMetadata, CredentialVaultError> {
        validate_now(now_unix_ms)?;
        self.with_lock(|| {
            let (mut state, digest) = self.decrypt_state()?;
            ensure_revision(&state, expected_revision)?;
            if candidate.expose() == state.active.as_slice() {
                return Ok(metadata(&state, digest));
            }
            if state
                .previous
                .as_ref()
                .is_some_and(|previous| candidate.expose() == previous.as_slice())
            {
                return Err(CredentialVaultError::InvalidInput(
                    "candidate reuses previous credential",
                ));
            }
            state.candidate = Some(candidate.into_inner());
            state.revision = next_revision(state.revision)?;
            state.updated_at_unix_ms = now_unix_ms;
            self.write_state(&state)
        })
    }

    /// Promotes a successfully probed candidate and retains the former active
    /// value as the single bounded previous slot.
    ///
    /// # Errors
    ///
    /// Enforces compare-and-swap revision and requires a pending candidate.
    pub fn promote_candidate(
        &self,
        expected_revision: u64,
        now_unix_ms: i64,
    ) -> Result<CredentialMetadata, CredentialVaultError> {
        validate_now(now_unix_ms)?;
        self.with_lock(|| {
            let (mut state, _) = self.decrypt_state()?;
            ensure_revision(&state, expected_revision)?;
            let candidate = state
                .candidate
                .take()
                .ok_or(CredentialVaultError::NoPendingCandidate)?;
            let active = std::mem::replace(&mut state.active, candidate);
            state.previous = Some(active);
            state.revision = next_revision(state.revision)?;
            state.updated_at_unix_ms = now_unix_ms;
            self.write_state(&state)
        })
    }

    fn with_lock<T>(
        &self,
        operation: impl FnOnce() -> Result<T, CredentialVaultError>,
    ) -> Result<T, CredentialVaultError> {
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&self.lock_path)
            .map_err(|source| CredentialVaultError::Io {
                operation: "open credential lock",
                source,
            })?;
        validate_secure_metadata(&lock.metadata().map_err(|source| CredentialVaultError::Io {
            operation: "inspect credential lock",
            source,
        })?)?;
        lock.lock_exclusive()
            .map_err(|source| CredentialVaultError::Io {
                operation: "lock credential state",
                source,
            })?;
        operation()
    }

    fn load_unlocked(&self) -> Result<CredentialSnapshot, CredentialVaultError> {
        let (mut state, revision_digest) = self.decrypt_state()?;
        let active = SecretMaterial(std::mem::take(&mut state.active));
        let candidate = state
            .candidate
            .as_mut()
            .map(|value| SecretMaterial(std::mem::take(value)));
        let previous = state
            .previous
            .as_mut()
            .map(|value| SecretMaterial(std::mem::take(value)));
        Ok(CredentialSnapshot {
            identity: state.identity,
            revision: state.revision,
            updated_at_unix_ms: state.updated_at_unix_ms,
            active,
            candidate,
            previous,
            revision_digest,
        })
    }

    fn decrypt_state(&self) -> Result<(PlainState, String), CredentialVaultError> {
        secure_regular_file(&self.state_path, "inspect credential state")?;
        let envelope_bytes = read_bounded(&self.state_path)?;
        let revision_digest = sha256_hex(&envelope_bytes);
        let envelope: Envelope = serde_json::from_slice(&envelope_bytes)
            .map_err(|_| CredentialVaultError::CorruptEnvelope)?;
        envelope.validate(&self.identity)?;
        let nonce_bytes = base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(&envelope.nonce)
            .map_err(|_| CredentialVaultError::CorruptEnvelope)?;
        let nonce: [u8; 12] = nonce_bytes
            .as_slice()
            .try_into()
            .map_err(|_| CredentialVaultError::CorruptEnvelope)?;
        let ciphertext = base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(&envelope.ciphertext)
            .map_err(|_| CredentialVaultError::CorruptEnvelope)?;
        if ciphertext.is_empty() || ciphertext.len() > MAXIMUM_ENVELOPE_BYTES {
            return Err(CredentialVaultError::CorruptEnvelope);
        }
        let cipher = Aes256Gcm::new_from_slice(self.key.expose())
            .map_err(|_| CredentialVaultError::InvalidKey)?;
        let aad = envelope.aad()?;
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: &ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| CredentialVaultError::AuthenticationFailed)?,
        );
        if plaintext.len() > MAXIMUM_ENVELOPE_BYTES {
            return Err(CredentialVaultError::CorruptState);
        }
        let state: PlainState =
            serde_json::from_slice(&plaintext).map_err(|_| CredentialVaultError::CorruptState)?;
        state.validate(&self.identity, &envelope)?;
        Ok((state, revision_digest))
    }

    fn write_state(&self, state: &PlainState) -> Result<CredentialMetadata, CredentialVaultError> {
        state.validate_fields()?;
        let envelope_header = EnvelopeHeader {
            schema: CREDENTIAL_ENVELOPE_SCHEMA,
            algorithm: ALGORITHM,
            identity: &state.identity,
            revision: state.revision,
            updated_at_unix_ms: state.updated_at_unix_ms,
        };
        let aad =
            serde_json::to_vec(&envelope_header).map_err(|_| CredentialVaultError::Encoding)?;
        let plaintext =
            Zeroizing::new(serde_json::to_vec(state).map_err(|_| CredentialVaultError::Encoding)?);
        if plaintext.len() > MAXIMUM_ENVELOPE_BYTES {
            return Err(CredentialVaultError::InvalidInput("credential state size"));
        }
        let cipher = Aes256Gcm::new_from_slice(self.key.expose())
            .map_err(|_| CredentialVaultError::InvalidKey)?;
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: &plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| CredentialVaultError::Encoding)?;
        let envelope = Envelope {
            schema: CREDENTIAL_ENVELOPE_SCHEMA.to_owned(),
            algorithm: ALGORITHM.to_owned(),
            identity: state.identity.clone(),
            revision: state.revision,
            updated_at_unix_ms: state.updated_at_unix_ms,
            nonce: base64::engine::general_purpose::STANDARD_NO_PAD.encode(nonce),
            ciphertext: base64::engine::general_purpose::STANDARD_NO_PAD.encode(ciphertext),
        };
        let mut encoded =
            serde_json::to_vec(&envelope).map_err(|_| CredentialVaultError::Encoding)?;
        encoded.push(b'\n');
        if encoded.len() > MAXIMUM_ENVELOPE_BYTES {
            return Err(CredentialVaultError::InvalidInput(
                "credential envelope size",
            ));
        }
        atomic_write(&self.state_path, &encoded)?;
        let digest = sha256_hex(&encoded);
        Ok(metadata(state, digest))
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PlainState {
    schema: String,
    identity: CredentialIdentity,
    revision: u64,
    updated_at_unix_ms: i64,
    active: Zeroizing<Vec<u8>>,
    candidate: Option<Zeroizing<Vec<u8>>>,
    previous: Option<Zeroizing<Vec<u8>>>,
}

impl PlainState {
    fn validate(
        &self,
        expected_identity: &CredentialIdentity,
        envelope: &Envelope,
    ) -> Result<(), CredentialVaultError> {
        self.validate_fields()?;
        if &self.identity != expected_identity
            || self.identity != envelope.identity
            || self.revision != envelope.revision
            || self.updated_at_unix_ms != envelope.updated_at_unix_ms
        {
            return Err(CredentialVaultError::IdentityMismatch);
        }
        Ok(())
    }

    fn validate_fields(&self) -> Result<(), CredentialVaultError> {
        if self.schema != CREDENTIAL_STATE_SCHEMA || self.revision == 0 {
            return Err(CredentialVaultError::CorruptState);
        }
        self.identity.validate()?;
        validate_now(self.updated_at_unix_ms)?;
        validate_secret(&self.active)?;
        if let Some(candidate) = &self.candidate {
            validate_secret(candidate)?;
        }
        if let Some(previous) = &self.previous {
            validate_secret(previous)?;
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    schema: String,
    algorithm: String,
    identity: CredentialIdentity,
    revision: u64,
    updated_at_unix_ms: i64,
    nonce: String,
    ciphertext: String,
}

impl Envelope {
    fn validate(&self, expected_identity: &CredentialIdentity) -> Result<(), CredentialVaultError> {
        if self.schema != CREDENTIAL_ENVELOPE_SCHEMA
            || self.algorithm != ALGORITHM
            || self.revision == 0
            || self.identity != *expected_identity
            || self.nonce.len() > 64
            || self.ciphertext.len() > MAXIMUM_ENVELOPE_BYTES
        {
            return Err(CredentialVaultError::CorruptEnvelope);
        }
        self.identity.validate()?;
        validate_now(self.updated_at_unix_ms)
    }

    fn aad(&self) -> Result<Vec<u8>, CredentialVaultError> {
        serde_json::to_vec(&EnvelopeHeader {
            schema: &self.schema,
            algorithm: &self.algorithm,
            identity: &self.identity,
            revision: self.revision,
            updated_at_unix_ms: self.updated_at_unix_ms,
        })
        .map_err(|_| CredentialVaultError::Encoding)
    }
}

#[derive(Serialize)]
struct EnvelopeHeader<'a> {
    schema: &'a str,
    algorithm: &'a str,
    identity: &'a CredentialIdentity,
    revision: u64,
    updated_at_unix_ms: i64,
}

/// Closed safe credential persistence failures.
#[derive(Debug, Error)]
pub enum CredentialVaultError {
    /// Input violates a public non-secret bound.
    #[error("invalid credential vault input: {0}")]
    InvalidInput(&'static str),
    /// Master key does not contain exactly 256 bits.
    #[error("invalid credential vault key")]
    InvalidKey,
    /// State already exists or compare-and-swap revision is stale.
    #[error("credential vault state conflict")]
    Conflict,
    /// No staged rotation can be promoted.
    #[error("credential vault has no pending candidate")]
    NoPendingCandidate,
    /// File or embedded identities do not match the bound destination.
    #[error("credential vault identity mismatch")]
    IdentityMismatch,
    /// Encrypted envelope is malformed or outside bounds.
    #[error("credential vault envelope is corrupt")]
    CorruptEnvelope,
    /// Authenticated decryption failed.
    #[error("credential vault authentication failed")]
    AuthenticationFailed,
    /// Decrypted state is malformed or violates bounds.
    #[error("credential vault state is corrupt")]
    CorruptState,
    /// Parent or state permissions are not private.
    #[error("credential vault filesystem permissions are unsafe")]
    UnsafePermissions,
    /// Local encoding or encryption failed without exposing material.
    #[error("credential vault encoding failed")]
    Encoding,
    /// Bounded local filesystem operation failed.
    #[error("credential vault I/O failed during {operation}: {source}")]
    Io {
        /// Safe operation label.
        operation: &'static str,
        /// Underlying local error.
        #[source]
        source: std::io::Error,
    },
}

fn validate_identity(name: &'static str, value: &str) -> Result<(), CredentialVaultError> {
    if value.is_empty()
        || value.len() > MAXIMUM_IDENTITY_BYTES
        || !value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':' | b'/')
        })
    {
        return Err(CredentialVaultError::InvalidInput(name));
    }
    Ok(())
}

fn validate_secret(value: &[u8]) -> Result<(), CredentialVaultError> {
    if value.is_empty() || value.len() > MAXIMUM_SECRET_BYTES {
        return Err(CredentialVaultError::InvalidInput("secret material"));
    }
    Ok(())
}

fn validate_now(now_unix_ms: i64) -> Result<(), CredentialVaultError> {
    if now_unix_ms <= 0 {
        return Err(CredentialVaultError::InvalidInput("update time"));
    }
    Ok(())
}

fn ensure_revision(state: &PlainState, expected: u64) -> Result<(), CredentialVaultError> {
    if state.revision != expected {
        return Err(CredentialVaultError::Conflict);
    }
    Ok(())
}

fn next_revision(revision: u64) -> Result<u64, CredentialVaultError> {
    revision
        .checked_add(1)
        .ok_or(CredentialVaultError::CorruptState)
}

fn metadata(state: &PlainState, revision_digest: String) -> CredentialMetadata {
    CredentialMetadata {
        identity: state.identity.clone(),
        revision: state.revision,
        updated_at_unix_ms: state.updated_at_unix_ms,
        candidate_pending: state.candidate.is_some(),
        previous_retained: state.previous.is_some(),
        revision_digest,
    }
}

fn secure_private_directory(path: &Path) -> Result<(), CredentialVaultError> {
    let metadata = fs::symlink_metadata(path).map_err(|source| CredentialVaultError::Io {
        operation: "inspect vault parent",
        source,
    })?;
    if !metadata.file_type().is_dir()
        || metadata.file_type().is_symlink()
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(CredentialVaultError::UnsafePermissions);
    }
    Ok(())
}

fn secure_regular_file(
    path: &Path,
    operation: &'static str,
) -> Result<fs::Metadata, CredentialVaultError> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|source| CredentialVaultError::Io { operation, source })?;
    validate_secure_metadata(&metadata)?;
    Ok(metadata)
}

fn validate_secure_metadata(metadata: &fs::Metadata) -> Result<(), CredentialVaultError> {
    if !metadata.file_type().is_file()
        || metadata.file_type().is_symlink()
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.nlink() != 1
    {
        return Err(CredentialVaultError::UnsafePermissions);
    }
    Ok(())
}

fn read_bounded(path: &Path) -> Result<Vec<u8>, CredentialVaultError> {
    let mut file = File::open(path).map_err(|source| CredentialVaultError::Io {
        operation: "open credential state",
        source,
    })?;
    let mut bytes = Vec::new();
    std::io::Read::by_ref(&mut file)
        .take((MAXIMUM_ENVELOPE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|source| CredentialVaultError::Io {
            operation: "read credential state",
            source,
        })?;
    if bytes.is_empty() || bytes.len() > MAXIMUM_ENVELOPE_BYTES {
        return Err(CredentialVaultError::CorruptEnvelope);
    }
    Ok(bytes)
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), CredentialVaultError> {
    let parent = path
        .parent()
        .ok_or(CredentialVaultError::InvalidInput("vault parent path"))?;
    secure_private_directory(parent)?;
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let file_name = path
        .file_name()
        .ok_or(CredentialVaultError::InvalidInput("vault state path"))?
        .to_string_lossy();
    let temporary = parent.join(format!(".{file_name}.tmp-{}", hex::encode(nonce)));
    let write_result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|source| CredentialVaultError::Io {
                operation: "create temporary credential state",
                source,
            })?;
        file.write_all(bytes)
            .map_err(|source| CredentialVaultError::Io {
                operation: "write temporary credential state",
                source,
            })?;
        file.sync_all().map_err(|source| CredentialVaultError::Io {
            operation: "sync temporary credential state",
            source,
        })?;
        fs::rename(&temporary, path).map_err(|source| CredentialVaultError::Io {
            operation: "replace credential state",
            source,
        })?;
        File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|source| CredentialVaultError::Io {
                operation: "sync credential state directory",
                source,
            })?;
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    write_result
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    const NOW: i64 = 1_785_700_000_000;

    fn fixture() -> (TempDir, PathBuf, CredentialIdentity) {
        let directory = tempfile::tempdir().expect("temporary directory");
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))
            .expect("private directory");
        let path = directory.path().join("aliyun.credential.json");
        let identity = CredentialIdentity::new(
            "aliyun-drive-open",
            "backup-aliyun-primary",
            "generation-0001",
        )
        .expect("identity");
        (directory, path, identity)
    }

    fn fixture_vault(path: &Path, identity: CredentialIdentity, key_byte: u8) -> CredentialVault {
        CredentialVault::new(path, VaultKey::new([key_byte; KEY_BYTES]), identity)
            .expect("credential vault")
    }

    fn secret(value: &str) -> SecretMaterial {
        SecretMaterial::new(value.as_bytes().to_vec()).expect("secret material")
    }

    #[test]
    fn state_survives_restart_without_plaintext_on_disk() {
        let (_directory, path, identity) = fixture();
        let first = fixture_vault(&path, identity.clone(), 7);
        let metadata = first
            .initialize(secret("refresh-alpha"), NOW)
            .expect("initialize");
        assert_eq!(metadata.revision, 1);
        drop(first);

        let disk = fs::read_to_string(&path).expect("envelope");
        assert!(!disk.contains("refresh-alpha"));
        let restarted = fixture_vault(&path, identity, 7);
        let snapshot = restarted.load().expect("load after restart");
        assert_eq!(snapshot.active().expose(), b"refresh-alpha");
        assert_eq!(snapshot.metadata(), metadata);
    }

    #[test]
    fn candidate_survives_restart_and_promotion_retains_previous() {
        let (_directory, path, identity) = fixture();
        let first = fixture_vault(&path, identity.clone(), 9);
        first
            .initialize(secret("refresh-alpha"), NOW)
            .expect("initialize");
        let staged = first
            .stage_candidate(1, secret("refresh-beta"), NOW + 1)
            .expect("stage candidate");
        assert_eq!(staged.revision, 2);
        assert!(staged.candidate_pending);
        drop(first);

        let restarted = fixture_vault(&path, identity, 9);
        let pending = restarted.load().expect("pending snapshot");
        assert_eq!(
            pending.candidate().expect("candidate").expose(),
            b"refresh-beta"
        );
        let promoted = restarted
            .promote_candidate(pending.revision(), NOW + 2)
            .expect("promote");
        assert_eq!(promoted.revision, 3);
        assert!(!promoted.candidate_pending);
        assert!(promoted.previous_retained);
        let final_state = restarted.load().expect("promoted snapshot");
        assert_eq!(final_state.active().expose(), b"refresh-beta");
        assert_eq!(
            final_state.previous().expect("previous").expose(),
            b"refresh-alpha"
        );
    }

    #[test]
    fn stale_rotation_cannot_modify_state() {
        let (_directory, path, identity) = fixture();
        let vault = fixture_vault(&path, identity, 11);
        vault
            .initialize(secret("refresh-alpha"), NOW)
            .expect("initialize");
        let error = vault
            .stage_candidate(9, secret("refresh-beta"), NOW + 1)
            .expect_err("stale revision");
        assert!(matches!(error, CredentialVaultError::Conflict));
        let snapshot = vault.load().expect("unchanged snapshot");
        assert_eq!(snapshot.revision(), 1);
        assert!(snapshot.candidate().is_none());
    }

    #[test]
    fn wrong_key_and_ciphertext_tampering_fail_closed() {
        let (_directory, path, identity) = fixture();
        let vault = fixture_vault(&path, identity.clone(), 13);
        vault
            .initialize(secret("refresh-alpha"), NOW)
            .expect("initialize");
        let wrong_key = fixture_vault(&path, identity.clone(), 14);
        let Err(wrong_key_error) = wrong_key.load() else {
            panic!("wrong key unexpectedly decrypted state");
        };
        assert!(matches!(
            wrong_key_error,
            CredentialVaultError::AuthenticationFailed
        ));

        let mut envelope: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).expect("envelope")).expect("json");
        let ciphertext = envelope["ciphertext"]
            .as_str()
            .expect("ciphertext")
            .to_owned();
        let mut chars = ciphertext.into_bytes();
        chars[0] = if chars[0] == b'A' { b'B' } else { b'A' };
        envelope["ciphertext"] =
            serde_json::Value::String(String::from_utf8(chars).expect("base64"));
        fs::write(&path, serde_json::to_vec(&envelope).expect("encode")).expect("tamper");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("permissions");
        let Err(tamper_error) = vault.load() else {
            panic!("tampered ciphertext unexpectedly decrypted");
        };
        assert!(matches!(
            tamper_error,
            CredentialVaultError::AuthenticationFailed | CredentialVaultError::CorruptEnvelope
        ));
    }

    #[test]
    fn permissive_parent_and_state_are_rejected() {
        let (directory, path, identity) = fixture();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o755))
            .expect("permissions");
        assert!(matches!(
            CredentialVault::new(&path, VaultKey::new([1; KEY_BYTES]), identity.clone())
                .err()
                .expect("unsafe parent"),
            CredentialVaultError::UnsafePermissions
        ));
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))
            .expect("permissions");
        let vault = fixture_vault(&path, identity, 1);
        vault
            .initialize(secret("refresh-alpha"), NOW)
            .expect("initialize");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).expect("permissions");
        let Err(permissions_error) = vault.load() else {
            panic!("permissive state unexpectedly loaded");
        };
        assert!(matches!(
            permissions_error,
            CredentialVaultError::UnsafePermissions
        ));
    }

    #[test]
    fn systemd_key_reader_requires_binary_private_key() {
        let (directory, _path, _identity) = fixture();
        let key_path = directory.path().join("vault.key");
        fs::write(&key_path, [23_u8; KEY_BYTES]).expect("key");
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o400)).expect("permissions");
        let _key = VaultKey::read_systemd_credential(&key_path).expect("key");
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o440)).expect("permissions");
        assert!(matches!(
            VaultKey::read_systemd_credential(&key_path)
                .err()
                .expect("unsafe key"),
            CredentialVaultError::UnsafePermissions
        ));
    }
}
