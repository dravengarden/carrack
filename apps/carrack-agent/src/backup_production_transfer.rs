//! Streaming, crash-recoverable transfer of one sealed production object.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, bail};
use carrack_backup_contract::ObjectVerificationReceipt;
use carrack_cloud_drive::{
    AdapterError, CloudDriveAdapter, FailureClass, PartBody, RecoveryAction, RecoveryContext,
    RemoteObject, RemoteStat, UploadJournal, UploadPlan, UploadSnapshot, UploadState,
    UploadTransition, UploadedPartReceipt, VerificationLevel, decide_recovery,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncReadExt as _, AsyncSeekExt as _};

const REMOTE_UPLOAD_RECEIPT_SCHEMA: &str = "carrack-backup-remote-upload-receipt/v1";
const STREAM_BUFFER_BYTES: usize = 256 * 1024;

/// Durable provider and verification evidence for one exact local file.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct RemoteUploadReceipt {
    pub(crate) schema: String,
    pub(crate) upload_plan_sha256: String,
    pub(crate) remote_object_id: String,
    pub(crate) provider_version: String,
    pub(crate) remote_identity_digest: String,
    pub(crate) object_bytes: u64,
    pub(crate) part_size_bytes: Option<u64>,
    pub(crate) parts_uploaded: u64,
    pub(crate) ordered_part_receipts_digest: Option<String>,
    pub(crate) verification: ObjectVerificationReceipt,
}

impl RemoteUploadReceipt {
    fn validate_for(&self, plan: &UploadPlan) -> Result<()> {
        if self.schema != REMOTE_UPLOAD_RECEIPT_SCHEMA
            || self.upload_plan_sha256 != plan.digest()?
            || self.object_bytes != plan.bytes
            || self.remote_object_id.is_empty()
            || self.provider_version.is_empty()
            || !valid_sha256(&self.remote_identity_digest)
            || !valid_sha256(&self.verification.evidence_root)
        {
            bail!("durable remote upload receipt disagrees with its plan");
        }
        match (
            self.part_size_bytes,
            self.parts_uploaded,
            self.ordered_part_receipts_digest.as_deref(),
        ) {
            (None, 0, None) => {}
            (Some(bytes), count, Some(digest))
                if bytes == plan.part_bytes
                    && usize::try_from(count).ok() == Some(plan.parts.len())
                    && valid_sha256(digest) => {}
            _ => bail!("durable remote upload receipt has invalid multipart evidence"),
        }
        let required = match plan.verification {
            VerificationLevel::ProviderStat => {
                carrack_backup_contract::ObjectVerificationLevel::ProviderStat
            }
            VerificationLevel::DeterministicRanges => {
                carrack_backup_contract::ObjectVerificationLevel::DeterministicRanges
            }
            VerificationLevel::FullReadback => {
                carrack_backup_contract::ObjectVerificationLevel::FullReadback
            }
        };
        let sufficient = match required {
            carrack_backup_contract::ObjectVerificationLevel::ProviderStat => {
                self.verification.verified_bytes == 0
                    && self.verification.sample_count == 0
                    && self.verification.full_readback_sha256.is_none()
            }
            carrack_backup_contract::ObjectVerificationLevel::DeterministicRanges => {
                self.verification.verified_bytes > 0
                    && self.verification.verified_bytes <= plan.bytes
                    && self.verification.sample_count > 0
            }
            carrack_backup_contract::ObjectVerificationLevel::FullReadback => {
                self.verification.verified_bytes == plan.bytes
                    && self.verification.sample_count > 0
                    && self.verification.full_readback_sha256.as_deref()
                        == Some(plan.sha256.as_str())
            }
        };
        if self.verification.level != required || !sufficient {
            bail!("durable remote upload receipt has insufficient verification");
        }
        Ok(())
    }
}

struct VerifiedSourceFile {
    file: Arc<File>,
    part_sha256: BTreeMap<u32, String>,
}

impl VerifiedSourceFile {
    async fn open(path: PathBuf, plan: UploadPlan) -> Result<Self> {
        tokio::task::spawn_blocking(move || Self::open_blocking(&path, &plan))
            .await
            .context("join source preflight")?
    }

    fn open_blocking(path: &Path, plan: &UploadPlan) -> Result<Self> {
        let path_metadata = fs::symlink_metadata(path)
            .with_context(|| format!("inspect sealed source {}", path.display()))?;
        if !path_metadata.file_type().is_file() || path_metadata.file_type().is_symlink() {
            bail!("sealed source must be a regular non-symlink file");
        }
        let file = OpenOptions::new()
            .read(true)
            .open(path)
            .with_context(|| format!("open sealed source {}", path.display()))?;
        let opened_metadata = file.metadata()?;
        if opened_metadata.dev() != path_metadata.dev()
            || opened_metadata.ino() != path_metadata.ino()
            || opened_metadata.len() != path_metadata.len()
            || opened_metadata.len() != plan.bytes
        {
            bail!("sealed source identity or byte length changed while opening");
        }

        let mut reader = BufReader::with_capacity(STREAM_BUFFER_BYTES, file.try_clone()?);
        let mut complete = Sha256::new();
        let mut part_sha256 = BTreeMap::new();
        let mut buffer = vec![0_u8; STREAM_BUFFER_BYTES];
        for part in &plan.parts {
            let mut remaining = part.length;
            let mut part_hasher = Sha256::new();
            while remaining > 0 {
                let requested = usize::try_from(remaining.min(buffer.len() as u64))
                    .context("source preflight read length")?;
                let read = reader.read(&mut buffer[..requested])?;
                if read == 0 {
                    bail!("sealed source ended inside planned part {}", part.number);
                }
                complete.update(&buffer[..read]);
                part_hasher.update(&buffer[..read]);
                remaining -= u64::try_from(read).context("source preflight byte count")?;
            }
            part_sha256.insert(part.number, hex::encode(part_hasher.finalize()));
        }
        let mut trailing = [0_u8; 1];
        if reader.read(&mut trailing)? != 0 || hex::encode(complete.finalize()) != plan.sha256 {
            bail!("sealed source digest or exact length disagrees with the upload plan");
        }
        let final_metadata = file.metadata()?;
        if final_metadata.dev() != opened_metadata.dev()
            || final_metadata.ino() != opened_metadata.ino()
            || final_metadata.len() != opened_metadata.len()
        {
            bail!("sealed source identity changed while hashing");
        }
        Ok(Self {
            file: Arc::new(file),
            part_sha256,
        })
    }

    async fn part_body(&self, offset: u64, length: u64) -> Result<PartBody> {
        let file = self.file.try_clone()?;
        let mut file = tokio::fs::File::from_std(file);
        file.seek(std::io::SeekFrom::Start(offset)).await?;
        Ok(Box::pin(file.take(length)))
    }

    fn expected_part_sha256(&self, number: u32) -> Result<&str> {
        self.part_sha256
            .get(&number)
            .map(String::as_str)
            .context("planned part lacks a preflight digest")
    }

    async fn read_range(&self, offset: u64, length: u64) -> Result<Vec<u8>> {
        let capacity = usize::try_from(length).context("local verification range length")?;
        let file = self.file.try_clone()?;
        let mut file = tokio::fs::File::from_std(file);
        file.seek(std::io::SeekFrom::Start(offset)).await?;
        let mut body = Vec::with_capacity(capacity);
        file.take(length).read_to_end(&mut body).await?;
        if body.len() != capacity {
            bail!("sealed source became short during verification");
        }
        Ok(body)
    }
}

/// Runs or resumes one exact file upload until its immutable receipt is ready.
#[expect(
    clippy::too_many_lines,
    reason = "the exhaustive recovery-action match keeps every durable transition auditable"
)]
pub(crate) async fn upload_file(
    adapter: &dyn CloudDriveAdapter,
    plan: UploadPlan,
    source_path: PathBuf,
    journal_path: &Path,
    evidence_root: &Path,
) -> Result<RemoteUploadReceipt> {
    adapter.capabilities().validate_for(&plan)?;
    let source = VerifiedSourceFile::open(source_path, plan.clone()).await?;
    fs::create_dir_all(evidence_root)?;
    let mut journal = UploadJournal::open(journal_path)?;
    let mut snapshot = journal.create(&plan, now_i64()?)?;
    let verification_path = evidence_root.join("verification.json");
    let receipt_path = evidence_root.join("receipt.json");
    let mut recovery_context = RecoveryContext::default();

    loop {
        match snapshot.state.state {
            UploadState::ReceiptPending | UploadState::Accepted => {
                let receipt: RemoteUploadReceipt = read_canonical(&receipt_path)?;
                receipt.validate_for(&plan)?;
                let receipt_digest = digest_json(&receipt)?;
                if snapshot.state.publication_receipt_sha256.as_deref()
                    != Some(receipt_digest.as_str())
                {
                    bail!("durable publication receipt digest drifted");
                }
                return Ok(receipt);
            }
            UploadState::AbandonedRemoteSession | UploadState::Blocked => {
                return Err(anyhow::Error::new(AdapterError::Rejected(
                    snapshot
                        .state
                        .failure
                        .unwrap_or(FailureClass::MultipartSessionLost),
                )));
            }
            _ => {}
        }

        recovery_context.now_unix_ms = now_i64()?;
        let action = decide_recovery(
            &snapshot.plan,
            &snapshot.state,
            &snapshot.receipts,
            adapter.capabilities(),
            &recovery_context,
        )?;
        recovery_context = RecoveryContext::default();
        match action {
            RecoveryAction::Prepare => match adapter.prepare(&plan).await? {
                carrack_cloud_drive::PrepareOutcome::Session(session) => {
                    snapshot = journal.transition(
                        &snapshot,
                        UploadTransition::RemotePrepared(session),
                        now_i64()?,
                    )?;
                }
                carrack_cloud_drive::PrepareOutcome::Existing(remote) => {
                    snapshot = journal.transition(
                        &snapshot,
                        UploadTransition::RemoteObserved(remote),
                        now_i64()?,
                    )?;
                }
            },
            RecoveryAction::MarkPartsUploading => {
                snapshot =
                    journal.transition(&snapshot, UploadTransition::PartsStarted, now_i64()?)?;
            }
            RecoveryAction::InspectSession => {
                let session = snapshot
                    .state
                    .session
                    .as_ref()
                    .context("recovery requested inspection without a session")?;
                recovery_context.session = Some(adapter.inspect_session(&plan, session).await?);
            }
            RecoveryAction::MarkPartStarted(part) => {
                snapshot = journal.transition(
                    &snapshot,
                    UploadTransition::PartStarted(part.number),
                    now_i64()?,
                )?;
                let session = snapshot
                    .state
                    .session
                    .as_ref()
                    .context("part upload lacks a durable session")?;
                let body = source.part_body(part.offset, part.length).await?;
                let receipt = adapter.upload_part(&plan, session, &part, body).await?;
                if receipt.sha256 != source.expected_part_sha256(part.number)? {
                    return Err(anyhow::Error::new(AdapterError::Rejected(
                        FailureClass::LocalSourceChanged,
                    )));
                }
                snapshot = journal.record_part(&snapshot, &receipt, now_i64()?)?;
            }
            RecoveryAction::UploadPart(part) => {
                let session = snapshot
                    .state
                    .session
                    .as_ref()
                    .context("part upload lacks a durable session")?;
                let body = source.part_body(part.offset, part.length).await?;
                let receipt = adapter.upload_part(&plan, session, &part, body).await?;
                if receipt.sha256 != source.expected_part_sha256(part.number)? {
                    return Err(anyhow::Error::new(AdapterError::Rejected(
                        FailureClass::LocalSourceChanged,
                    )));
                }
                snapshot = journal.record_part(&snapshot, &receipt, now_i64()?)?;
            }
            RecoveryAction::ValidateObservedPart { planned, observed } => {
                let Some(observed_sha256) = observed.sha256.as_deref() else {
                    bail!("authoritative observed part omitted its required SHA-256");
                };
                if observed_sha256 != source.expected_part_sha256(planned.number)? {
                    return Err(anyhow::Error::new(AdapterError::Rejected(
                        FailureClass::RemoteBytesCorrupt,
                    )));
                }
                let receipt = UploadedPartReceipt {
                    number: observed.number,
                    bytes: observed.bytes,
                    sha256: observed_sha256.to_owned(),
                    provider_part_identity: observed.provider_part_identity,
                };
                snapshot = journal.record_part(&snapshot, &receipt, now_i64()?)?;
            }
            RecoveryAction::MarkCompletionUncertain => {
                snapshot = journal.transition(
                    &snapshot,
                    UploadTransition::CompletionStarted,
                    now_i64()?,
                )?;
                let session = snapshot
                    .state
                    .session
                    .as_ref()
                    .context("completion lacks a durable session")?;
                let remote = adapter.complete(&plan, session, &snapshot.receipts).await?;
                snapshot = journal.transition(
                    &snapshot,
                    UploadTransition::RemoteObserved(remote),
                    now_i64()?,
                )?;
            }
            RecoveryAction::Complete => {
                let session = snapshot
                    .state
                    .session
                    .as_ref()
                    .context("completion lacks a durable session")?;
                let remote = adapter.complete(&plan, session, &snapshot.receipts).await?;
                snapshot = journal.transition(
                    &snapshot,
                    UploadTransition::RemoteObserved(remote),
                    now_i64()?,
                )?;
            }
            RecoveryAction::StatRemote => {
                recovery_context.remote = Some(adapter.stat_exact_key(&plan).await?);
            }
            RecoveryAction::AdoptRemoteObject(remote) => {
                snapshot = journal.transition(
                    &snapshot,
                    UploadTransition::RemoteObserved(remote),
                    now_i64()?,
                )?;
            }
            RecoveryAction::MarkVerification => {
                snapshot = journal.transition(
                    &snapshot,
                    UploadTransition::VerificationStarted,
                    now_i64()?,
                )?;
            }
            RecoveryAction::VerifyRemote => {
                let remote = snapshot
                    .state
                    .remote_object
                    .as_ref()
                    .context("verification lacks a durable remote object")?;
                let verification = verify_remote(adapter, &source, &plan, remote).await?;
                let body = serde_json::to_vec(&verification)?;
                persist_exact(&verification_path, &body)?;
                snapshot = journal.transition(
                    &snapshot,
                    UploadTransition::Verified(sha256(&body)),
                    now_i64()?,
                )?;
            }
            RecoveryAction::PrepareReceipt => {
                let verification: ObjectVerificationReceipt = read_canonical(&verification_path)?;
                let verification_digest = digest_json(&verification)?;
                if snapshot.state.verification_receipt_sha256.as_deref()
                    != Some(verification_digest.as_str())
                {
                    bail!("durable verification receipt digest drifted");
                }
                let receipt = build_receipt(&snapshot, verification)?;
                receipt.validate_for(&plan)?;
                let body = serde_json::to_vec(&receipt)?;
                persist_exact(&receipt_path, &body)?;
                snapshot = journal.transition(
                    &snapshot,
                    UploadTransition::ReceiptPrepared(sha256(&body)),
                    now_i64()?,
                )?;
            }
            RecoveryAction::SubmitReceipt => {
                let receipt: RemoteUploadReceipt = read_canonical(&receipt_path)?;
                receipt.validate_for(&plan)?;
                return Ok(receipt);
            }
            RecoveryAction::Abandon(failure) => {
                snapshot = journal.transition(
                    &snapshot,
                    UploadTransition::Abandoned(failure),
                    now_i64()?,
                )?;
            }
            RecoveryAction::Block(failure) => {
                snapshot = journal.transition(
                    &snapshot,
                    UploadTransition::Blocked(failure),
                    now_i64()?,
                )?;
            }
            RecoveryAction::Finished => {
                bail!("upload recovery reached a terminal state without a receipt");
            }
        }
    }
}

/// Marks one locally pending immutable receipt accepted by the control plane.
pub(crate) fn mark_control_accepted(
    journal_path: &Path,
    attempt_id: &str,
    acceptance_sha256: &str,
) -> Result<()> {
    if !valid_sha256(acceptance_sha256) {
        bail!("control acceptance identity is not a lowercase SHA-256");
    }
    let mut journal = UploadJournal::open(journal_path)?;
    let snapshot = journal
        .load(attempt_id)?
        .context("accepted upload attempt is absent from its journal")?;
    match snapshot.state.state {
        UploadState::ReceiptPending => {
            journal.transition(
                &snapshot,
                UploadTransition::Accepted(acceptance_sha256.to_owned()),
                now_i64()?,
            )?;
        }
        UploadState::Accepted
            if snapshot.state.control_acceptance_sha256.as_deref() == Some(acceptance_sha256) => {}
        _ => bail!("upload is not pending this exact control acceptance"),
    }
    Ok(())
}

fn build_receipt(
    snapshot: &UploadSnapshot,
    verification: ObjectVerificationReceipt,
) -> Result<RemoteUploadReceipt> {
    let remote = snapshot
        .state
        .remote_object
        .as_ref()
        .context("receipt lacks a durable remote object")?;
    let uploaded = !snapshot.receipts.is_empty();
    Ok(RemoteUploadReceipt {
        schema: REMOTE_UPLOAD_RECEIPT_SCHEMA.to_owned(),
        upload_plan_sha256: snapshot.plan.digest()?,
        remote_object_id: remote.native_id.clone(),
        provider_version: remote.provider_version.clone(),
        remote_identity_digest: remote.remote_identity_digest.clone(),
        object_bytes: remote.bytes,
        part_size_bytes: uploaded.then_some(snapshot.plan.part_bytes),
        parts_uploaded: if uploaded {
            u64::try_from(snapshot.receipts.len()).context("uploaded part count")?
        } else {
            0
        },
        ordered_part_receipts_digest: uploaded
            .then(|| digest_json(&snapshot.receipts))
            .transpose()?,
        verification,
    })
}

async fn verify_remote(
    adapter: &dyn CloudDriveAdapter,
    source: &VerifiedSourceFile,
    plan: &UploadPlan,
    remote: &RemoteObject,
) -> Result<ObjectVerificationReceipt> {
    let stat = adapter.stat_exact_key(plan).await?;
    if !matches!(stat, RemoteStat::Present(ref observed) if observed == remote) {
        return Err(anyhow::Error::new(AdapterError::Rejected(
            FailureClass::RemoteIdentityChanged,
        )));
    }
    let level = match plan.verification {
        VerificationLevel::ProviderStat => {
            return Ok(ObjectVerificationReceipt {
                level: carrack_backup_contract::ObjectVerificationLevel::ProviderStat,
                verified_bytes: 0,
                sample_count: 0,
                full_readback_sha256: None,
                evidence_root: sha256(
                    format!("provider-stat\0{}", remote.remote_identity_digest).as_bytes(),
                ),
            });
        }
        VerificationLevel::DeterministicRanges => {
            carrack_backup_contract::ObjectVerificationLevel::DeterministicRanges
        }
        VerificationLevel::FullReadback => {
            carrack_backup_contract::ObjectVerificationLevel::FullReadback
        }
    };
    let maximum_range = adapter
        .capabilities()
        .maximum_exact_range_read_bytes
        .context("verification requires a proven exact Range bound")?;
    let ranges = match plan.verification {
        VerificationLevel::DeterministicRanges => {
            deterministic_ranges(plan.bytes, &plan.sha256, maximum_range)
        }
        VerificationLevel::FullReadback => complete_ranges(plan.bytes, maximum_range),
        VerificationLevel::ProviderStat => unreachable!(),
    };
    let mut complete = Sha256::new();
    let mut evidence = Sha256::new();
    evidence.update(b"carrack-backup-remote-read-observations/v1");
    evidence.update([0]);
    let mut verified_bytes = 0_u64;
    for (offset, length) in &ranges {
        let range = adapter.read_range(remote, *offset, *length).await?;
        if range.offset != *offset
            || range.total_object_bytes != plan.bytes
            || u64::try_from(range.body.len()).ok() != Some(*length)
        {
            return Err(anyhow::Error::new(AdapterError::Rejected(
                FailureClass::RemoteReadbackFailed,
            )));
        }
        if plan.verification == VerificationLevel::DeterministicRanges
            && range.body != source.read_range(*offset, *length).await?
        {
            return Err(anyhow::Error::new(AdapterError::Rejected(
                FailureClass::RemoteBytesCorrupt,
            )));
        }
        let range_sha256 = Sha256::digest(&range.body);
        evidence.update(offset.to_be_bytes());
        evidence.update(length.to_be_bytes());
        evidence.update(range_sha256);
        complete.update(&range.body);
        verified_bytes = verified_bytes
            .checked_add(*length)
            .context("verified byte total overflow")?;
    }
    let full_readback_sha256 = (plan.verification == VerificationLevel::FullReadback)
        .then(|| hex::encode(complete.finalize()));
    if full_readback_sha256
        .as_deref()
        .is_some_and(|digest| digest != plan.sha256)
    {
        return Err(anyhow::Error::new(AdapterError::Rejected(
            FailureClass::RemoteBytesCorrupt,
        )));
    }
    Ok(ObjectVerificationReceipt {
        level,
        verified_bytes,
        sample_count: u64::try_from(ranges.len()).context("verification sample count")?,
        full_readback_sha256,
        evidence_root: hex::encode(evidence.finalize()),
    })
}

fn complete_ranges(bytes: u64, maximum_range: u64) -> Vec<(u64, u64)> {
    let mut ranges = Vec::new();
    let mut offset = 0_u64;
    while offset < bytes {
        let length = (bytes - offset).min(maximum_range);
        ranges.push((offset, length));
        offset += length;
    }
    ranges
}

/// Returns the exact provider-read byte reservation for one verification.
pub(crate) fn planned_verification_bytes(
    level: VerificationLevel,
    bytes: u64,
    digest: &str,
    maximum_range: u64,
) -> Result<u64> {
    let ranges = match level {
        VerificationLevel::ProviderStat => return Ok(0),
        VerificationLevel::DeterministicRanges => {
            deterministic_ranges(bytes, digest, maximum_range)
        }
        VerificationLevel::FullReadback => complete_ranges(bytes, maximum_range),
    };
    ranges.into_iter().try_fold(0_u64, |total, (_, length)| {
        total
            .checked_add(length)
            .context("verification byte reservation overflow")
    })
}

fn deterministic_ranges(bytes: u64, digest: &str, maximum_range: u64) -> Vec<(u64, u64)> {
    if bytes <= maximum_range.saturating_mul(2) {
        return vec![(0, bytes)];
    }
    let length = maximum_range;
    let mut ranges = vec![(0, length)];
    let seed = Sha256::digest(digest.as_bytes());
    let interior = bytes - 2 * length;
    let sample_length = interior.min(length);
    let possible_starts = interior - sample_length + 1;
    let slot = u64::from_be_bytes(seed[..8].try_into().expect("digest prefix")) % possible_starts;
    ranges.push((length + slot, sample_length));
    ranges.push((bytes - length, length));
    ranges.sort_unstable();
    ranges
}

fn persist_exact(path: &Path, body: &[u8]) -> Result<()> {
    match OpenOptions::new().write(true).create_new(true).open(path) {
        Ok(mut file) => {
            use std::io::Write as _;
            file.write_all(body)?;
            file.sync_all()?;
            File::open(path.parent().context("evidence file has no parent")?)?.sync_all()?;
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            if fs::read(path)? == body {
                Ok(())
            } else {
                bail!("durable evidence file conflicts with recomputed bytes")
            }
        }
        Err(error) => Err(error.into()),
    }
}

fn read_canonical<T: DeserializeOwned + Serialize>(path: &Path) -> Result<T> {
    let body = fs::read(path)?;
    let value: T = serde_json::from_slice(&body)?;
    if serde_json::to_vec(&value)? != body {
        bail!("durable evidence is not canonical compact JSON");
    }
    Ok(value)
}

fn digest_json(value: &impl Serialize) -> Result<String> {
    Ok(sha256(&serde_json::to_vec(value)?))
}

fn sha256(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn now_i64() -> Result<i64> {
    i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())
        .context("current time exceeds i64")
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;
    use carrack_cloud_drive::{
        AdapterCapabilities, CapabilitySupport, ContentObjectKind, PlannedPart, PrepareOutcome,
        RangeRead, SessionObservation, SessionState, UploadSession, plan_parts,
    };
    use tempfile::tempdir;

    use super::*;

    struct MemoryAdapter {
        capabilities: AdapterCapabilities,
        bytes: Mutex<Vec<u8>>,
        remote: Mutex<Option<RemoteObject>>,
        uploaded_parts: AtomicUsize,
    }

    impl MemoryAdapter {
        fn new() -> Self {
            Self {
                capabilities: AdapterCapabilities {
                    adapter_kind: "memory-adapter".to_owned(),
                    generation: "memory-generation-v1".to_owned(),
                    payload_transport_route:
                        carrack_cloud_drive::PayloadTransportRoute::DirectNoAmbientProxy,
                    maximum_object_bytes: 1024,
                    minimum_non_final_part_bytes: 1,
                    maximum_part_bytes: 4,
                    maximum_parts: 256,
                    resumable_multipart: CapabilitySupport::Unsupported,
                    authoritative_part_listing: CapabilitySupport::Unsupported,
                    listed_part_sha256: CapabilitySupport::Unsupported,
                    idempotent_part_upload: CapabilitySupport::Unsupported,
                    idempotent_complete: CapabilitySupport::Unsupported,
                    exact_range_reads: CapabilitySupport::Supported,
                    maximum_exact_range_read_bytes: Some(3),
                },
                bytes: Mutex::new(Vec::new()),
                remote: Mutex::new(None),
                uploaded_parts: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait]
    impl CloudDriveAdapter for MemoryAdapter {
        fn capabilities(&self) -> &AdapterCapabilities {
            &self.capabilities
        }

        async fn prepare(&self, plan: &UploadPlan) -> Result<PrepareOutcome, AdapterError> {
            if let Some(remote) = self.remote.lock().expect("remote lock").as_ref().cloned() {
                return Ok(PrepareOutcome::Existing(remote));
            }
            let bytes = usize::try_from(plan.bytes).expect("fixture object fits usize");
            *self.bytes.lock().expect("byte lock") = vec![0; bytes];
            Ok(PrepareOutcome::Session(UploadSession {
                native_object_id: "memory-object-1".to_owned(),
                native_upload_id: "memory-upload-1".to_owned(),
                expires_at_unix_ms: None,
            }))
        }

        async fn inspect_session(
            &self,
            _plan: &UploadPlan,
            _session: &UploadSession,
        ) -> Result<SessionObservation, AdapterError> {
            Ok(SessionObservation {
                state: SessionState::Active,
                parts: Vec::new(),
            })
        }

        async fn upload_part(
            &self,
            _plan: &UploadPlan,
            _session: &UploadSession,
            part: &PlannedPart,
            mut body: PartBody,
        ) -> Result<UploadedPartReceipt, AdapterError> {
            let mut uploaded = Vec::new();
            body.read_to_end(&mut uploaded)
                .await
                .map_err(|_| AdapterError::Rejected(FailureClass::LocalIoFailed))?;
            if uploaded.len() as u64 != part.length {
                return Err(AdapterError::Rejected(FailureClass::LocalSourceChanged));
            }
            let start = usize::try_from(part.offset).expect("fixture offset fits usize");
            let end = start + uploaded.len();
            self.bytes.lock().expect("byte lock")[start..end].copy_from_slice(&uploaded);
            self.uploaded_parts.fetch_add(1, Ordering::Relaxed);
            Ok(UploadedPartReceipt {
                number: part.number,
                bytes: part.length,
                sha256: sha256(&uploaded),
                provider_part_identity: Some(format!("part-{}", part.number)),
            })
        }

        async fn complete(
            &self,
            plan: &UploadPlan,
            _session: &UploadSession,
            _parts: &[UploadedPartReceipt],
        ) -> Result<RemoteObject, AdapterError> {
            if sha256(self.bytes.lock().expect("byte lock").as_slice()) != plan.sha256 {
                return Err(AdapterError::Rejected(FailureClass::RemoteBytesCorrupt));
            }
            let remote = RemoteObject {
                native_id: "memory-object-1".to_owned(),
                provider_version: "memory-version-1".to_owned(),
                bytes: plan.bytes,
                remote_identity_digest: "d".repeat(64),
            };
            *self.remote.lock().expect("remote lock") = Some(remote.clone());
            Ok(remote)
        }

        async fn stat_exact_key(&self, _plan: &UploadPlan) -> Result<RemoteStat, AdapterError> {
            Ok(self
                .remote
                .lock()
                .expect("remote lock")
                .as_ref()
                .cloned()
                .map_or(RemoteStat::Absent, RemoteStat::Present))
        }

        async fn read_range(
            &self,
            object: &RemoteObject,
            offset: u64,
            length: u64,
        ) -> Result<RangeRead, AdapterError> {
            let start = usize::try_from(offset).expect("fixture offset fits usize");
            let length = usize::try_from(length).expect("fixture length fits usize");
            let end = start + length;
            let body = self.bytes.lock().expect("byte lock")[start..end].to_vec();
            Ok(RangeRead {
                offset,
                total_object_bytes: object.bytes,
                body,
            })
        }
    }

    fn plan(body: &[u8]) -> UploadPlan {
        UploadPlan {
            schema: carrack_cloud_drive::UPLOAD_PLAN_SCHEMA.to_owned(),
            attempt_id: "production-stream-test-1".to_owned(),
            destination_id: "memory-destination".to_owned(),
            destination_generation: "memory-generation-v1".to_owned(),
            backup_set_id: "memory-backup-set".to_owned(),
            content_object_id: "content-0000000000".to_owned(),
            object_kind: ContentObjectKind::Pack,
            remote_key: format!("objects/packs/{}.carpack", sha256(body)),
            source_version: "sealed-source-v1".to_owned(),
            bytes: body.len() as u64,
            sha256: sha256(body),
            part_bytes: 4,
            parts: plan_parts(body.len() as u64, 4).expect("parts"),
            verification: VerificationLevel::FullReadback,
        }
    }

    #[tokio::test]
    async fn streams_exact_parts_and_resumes_from_an_accepted_journal() {
        let root = tempdir().expect("tempdir");
        let source_path = root.path().join("source.pack");
        let evidence_root = root.path().join("evidence");
        let journal_path = evidence_root.join("upload.sqlite");
        let body = b"0123456789";
        fs::write(&source_path, body).expect("source");
        let adapter = MemoryAdapter::new();
        let plan = plan(body);

        let receipt = upload_file(
            &adapter,
            plan.clone(),
            source_path.clone(),
            &journal_path,
            &evidence_root,
        )
        .await
        .expect("stream upload");
        assert_eq!(adapter.uploaded_parts.load(Ordering::Relaxed), 3);
        assert_eq!(receipt.object_bytes, body.len() as u64);
        assert_eq!(receipt.parts_uploaded, 3);
        assert_eq!(receipt.part_size_bytes, Some(4));
        assert_eq!(
            receipt.verification.full_readback_sha256.as_deref(),
            Some(plan.sha256.as_str())
        );

        mark_control_accepted(&journal_path, &plan.attempt_id, &"e".repeat(64))
            .expect("mark accepted");
        let snapshot = UploadJournal::open(&journal_path)
            .expect("journal")
            .load(&plan.attempt_id)
            .expect("load")
            .expect("snapshot");
        assert_eq!(snapshot.state.state, UploadState::Accepted);

        let replayed = upload_file(&adapter, plan, source_path, &journal_path, &evidence_root)
            .await
            .expect("accepted replay");
        assert_eq!(replayed, receipt);
        assert_eq!(adapter.uploaded_parts.load(Ordering::Relaxed), 3);
    }

    #[test]
    fn deterministic_verification_reservation_never_double_counts_overlap() {
        let digest = "a".repeat(64);
        assert_eq!(
            planned_verification_bytes(VerificationLevel::DeterministicRanges, 8, &digest, 4)
                .expect("small reservation"),
            8
        );
        let sampled =
            planned_verification_bytes(VerificationLevel::DeterministicRanges, 13, &digest, 4)
                .expect("sampled reservation");
        assert!(sampled <= 13);
        assert_eq!(
            planned_verification_bytes(VerificationLevel::FullReadback, 13, &digest, 4)
                .expect("full reservation"),
            13
        );
    }
}
