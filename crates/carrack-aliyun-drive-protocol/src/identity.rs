//! Exact sequential multipart accounting and provider metadata binding.
use super::{AliyunError, AliyunFileMetadata, FileRecord, MAX_PARTS, Result, validate_provider_id};
use serde::{Deserialize, Serialize};

fn valid_safe_token(value: &str, max_len: usize) -> bool {
    !value.is_empty()
        && value.len() <= max_len
        && !matches!(value, "." | "..")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

/// Exact immutable Aliyun Drive remote identity binding (`V1`).
///
/// Filename alone is NEVER sufficient because concurrent `openFile/create`
/// calls with `check_name_mode=refuse` still create duplicate-named siblings
/// with distinct `file_id`s (`docs/experiments/aliyun-worker-canary-20261201.md`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AliyunRemoteIdentity {
    /// Aliyun drive ID.
    pub drive_id: String,
    /// Aliyun file ID.
    pub file_id: String,
    /// Aliyun revision ID returned by `openFile/complete` and `openFile/get`.
    pub revision_id: String,
    /// Lowercase 40-hex SHA-1 `content_hash` returned by Aliyun.
    pub content_hash_sha1: String,
    /// Exact object byte length.
    pub size_bytes: u64,
}

impl AliyunRemoteIdentity {
    /// Validates all required Aliyun identity fields (`V1`).
    ///
    /// # Errors
    ///
    /// Returns a static error message if any binding field is empty or malformed.
    pub fn validate(&self) -> std::result::Result<(), &'static str> {
        if !valid_safe_token(&self.drive_id, 128)
            || !valid_safe_token(&self.file_id, 128)
            || !valid_safe_token(&self.revision_id, 128)
        {
            return Err("Aliyun identity requires valid drive_id, file_id, and revision_id");
        }
        if self.content_hash_sha1.len() != 40
            || !self
                .content_hash_sha1
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err("Aliyun identity requires 40-char lowercase hex SHA-1 content_hash");
        }
        if self.size_bytes == 0 {
            return Err("Aliyun identity size_bytes must be positive");
        }
        Ok(())
    }
}

/// Durable pre-create journal entry recorded BEFORE issuing `openFile/create`
/// on Aliyun Drive so orphan reconciliation can prove exact `(drive, parent, name)`
/// provenance and quarantine unprovable matches (`G5`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AliyunPreCreateJournalEntry {
    /// Attempt ID owning this create call.
    pub attempt_id: String,
    /// Target drive ID.
    pub drive_id: String,
    /// Target pinned parent folder ID.
    pub parent_folder_id: String,
    /// Attempt-qualified object name inside `PinnedSinkRootScope`.
    pub object_name: String,
    /// Timestamp recorded before dispatching `openFile/create`.
    pub journaled_at_ms: u64,
}

/// Sequential multipart part and optional exact byte accounting. Actual
/// transfers use a frozen geometry; count-only construction is for inventory
/// validation where no bytes are being credited.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AliyunSequentialPartTracker {
    total_parts: u16,
    next_part_number: u16,
    lengths: Option<Vec<u64>>,
    uploaded_bytes: u64,
}
impl AliyunSequentialPartTracker {
    /// Start count-only tracking for exactly 1..=N.
    /// # Errors
    /// Zero or too many planned parts.
    pub fn new(total_parts: u16) -> std::result::Result<Self, &'static str> {
        if total_parts == 0 || u32::from(total_parts) > MAX_PARTS {
            return Err("Aliyun total_parts must be in 1..=10000");
        }
        Ok(Self {
            total_parts,
            next_part_number: 1,
            lengths: None,
            uploaded_bytes: 0,
        })
    }

    /// Freeze exact equal-sized non-final parts, with a shorter final part.
    /// # Errors
    /// Zero, overflowed or too many parts.
    pub fn with_geometry(
        total_bytes: u64,
        part_bytes: u64,
    ) -> std::result::Result<Self, &'static str> {
        if part_bytes == 0 {
            return Err("invalid Aliyun multipart geometry");
        }
        if total_bytes == 0 {
            let mut tracker = Self::new(1)?;
            tracker.lengths = Some(vec![0]);
            return Ok(tracker);
        }
        let parts = u16::try_from(total_bytes.div_ceil(part_bytes))
            .map_err(|_| "Aliyun total_parts must be in 1..=10000")?;
        let mut tracker = Self::new(parts)?;
        tracker.lengths = Some(
            (0..u64::from(parts))
                .map(|n| (total_bytes - n * part_bytes).min(part_bytes))
                .collect(),
        );
        Ok(tracker)
    }

    /// Freeze explicit positive planned lengths (native adapter receipt validation).
    /// # Errors
    /// Invalid count, zero length or byte-total overflow.
    pub fn with_exact_parts(lengths: Vec<u64>) -> std::result::Result<Self, &'static str> {
        if lengths.contains(&0)
            || lengths
                .iter()
                .try_fold(0u64, |sum, len| sum.checked_add(*len))
                .is_none()
        {
            return Err("invalid Aliyun multipart geometry");
        }
        let count =
            u16::try_from(lengths.len()).map_err(|_| "Aliyun total_parts must be in 1..=10000")?;
        let mut tracker = Self::new(count)?;
        tracker.lengths = Some(lengths);
        Ok(tracker)
    }

    /// Exact frozen number of parts.
    #[must_use]
    pub const fn total_parts(&self) -> u16 {
        self.total_parts
    }

    /// The only legal next part.
    #[must_use]
    pub const fn next_part(&self) -> Option<u16> {
        if self.next_part_number <= self.total_parts {
            Some(self.next_part_number)
        } else {
            None
        }
    }

    /// Exact offset and length of the next part when geometry is pinned.
    #[must_use]
    pub fn next_range(&self) -> Option<(u64, u64)> {
        let part = self.next_part()?;
        let length = self.lengths.as_ref()?.get(usize::from(part - 1))?;
        Some((self.uploaded_bytes, *length))
    }

    /// Acknowledge one part in a count-only inventory.
    /// # Errors
    /// Unexpected order or missing byte accounting for a pinned geometry.
    pub fn mark_part_uploaded(
        &mut self,
        part_number: u16,
    ) -> std::result::Result<(), &'static str> {
        if self.lengths.is_some() {
            return Err("Aliyun part byte count is required");
        }
        self.advance(part_number)
    }

    /// Credit exact acknowledged bytes of the next frozen part, never a replay.
    /// # Errors
    /// Wrong part order or byte count.
    pub fn mark_part_uploaded_bytes(
        &mut self,
        part_number: u16,
        bytes: u64,
    ) -> std::result::Result<(), &'static str> {
        if self.next_range().is_none_or(|(_, len)| len != bytes) {
            return Err("Aliyun part bytes disagreed with frozen geometry");
        }
        let uploaded_bytes = self
            .uploaded_bytes
            .checked_add(bytes)
            .ok_or("Aliyun part byte overflow")?;
        self.advance(part_number)?;
        self.uploaded_bytes = uploaded_bytes;
        Ok(())
    }

    fn advance(&mut self, part_number: u16) -> std::result::Result<(), &'static str> {
        if Some(part_number) != self.next_part() {
            return Err("Aliyun part uploads for one file must be strictly sequential");
        }
        self.next_part_number += 1;
        Ok(())
    }

    /// All parts (and exact bytes for pinned geometry) were acknowledged.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.next_part_number > self.total_parts
    }
}

/// Validate native list/complete result identity while keeping the native
/// adapter's existing partial provider-version projection.
/// # Errors
/// Invalid file identity, type, size or version field.
pub fn validate_file_record(record: &FileRecord, expected_bytes: u64) -> Result<()> {
    validate_provider_id(&record.file_id)?;
    if record.kind != "file" || u64::try_from(record.size).ok() != Some(expected_bytes) {
        return Err(AliyunError::Identity);
    }
    if !record.content_hash.is_empty() {
        validate_provider_id(&record.content_hash)?;
    }
    Ok(())
}

/// Validate the exact active file and immutable revision in openFile/get.
/// # Errors
/// Mismatching scope, trashed/unavailable file or malformed identity.
pub fn validate_file_metadata(
    meta: &AliyunFileMetadata,
    drive_id: &str,
    file_id: &str,
    parent_id: &str,
    name: &str,
    expected_bytes: u64,
) -> Result<AliyunRemoteIdentity> {
    if meta.drive_id != drive_id
        || meta.file_id != file_id
        || meta.parent_file_id != parent_id
        || meta.name != name
        || meta.trashed == Some(true)
        || meta.status.as_deref().is_some_and(|s| s != "available")
    {
        return Err(AliyunError::Scope);
    }
    let identity = AliyunRemoteIdentity {
        drive_id: meta.drive_id.clone(),
        file_id: meta.file_id.clone(),
        revision_id: meta.revision_id.clone(),
        content_hash_sha1: meta.content_hash.to_ascii_lowercase(),
        size_bytes: meta.size,
    };
    identity.validate().map_err(|_| AliyunError::Identity)?;
    if identity.size_bytes != expected_bytes {
        return Err(AliyunError::Drift);
    }
    Ok(identity)
}

/// Require the exact same immutable identity around full verification.
/// # Errors
/// Any drift in file, drive, revision, SHA-1 or size.
pub fn validate_readback_stable(
    before: &AliyunRemoteIdentity,
    after: &AliyunRemoteIdentity,
) -> Result<()> {
    if before != after {
        return Err(AliyunError::Drift);
    }
    Ok(())
}

/// Compare both full-readback digests with the intended SHA-256 and the
/// provider's immutable SHA-1. Callers must hash exact-length bytes first.
/// # Errors
/// Invalid or mismatching SHA-256/SHA-1.
pub fn verify_readback_digests(
    identity: &AliyunRemoteIdentity,
    expected_sha256: &str,
    readback_sha256: &str,
    readback_sha1: &str,
) -> Result<()> {
    let mut expected = [0; 32];
    let mut actual = [0; 32];
    if hex::decode_to_slice(expected_sha256, &mut expected).is_err()
        || hex::decode_to_slice(readback_sha256, &mut actual).is_err()
        || expected != actual
    {
        return Err(AliyunError::Sha256);
    }
    if !readback_sha1.eq_ignore_ascii_case(&identity.content_hash_sha1) {
        return Err(AliyunError::Sha1);
    }
    Ok(())
}
