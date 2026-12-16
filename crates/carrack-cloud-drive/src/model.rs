use crate::{CloudDriveError, UPLOAD_PLAN_SCHEMA};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

pub(crate) const MAXIMUM_PARTS: usize = 10_000;

/// Stable content-object class used for remote namespace and audit policy.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ContentObjectKind {
    /// Byte-identical source object.
    Standalone,
    /// One immutable source range from an oversized logical member.
    Extent,
    /// Carrack aggregate raw pack.
    Pack,
    /// Portable logical-index artifact.
    LogicalIndex,
    /// Portable destination-location index artifact.
    ReplicaIndex,
    /// Immutable destination-specific physical plan.
    PhysicalPlan,
    /// Immutable backup-set or replica root.
    Root,
    /// Immutable acceptance receipt.
    Receipt,
}

/// Required verification posture frozen into one upload attempt.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VerificationLevel {
    /// Verify exact remote identity and declared size only.
    ProviderStat,
    /// Verify deterministic bounded ranges selected by policy.
    DeterministicRanges,
    /// Read and hash every remote byte.
    FullReadback,
}

/// Stable source-neutral terminal or retry failure classification.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FailureClass {
    /// Provider credential is expired.
    CredentialExpired,
    /// Provider requires a new interactive authorization.
    CredentialReauthorizationRequired,
    /// Provider throttled the bounded operation.
    ProviderRateLimited,
    /// Provider or network was unavailable.
    ProviderUnavailable,
    /// Immutable local source identity changed.
    LocalSourceChanged,
    /// Local source or journal I/O failed.
    LocalIoFailed,
    /// Exact remote key resolves to unequal data.
    RemoteCollision,
    /// Multipart session can no longer be resumed safely.
    MultipartSessionLost,
    /// Stable remote object identity changed.
    RemoteIdentityChanged,
    /// Remote readback failed before integrity could be decided.
    RemoteReadbackFailed,
    /// Remote bytes did not match the expected digest or length.
    RemoteBytesCorrupt,
    /// Destination quota cannot satisfy the frozen object.
    QuotaInsufficient,
    /// Frozen CPU, memory, disk, network, or deadline budget was exceeded.
    ResourceBudgetExceeded,
}

/// One exact contiguous multipart source range.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PlannedPart {
    /// One-based part number.
    pub number: u32,
    /// Zero-based source offset.
    pub offset: u64,
    /// Exact source byte length.
    pub length: u64,
}

/// Immutable provider-neutral plan for one content-object upload attempt.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UploadPlan {
    /// Plan schema identity.
    pub schema: String,
    /// Stable exact attempt identity allocated by the control plane.
    pub attempt_id: String,
    /// Registered destination identity.
    pub destination_id: String,
    /// Immutable destination authorization and capability generation.
    pub destination_generation: String,
    /// Frozen backup-set identity.
    pub backup_set_id: String,
    /// Stable content-object identity within the backup set.
    pub content_object_id: String,
    /// Closed content-object class.
    pub object_kind: ContentObjectKind,
    /// Root-confined deterministic remote key.
    pub remote_key: String,
    /// Caller-owned immutable source version, never a credential.
    pub source_version: String,
    /// Exact complete object length.
    pub bytes: u64,
    /// Lowercase SHA-256 of the complete object.
    pub sha256: String,
    /// Frozen sequential multipart target size.
    pub part_bytes: u64,
    /// Complete contiguous multipart plan.
    pub parts: Vec<PlannedPart>,
    /// Required verification level.
    pub verification: VerificationLevel,
}

impl UploadPlan {
    /// Validates all immutable identities, ranges, and size relationships.
    ///
    /// # Errors
    ///
    /// Returns an error for unknown schemas, unsafe keys or identifiers,
    /// malformed digests, or incomplete multipart coverage.
    pub fn validate(&self) -> Result<(), CloudDriveError> {
        if self.schema != UPLOAD_PLAN_SCHEMA {
            return Err(CloudDriveError::InvalidPlan(format!(
                "unsupported upload-plan schema {:?}",
                self.schema
            )));
        }
        for (name, value) in [
            ("attempt_id", self.attempt_id.as_str()),
            ("destination_id", self.destination_id.as_str()),
            (
                "destination_generation",
                self.destination_generation.as_str(),
            ),
            ("backup_set_id", self.backup_set_id.as_str()),
            ("content_object_id", self.content_object_id.as_str()),
            ("source_version", self.source_version.as_str()),
        ] {
            validate_token(name, value)?;
        }
        validate_remote_key(&self.remote_key)?;
        validate_sha256("content object sha256", &self.sha256)?;
        if self.bytes == 0 || self.part_bytes == 0 {
            return Err(CloudDriveError::InvalidPlan(
                "upload bytes and part bytes must be non-zero".to_owned(),
            ));
        }
        validate_parts(self.bytes, self.part_bytes, &self.parts)
    }

    /// Returns the canonical SHA-256 identity of the complete plan.
    ///
    /// # Errors
    ///
    /// Returns an error when validation or canonical JSON encoding fails.
    pub fn digest(&self) -> Result<String, CloudDriveError> {
        self.validate()?;
        canonical_digest(self)
    }
}

/// Generates complete contiguous part ranges for an immutable object.
///
/// # Errors
///
/// Returns an error for zero sizes, excessive part count, or arithmetic
/// overflow.
pub fn plan_parts(bytes: u64, part_bytes: u64) -> Result<Vec<PlannedPart>, CloudDriveError> {
    if bytes == 0 || part_bytes == 0 {
        return Err(CloudDriveError::InvalidPlan(
            "upload bytes and part bytes must be non-zero".to_owned(),
        ));
    }
    let count = bytes.div_ceil(part_bytes);
    if count
        > u64::try_from(MAXIMUM_PARTS).map_err(|error| {
            CloudDriveError::InvalidPlan(format!("maximum part count conversion: {error}"))
        })?
    {
        return Err(CloudDriveError::InvalidPlan(format!(
            "upload exceeds the {MAXIMUM_PARTS} part bound"
        )));
    }
    let mut parts = Vec::with_capacity(usize::try_from(count).map_err(|error| {
        CloudDriveError::InvalidPlan(format!("part count conversion: {error}"))
    })?);
    let mut offset = 0_u64;
    for number in 1..=count {
        let length = part_bytes.min(bytes - offset);
        parts.push(PlannedPart {
            number: u32::try_from(number).map_err(|error| {
                CloudDriveError::InvalidPlan(format!("part number conversion: {error}"))
            })?,
            offset,
            length,
        });
        offset = offset
            .checked_add(length)
            .ok_or_else(|| CloudDriveError::InvalidPlan("multipart offset overflow".to_owned()))?;
    }
    Ok(parts)
}

/// Durable provider session identity safe to retain in the Hawk journal.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UploadSession {
    /// Stable provider object identity allocated during prepare.
    pub native_object_id: String,
    /// Stable provider multipart upload identity.
    pub native_upload_id: String,
    /// Optional absolute provider-reported expiry in Unix milliseconds.
    pub expires_at_unix_ms: Option<i64>,
}

impl UploadSession {
    pub(crate) fn validate(&self) -> Result<(), CloudDriveError> {
        validate_provider_identity("native object id", &self.native_object_id)?;
        validate_provider_identity("native upload id", &self.native_upload_id)?;
        if self.expires_at_unix_ms.is_some_and(|value| value <= 0) {
            return Err(CloudDriveError::InvalidAdapter(
                "upload-session expiry must be positive".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Stable exact provider object evidence retained after completion.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RemoteObject {
    /// Stable provider-native object identity.
    pub native_id: String,
    /// Stable provider version or generation identity.
    pub provider_version: String,
    /// Exact observed object length.
    pub bytes: u64,
    /// Digest of the normalized complete remote identity evidence.
    pub remote_identity_digest: String,
}

impl RemoteObject {
    /// Validates bounded provider identities, exact size, and identity digest.
    ///
    /// # Errors
    ///
    /// Returns an error for unbounded or URL-shaped provider identities,
    /// zero bytes, or a malformed digest.
    pub fn validate(&self) -> Result<(), CloudDriveError> {
        validate_provider_identity("remote native id", &self.native_id)?;
        validate_provider_identity("remote provider version", &self.provider_version)?;
        validate_sha256("remote identity digest", &self.remote_identity_digest)?;
        if self.bytes == 0 {
            return Err(CloudDriveError::InvalidAdapter(
                "remote object must not be empty".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Durable exact receipt for one uploaded multipart range.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UploadedPartReceipt {
    /// One-based planned part number.
    pub number: u32,
    /// Exact uploaded byte length.
    pub bytes: u64,
    /// Lowercase SHA-256 computed over the uploaded part body.
    pub sha256: String,
    /// Optional bounded provider completion identity such as an `ETag`.
    pub provider_part_identity: Option<String>,
}

impl UploadedPartReceipt {
    pub(crate) fn validate_for(&self, part: &PlannedPart) -> Result<(), CloudDriveError> {
        validate_sha256("uploaded part sha256", &self.sha256)?;
        if self.number != part.number || self.bytes != part.length {
            return Err(CloudDriveError::InvalidAdapter(format!(
                "part receipt {} does not match its planned range",
                self.number
            )));
        }
        if let Some(identity) = &self.provider_part_identity {
            validate_provider_identity("provider part identity", identity)?;
        }
        Ok(())
    }
}

pub(crate) fn canonical_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, CloudDriveError> {
    serde_json::to_vec(value).map_err(|error| CloudDriveError::Encoding(error.to_string()))
}

pub(crate) fn canonical_digest<T: Serialize>(value: &T) -> Result<String, CloudDriveError> {
    Ok(hex::encode(Sha256::digest(canonical_bytes(value)?)))
}

pub(crate) fn validate_token(name: &str, value: &str) -> Result<(), CloudDriveError> {
    if value.is_empty()
        || value.len() > 192
        || !value.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'_' | b'-' | b'.' | b'/' | b':')
        })
        || value.contains("//")
        || value.contains("..")
    {
        return Err(CloudDriveError::InvalidPlan(format!(
            "{name} must be a bounded lowercase stable identifier"
        )));
    }
    Ok(())
}

pub(crate) fn validate_sha256(name: &str, value: &str) -> Result<(), CloudDriveError> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        return Err(CloudDriveError::InvalidPlan(format!(
            "{name} must be lowercase SHA-256"
        )));
    }
    Ok(())
}

fn validate_parts(
    bytes: u64,
    part_bytes: u64,
    parts: &[PlannedPart],
) -> Result<(), CloudDriveError> {
    if parts.is_empty() || parts.len() > MAXIMUM_PARTS {
        return Err(CloudDriveError::InvalidPlan(format!(
            "part count must be between 1 and {MAXIMUM_PARTS}"
        )));
    }
    let mut offset = 0_u64;
    for (index, part) in parts.iter().enumerate() {
        let expected_number = u32::try_from(index + 1).map_err(|error| {
            CloudDriveError::InvalidPlan(format!("part number conversion: {error}"))
        })?;
        let final_part = index + 1 == parts.len();
        if part.number != expected_number
            || part.offset != offset
            || part.length == 0
            || part.length > part_bytes
            || (!final_part && part.length != part_bytes)
        {
            return Err(CloudDriveError::InvalidPlan(format!(
                "multipart range {} is not canonical and contiguous",
                part.number
            )));
        }
        offset = offset
            .checked_add(part.length)
            .ok_or_else(|| CloudDriveError::InvalidPlan("multipart range overflow".to_owned()))?;
    }
    if offset != bytes {
        return Err(CloudDriveError::InvalidPlan(
            "multipart ranges do not cover the exact object".to_owned(),
        ));
    }
    Ok(())
}

fn validate_remote_key(value: &str) -> Result<(), CloudDriveError> {
    if value.is_empty()
        || value.len() > 1024
        || value.starts_with('/')
        || value.contains('\\')
        || value.contains("://")
        || value.split('/').any(|component| {
            component.is_empty()
                || component.len() > 255
                || matches!(component, "." | "..")
                || component.chars().any(char::is_control)
        })
    {
        return Err(CloudDriveError::InvalidPlan(
            "remote key must be a bounded root-confined relative path".to_owned(),
        ));
    }
    Ok(())
}

fn validate_provider_identity(name: &str, value: &str) -> Result<(), CloudDriveError> {
    if value.is_empty()
        || value.len() > 512
        || value.contains("://")
        || value
            .chars()
            .any(|character| character.is_control() || matches!(character, '\r' | '\n' | '\0'))
    {
        return Err(CloudDriveError::InvalidAdapter(format!(
            "{name} is empty, unbounded, URL-shaped, or contains control bytes"
        )));
    }
    Ok(())
}
