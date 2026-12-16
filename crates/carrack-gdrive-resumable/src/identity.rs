//! Exact metadata expectations and root-scoped verification.

use super::{
    DriveError, DriveFileMetadata, ExactNameSiblings, FolderEdge, Result, validate_id,
    validate_name,
};
use serde::{Deserialize, Serialize};

/// Explicit interpretation of a projected metadata field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldExpectation<T> {
    /// The field must be present and exactly equal.
    Require(T),
    /// An omitted field represents a specific sentinel (My Drive).
    AbsentMeans {
        /// Value required after mapping absence.
        expected: T,
        /// Value supplied when the provider omits the field.
        absent_sentinel: T,
    },
    /// If present, the field must equal the expected value. Absence may
    /// require stronger readback evidence.
    Optional {
        /// Required value when the provider returns the field.
        expected: T,
    },
    /// The caller deliberately did not request this field.
    NotRequested,
}

impl<T: PartialEq + Copy> FieldExpectation<T> {
    /// Evaluate exactly one optional observation against its expectation.
    #[must_use]
    pub fn matches(&self, value: Option<T>) -> bool {
        match self {
            Self::Require(expected) => value.as_ref() == Some(expected),
            Self::AbsentMeans {
                expected,
                absent_sentinel,
            } => value.as_ref().unwrap_or(absent_sentinel) == expected,
            Self::Optional { expected } => {
                value.as_ref().is_none_or(|observed| observed == expected)
            }
            Self::NotRequested => true,
        }
    }
}

/// One pinned binary file and its explicit metadata projection expectations.
#[derive(Clone, Copy, Debug)]
pub struct ExpectedFile<'a> {
    /// Exact provider file identifier.
    pub id: &'a str,
    /// Pinned immediate parent folder identity.
    pub parent_id: &'a str,
    /// Exact provider-visible name.
    pub name: &'a str,
    /// Exact byte length in the projected wire type.
    pub size: u64,
    /// Provider drive identity or explicit My Drive expectation.
    pub drive_id: FieldExpectation<&'a str>,
    /// Projected MIME type or explicit field expectation.
    pub mime_type: FieldExpectation<&'a str>,
    /// Projected file version or explicit field expectation.
    pub version: FieldExpectation<u64>,
    /// Projected SHA-256 or explicit checksum expectation.
    pub sha256_checksum: FieldExpectation<[u8; 32]>,
    /// Projected immutable head revision or explicit expectation.
    pub head_revision_id: FieldExpectation<&'a str>,
}

impl<'a> ExpectedFile<'a> {
    /// An exact location and size for projections which omit optional fields.
    #[must_use]
    pub const fn location(id: &'a str, parent_id: &'a str, name: &'a str, size: u64) -> Self {
        Self {
            id,
            parent_id,
            name,
            size,
            drive_id: FieldExpectation::NotRequested,
            mime_type: FieldExpectation::NotRequested,
            version: FieldExpectation::NotRequested,
            sha256_checksum: FieldExpectation::NotRequested,
            head_revision_id: FieldExpectation::NotRequested,
        }
    }

    /// Validate the immutable file ID, name, single pinned parent, explicit
    /// non-trashed state and drive observation before checking content.
    /// # Errors
    /// Returns `Identity` or `DriveIdentity` for an out-of-scope response.
    pub fn validate_scope(
        &self,
        id: &str,
        name: &str,
        parents: &[String],
        trashed: Option<bool>,
        drive_id: Option<&str>,
    ) -> Result<()> {
        validate_id(self.id)?;
        validate_id(self.parent_id)?;
        validate_name(self.name)?;
        if id != self.id
            || name != self.name
            || parents != [self.parent_id]
            || trashed != Some(false)
            || self.id == self.parent_id
        {
            return Err(DriveError::Identity);
        }
        if !self.drive_id.matches(drive_id) {
            return Err(DriveError::DriveIdentity);
        }
        Ok(())
    }

    /// Verify a narrow revision-pinned wire projection without inventing
    /// values for fields omitted from the query. A malformed present field
    /// cannot masquerade as an absent optional checksum.
    #[must_use]
    pub fn projected_verification_decision(
        &self,
        meta: &super::ProjectedFileMetadata,
        policy_allows_lookup: bool,
    ) -> DriveVerificationDecision {
        let observed_drive = meta.drive_id.as_deref();
        let checksum = match meta.sha256_checksum.as_deref() {
            Some(value) => match super::decode_sha256(value) {
                Some(digest) => Some(digest),
                None => return DriveVerificationDecision::RejectMismatch,
            },
            None => None,
        };
        let version = match meta.version.as_deref() {
            Some(value) if self.version != FieldExpectation::NotRequested => {
                match super::decimal(value).filter(|v| *v != 0) {
                    Some(version) => Some(version),
                    None => return DriveVerificationDecision::RejectMismatch,
                }
            }
            _ => None,
        };
        let revision = meta.head_revision_id.as_deref().map(str::trim);
        if self.head_revision_id != FieldExpectation::NotRequested && revision == Some("") {
            return DriveVerificationDecision::RejectMismatch;
        }
        if self
            .validate_scope(
                &meta.id,
                &meta.name,
                &meta.parents,
                meta.trashed,
                observed_drive,
            )
            .is_err()
            || meta.size.as_deref().and_then(super::decimal) != Some(self.size)
            || !self.mime_type.matches(meta.mime_type.as_deref())
            || !self.version.matches(version)
            || !self.sha256_checksum.matches(checksum)
            || !self.head_revision_id.matches(revision)
        {
            return DriveVerificationDecision::RejectMismatch;
        }
        if policy_allows_lookup
            && matches!(
                self.sha256_checksum,
                FieldExpectation::Require(_) | FieldExpectation::Optional { .. }
            )
            && checksum.is_some()
            && meta
                .head_revision_id
                .as_ref()
                .is_some_and(|v| !v.trim().is_empty())
        {
            DriveVerificationDecision::LookupPlusEnvelopeRangeVerify
        } else {
            DriveVerificationDecision::RequireFullByobReadback
        }
    }

    /// Apply all explicit expectations to an observation, including the
    /// absent-checksum fallback. Provider equality alone never proves bytes;
    /// caller policy determines whether envelope verification is sufficient.
    #[must_use]
    pub fn verification_decision(
        &self,
        meta: &DriveFileMetadata,
        policy_allows_lookup: bool,
    ) -> DriveVerificationDecision {
        if super::validate_file_identity(meta, *self).is_err() {
            return DriveVerificationDecision::RejectMismatch;
        }
        if policy_allows_lookup
            && matches!(
                self.sha256_checksum,
                FieldExpectation::Require(_) | FieldExpectation::Optional { .. }
            )
            && meta.sha256_checksum.is_some()
            && meta
                .head_revision_id
                .as_ref()
                .is_some_and(|s| !s.is_empty())
        {
            DriveVerificationDecision::LookupPlusEnvelopeRangeVerify
        } else {
            DriveVerificationDecision::RequireFullByobReadback
        }
    }
}

/// Dedicated non-root drive scope and explicit immutable filename prefix.
/// This is only a location constraint, never a receipt or authority to write.
#[derive(Clone, Copy, Debug)]
pub struct PinnedRootScope<'a> {
    drive_id: &'a str,
    root_folder_id: &'a str,
    object_prefix: &'a str,
}

impl<'a> PinnedRootScope<'a> {
    /// Validate a dedicated root, drive ID and nonempty name prefix.
    /// # Errors
    /// Invalid drive/root identifiers, aliases, or unsafe prefixes.
    pub fn new(
        drive_id: &'a str,
        root_folder_id: &'a str,
        object_prefix: &'a str,
    ) -> std::result::Result<Self, &'static str> {
        if drive_id.is_empty()
            || drive_id.len() > 128
            || matches!(drive_id, "." | "..")
            || !drive_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
        {
            return Err("invalid drive_id for pinned sink scope");
        }
        if root_folder_id.is_empty()
            || root_folder_id.len() > 256
            || matches!(
                root_folder_id.to_ascii_lowercase().as_str(),
                "root" | "my-drive" | "mydrive" | "/" | "." | ".."
            )
            || root_folder_id
                .bytes()
                .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'\\'))
        {
            return Err("root_folder_id must pin a dedicated non-root folder");
        }
        if !(4..=64).contains(&object_prefix.len())
            || !object_prefix
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
            || !object_prefix.ends_with(['-', '_'])
        {
            return Err(
                "object_prefix must be 4..=64 lowercase ASCII chars ending with '-' or '_'",
            );
        }
        Ok(Self {
            drive_id,
            root_folder_id,
            object_prefix,
        })
    }

    /// The exact drive, direct parent and filename must remain in scope.
    #[must_use]
    pub fn contains(self, drive_id: &str, parent_folder_id: &str, file_name: &str) -> bool {
        self.drive_id == drive_id
            && self.root_folder_id == parent_folder_id
            && file_name.starts_with(self.object_prefix)
            && file_name.len() > self.object_prefix.len()
            && !file_name.contains(['/', '\\'])
    }

    /// Validate the actual rooted path from the pinned root through fresh,
    /// complete exact-name sibling scans, including the drive pin.
    /// # Errors
    /// Missing/ambiguous/moved folders, cross-drive or cyclic path.
    pub fn verify_folder_chain(
        self,
        root: &DriveFileMetadata,
        expected: &[FolderEdge<'a>],
        observed: &[ExactNameSiblings],
    ) -> Result<&'a str> {
        if !(FieldExpectation::AbsentMeans {
            expected: self.drive_id,
            absent_sentinel: "my_drive",
        })
        .matches(root.drive_id.as_deref())
        {
            return Err(DriveError::DriveIdentity);
        }
        super::verify_rooted_folder_chain(self.root_folder_id, root, expected, observed)
    }
}

/// Immutable revision identity with optional provider checksum.
/// The serde shape is kept stable for existing receipt adapters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoogleDriveRemoteIdentity {
    /// Provider drive identity or explicit My Drive expectation.
    pub drive_id: String,
    /// Exact provider file identifier.
    pub file_id: String,
    /// Projected immutable head revision or explicit expectation.
    pub head_revision_id: Option<String>,
    /// Projected SHA-256 or explicit checksum expectation.
    pub sha256_checksum: Option<String>,
    /// Exact observed size in bytes.
    pub size_bytes: u64,
}

/// Evidence still required after observing the provider's projected fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriveVerificationDecision {
    /// Matched provider checksum and immutable revision; envelope ranges remain required.
    LookupPlusEnvelopeRangeVerify,
    /// Exact full readback must be performed.
    RequireFullByobReadback,
    /// A present field disagrees with the pinned expectation.
    RejectMismatch,
}

/// Select verification strength for a revision identity. An optional checksum
/// is not equality by default: absence forces full readback; mismatch is fatal.
#[must_use]
pub fn evaluate_google_drive_verification(
    policy_allows_lookup_verify: bool,
    identity: &GoogleDriveRemoteIdentity,
    expected_cipher_sha256: &str,
    expected_encoded_bytes: u64,
) -> DriveVerificationDecision {
    let expected = expected_cipher_sha256.to_ascii_lowercase();
    let observed = identity
        .sha256_checksum
        .as_ref()
        .map(|v| v.to_ascii_lowercase());
    if identity.size_bytes != expected_encoded_bytes
        || !(FieldExpectation::Optional {
            expected: expected.as_str(),
        })
        .matches(observed.as_deref())
    {
        return DriveVerificationDecision::RejectMismatch;
    }
    if policy_allows_lookup_verify
        && observed.is_some()
        && identity
            .head_revision_id
            .as_ref()
            .is_some_and(|v| !v.is_empty())
    {
        DriveVerificationDecision::LookupPlusEnvelopeRangeVerify
    } else {
        DriveVerificationDecision::RequireFullByobReadback
    }
}

/// Require freshly re-observed revision identity to agree exactly with the
/// identity pinned before envelope/full verification.
/// # Errors
/// Any change of drive, file ID, checksum presence/value, revision or size.
pub fn validate_revision_readback(
    before: &GoogleDriveRemoteIdentity,
    after: &GoogleDriveRemoteIdentity,
) -> Result<()> {
    if before != after {
        return Err(DriveError::MetadataDrift);
    }
    Ok(())
}
