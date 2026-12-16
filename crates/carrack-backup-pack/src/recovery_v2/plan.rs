use super::{MAX_D1_SAFE_INTEGER, canonical_sha256, digest, exact_positive, require};
use crate::{
    FrozenPackManifest, MAX_CLOUDFLARE_SEAL_PACK_BYTES, MAX_RECOVERY_MEMBERS,
    MEMBER_CODECS_V4_FORMAT_VERSION, PackError, carrenc1_encoded_bytes,
};
use serde::{Deserialize, Serialize};

/// Canonical data object plan schema.
pub const DATA_OBJECT_PLAN_SCHEMA: &str = "carrack-v2-data-object-plan/v1";

/// The distinct data and recovery object lanes in a generation.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ObjectRole {
    /// A pack of frozen source members or extents.
    Data,
    /// A pack containing generation recovery metadata.
    Recovery,
}

impl ObjectRole {
    /// Returns the canonical role prefix for an object ordinal.
    #[must_use]
    pub const fn ordinal_prefix(self) -> char {
        match self {
            Self::Data => 'D',
            Self::Recovery => 'R',
        }
    }
}

/// Parses a canonical numeric data or recovery ordinal.
///
/// # Errors
///
/// Returns an error for a wrong role, leading zero, overflow, or invalid syntax.
pub fn ordinal_index(value: &str, role: ObjectRole) -> Result<u64, PackError> {
    let suffix = value
        .strip_prefix(role.ordinal_prefix())
        .ok_or_else(|| super::invalid("object ordinal role mismatch"))?;
    require(
        !suffix.is_empty()
            && suffix.bytes().all(|b| b.is_ascii_digit())
            && (suffix == "0" || !suffix.starts_with('0')),
        "noncanonical object ordinal",
    )?;
    let index = suffix
        .parse::<u64>()
        .map_err(|_| super::invalid("object ordinal overflow"))?;
    require(
        index <= MAX_D1_SAFE_INTEGER,
        "object ordinal exceeds D1's exact range",
    )?;
    Ok(index)
}

/// Exact contiguous range of generation inventory members in a data pack.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MemberRange {
    /// Zero-based ordinal of the first canonical inventory member.
    pub first_member_ordinal: u64,
    /// Exact number of members in the pack.
    pub member_count: u64,
    /// SHA-256 of the compact typed frozen manifest.
    pub frozen_manifest_sha256_hex: String,
}

impl MemberRange {
    /// Validates range bounds and manifest commitment.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty or oversized range or malformed digest.
    pub fn validate(&self) -> Result<(), PackError> {
        require(
            self.member_count > 0 && self.member_count <= MAX_RECOVERY_MEMBERS as u64,
            "invalid pack member range count",
        )?;
        require(
            self.first_member_ordinal
                .checked_add(self.member_count)
                .is_some_and(|end| end <= MAX_D1_SAFE_INTEGER),
            "member range overflow",
        )?;
        digest(&self.frozen_manifest_sha256_hex)
    }

    /// Computes the exact canonical member-range digest.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid range metadata or encoding failure.
    pub fn sha256(&self) -> Result<String, PackError> {
        self.validate()?;
        canonical_sha256(self)
    }
}

/// Canonical entry in the data-object-plan document, without the full-plan role tag.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DataObjectPlanEntry {
    /// Canonical D-prefixed ordinal.
    pub ordinal: String,
    /// Exact complete CARRPKV2 SHA-256.
    pub plaintext_sha256_hex: String,
    /// Exact complete plaintext pack bytes.
    pub plaintext_bytes: u64,
    /// Frozen pack wire version (4 for Phase 1).
    pub wire_version: u16,
    /// Contiguous original member or extent inventory range.
    pub member_range: MemberRange,
    /// CARRENC1 plaintext frame manifest commitment.
    pub frame_manifest_digest_hex: String,
}

fn validate_geometry(
    ordinal: &str,
    role: ObjectRole,
    bytes: u64,
    sha: &str,
    version: u16,
    frame: &str,
) -> Result<(), PackError> {
    ordinal_index(ordinal, role)?;
    exact_positive(bytes)?;
    require(
        bytes <= MAX_CLOUDFLARE_SEAL_PACK_BYTES
            && carrenc1_encoded_bytes(bytes)? <= MAX_CLOUDFLARE_SEAL_PACK_BYTES
            && version == MEMBER_CODECS_V4_FORMAT_VERSION,
        "invalid Phase 1 pack geometry or wire version",
    )?;
    digest(sha)?;
    digest(frame)
}

impl DataObjectPlanEntry {
    /// Validates the exact data object binding.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed geometry, ordinal, or digest.
    pub fn validate(&self) -> Result<(), PackError> {
        validate_geometry(
            &self.ordinal,
            ObjectRole::Data,
            self.plaintext_bytes,
            &self.plaintext_sha256_hex,
            self.wire_version,
            &self.frame_manifest_digest_hex,
        )?;
        self.member_range.validate()
    }
}

/// A recovery object, built only after the prepared checkpoint is signed.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RecoveryObjectPlanEntry {
    /// Canonical R-prefixed ordinal.
    pub ordinal: String,
    /// Exact complete CARRPKV2 SHA-256.
    pub plaintext_sha256_hex: String,
    /// Exact complete plaintext pack bytes.
    pub plaintext_bytes: u64,
    /// Frozen pack wire version.
    pub wire_version: u16,
    /// SHA-256 of compact typed frozen manifest.
    pub frozen_manifest_sha256_hex: String,
    /// CARRENC1 plaintext frame manifest commitment.
    pub frame_manifest_digest_hex: String,
}

impl RecoveryObjectPlanEntry {
    /// Validates the exact recovery object binding.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed geometry, ordinal, or digest.
    pub fn validate(&self) -> Result<(), PackError> {
        validate_geometry(
            &self.ordinal,
            ObjectRole::Recovery,
            self.plaintext_bytes,
            &self.plaintext_sha256_hex,
            self.wire_version,
            &self.frame_manifest_digest_hex,
        )?;
        digest(&self.frozen_manifest_sha256_hex)
    }
}

/// Full-plan entry with the role tag serialized first.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "role", rename_all = "snake_case", deny_unknown_fields)]
pub enum ObjectPlanEntry {
    /// Data pack with its canonical generation member range.
    Data(DataObjectPlanEntry),
    /// Recovery pack without a data member range.
    Recovery(RecoveryObjectPlanEntry),
}

/// Complete immutable object plan, sorted data before recovery.
pub type FullObjectPlan = Vec<ObjectPlanEntry>;

impl ObjectPlanEntry {
    /// Role of this immutable object.
    #[must_use]
    pub const fn role(&self) -> ObjectRole {
        match self {
            Self::Data(_) => ObjectRole::Data,
            Self::Recovery(_) => ObjectRole::Recovery,
        }
    }
    /// Canonical ordinal.
    #[must_use]
    pub fn ordinal(&self) -> &str {
        match self {
            Self::Data(entry) => &entry.ordinal,
            Self::Recovery(entry) => &entry.ordinal,
        }
    }
    /// Exact complete pack length.
    #[must_use]
    pub const fn plaintext_bytes(&self) -> u64 {
        match self {
            Self::Data(entry) => entry.plaintext_bytes,
            Self::Recovery(entry) => entry.plaintext_bytes,
        }
    }
    /// Exact complete pack digest.
    #[must_use]
    pub fn plaintext_sha256_hex(&self) -> &str {
        match self {
            Self::Data(entry) => &entry.plaintext_sha256_hex,
            Self::Recovery(entry) => &entry.plaintext_sha256_hex,
        }
    }
    /// Frozen CARRPKV2 version.
    #[must_use]
    pub const fn wire_version(&self) -> u16 {
        match self {
            Self::Data(entry) => entry.wire_version,
            Self::Recovery(entry) => entry.wire_version,
        }
    }
    /// Compact frozen manifest commitment.
    #[must_use]
    pub fn frozen_manifest_sha256_hex(&self) -> &str {
        match self {
            Self::Data(entry) => &entry.member_range.frozen_manifest_sha256_hex,
            Self::Recovery(entry) => &entry.frozen_manifest_sha256_hex,
        }
    }
    /// Frozen CARRENC1 plaintext frame commitment.
    #[must_use]
    pub fn frame_manifest_digest_hex(&self) -> &str {
        match self {
            Self::Data(entry) => &entry.frame_manifest_digest_hex,
            Self::Recovery(entry) => &entry.frame_manifest_digest_hex,
        }
    }
    /// Data member range when applicable.
    #[must_use]
    pub const fn member_range(&self) -> Option<&MemberRange> {
        match self {
            Self::Data(entry) => Some(&entry.member_range),
            Self::Recovery(_) => None,
        }
    }
    /// Verifies the immutable entry's field bounds.
    ///
    /// # Errors
    ///
    /// Returns an error when its role, geometry or digests are invalid.
    pub fn validate(&self) -> Result<(), PackError> {
        match self {
            Self::Data(entry) => entry.validate(),
            Self::Recovery(entry) => entry.validate(),
        }
    }
    /// Canonical object plan binding including the role tag.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid entry or failed encoding.
    pub fn plan_binding_digest_hex(&self) -> Result<String, PackError> {
        self.validate()?;
        canonical_sha256(self)
    }
    /// Binds a local frozen pack manifest to this exact plan entry.
    ///
    /// # Errors
    ///
    /// Returns an error on any version, geometry, digest, or count mismatch.
    pub fn verify_manifest(&self, manifest: &FrozenPackManifest) -> Result<(), PackError> {
        self.validate()?;
        require(
            manifest.wire_version == Some(self.wire_version())
                && manifest.expected_pack_bytes == self.plaintext_bytes()
                && manifest.expected_pack_sha256 == self.plaintext_sha256_hex()
                && self
                    .member_range()
                    .is_none_or(|range| range.member_count == manifest.members.len() as u64)
                && canonical_sha256(manifest)? == self.frozen_manifest_sha256_hex(),
            "pack manifest disagrees with immutable object plan",
        )
    }
}

/// Canonical, data-only physical plan committed by the prepared checkpoint.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DataObjectPlan {
    /// Schema identity.
    pub schema: String,
    /// Data entries in contiguous numeric D-ordinal order.
    pub entries: Vec<DataObjectPlanEntry>,
}

impl DataObjectPlan {
    /// Validates canonical order and exact contiguous member coverage.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, missing, duplicate, or reordered entries.
    pub fn validate(&self) -> Result<(), PackError> {
        require(
            self.schema == DATA_OBJECT_PLAN_SCHEMA && !self.entries.is_empty(),
            "invalid or empty data object plan",
        )?;
        let mut next_member = 0_u64;
        for (index, entry) in self.entries.iter().enumerate() {
            entry.validate()?;
            require(
                ordinal_index(&entry.ordinal, ObjectRole::Data)? == index as u64
                    && entry.member_range.first_member_ordinal == next_member,
                "data plan order or member range gap",
            )?;
            next_member += entry.member_range.member_count;
        }
        Ok(())
    }

    /// Reconstructs the exact data-only document from a complete full plan.
    ///
    /// # Errors
    ///
    /// Returns an error on any missing or out-of-order data or recovery entry.
    pub fn from_full_plan(entries: &[ObjectPlanEntry]) -> Result<Self, PackError> {
        let mut data = Vec::new();
        let mut recovery_count = 0_u64;
        for entry in entries {
            entry.validate()?;
            match entry {
                ObjectPlanEntry::Data(value) => {
                    require(recovery_count == 0, "data entry follows a recovery object")?;
                    data.push(value.clone());
                }
                ObjectPlanEntry::Recovery(value) => {
                    require(
                        ordinal_index(&value.ordinal, ObjectRole::Recovery)? == recovery_count,
                        "recovery plan ordinal gap",
                    )?;
                    recovery_count += 1;
                }
            }
        }
        require(
            recovery_count > 0,
            "full object plan lacks primary recovery R0",
        )?;
        let result = Self {
            schema: DATA_OBJECT_PLAN_SCHEMA.to_owned(),
            entries: data,
        };
        result.validate()?;
        Ok(result)
    }

    /// Computes the physical plan root over canonical data-only bytes.
    ///
    /// # Errors
    ///
    /// Returns an error on invalid plan or encoding failure.
    pub fn physical_plan_root(&self) -> Result<String, PackError> {
        self.validate()?;
        canonical_sha256(self)
    }
}

/// Validates a complete plan and returns its full canonical digest.
///
/// # Errors
///
/// Returns an error on invalid ordering, geometry, or encoding.
pub fn full_plan_digest(entries: &[ObjectPlanEntry]) -> Result<String, PackError> {
    DataObjectPlan::from_full_plan(entries)?;
    canonical_sha256(entries)
}
