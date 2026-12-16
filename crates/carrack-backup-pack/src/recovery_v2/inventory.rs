use super::{
    MAX_D1_SAFE_INTEGER, NATIVE_VERIFIER_REVISION, ObjectPlanEntry, ObjectRole, canonical_sha256,
    digest, exact_positive, extent_member_id, extent_path_digest, require, validate_base_member_id,
    validate_portable_path,
};
use crate::{FrozenPackManifest, FrozenPackMember, PackError, V4_PACK_FORMAT_REVISION};
use serde::{Deserialize, Serialize};

/// Canonical generation inventory JSON Lines record schema.
pub const GENERATION_INVENTORY_SCHEMA: &str = "carrack-v2-generation-inventory/v1";
/// Exact native verification evidence record schema.
pub const NATIVE_VERIFICATION_SCHEMA: &str = "carrack-v2-native-verification/v1";
/// Smallest admitted file-extent size.
pub const MIN_EXTENT_BYTES: u64 = 64 * 1024 * 1024;
/// Largest admitted file-extent size.
pub const MAX_EXTENT_BYTES: u64 = 512 * 1024 * 1024;
/// Largest decoded chunk of an inventory recovery member.
pub const MAX_RECOVERY_INVENTORY_CHUNK_BYTES: u64 = 256 * 1024 * 1024;

/// One ordered extent of a large original file.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InventoryExtent {
    /// Zero-based extent index.
    pub index: u32,
    /// Exact original file offset.
    pub offset: u64,
    /// Exact original extent length.
    pub length: u64,
    /// Domain-separated immutable extent member identity.
    pub logical_member_id: String,
    /// SHA-256 of the original extent bytes.
    pub sha256: String,
}

/// One original file in the canonical generation inventory. Records are in
/// source layout order; a small file occupies one canonical member ordinal,
/// and a large file occupies one ordinal for each ordered extent.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GenerationInventoryRecord {
    /// Schema identity.
    pub schema: String,
    /// Original file member identity; never an extent ID.
    pub base_member_id: String,
    /// Portable original file path.
    pub path: String,
    /// Exact whole-file length (including empty files).
    pub total_length: u64,
    /// Exact whole-file SHA-256.
    pub whole_file_sha256: String,
    /// Frozen extent size for the dataset.
    pub extent_bytes: u64,
    /// First canonical member ordinal occupied by this file.
    pub first_member_ordinal: u64,
    /// Ordered extents for files larger than the frozen extent size.
    pub extents: Vec<InventoryExtent>,
}

impl GenerationInventoryRecord {
    /// Number of immutable pack members representing this file.
    #[must_use]
    pub fn member_count(&self) -> u64 {
        (self.extents.len() as u64).max(1)
    }

    /// Validates the exact ordered non-overlapping extent coverage.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid geometry, identity or digests.
    pub fn validate(&self) -> Result<(), PackError> {
        require(
            self.schema == GENERATION_INVENTORY_SCHEMA,
            "unsupported generation inventory schema",
        )?;
        validate_base_member_id(&self.base_member_id)?;
        validate_portable_path(&self.path)?;
        digest(&self.whole_file_sha256)?;
        require(
            (MIN_EXTENT_BYTES..=MAX_EXTENT_BYTES).contains(&self.extent_bytes)
                && self.total_length <= MAX_D1_SAFE_INTEGER,
            "invalid file or extent geometry",
        )?;
        require(
            self.first_member_ordinal
                .checked_add(self.member_count())
                .is_some_and(|end| end <= MAX_D1_SAFE_INTEGER),
            "inventory member ordinal overflow",
        )?;
        if self.total_length <= self.extent_bytes {
            require(
                self.extents.is_empty(),
                "small member must retain base file identity",
            )?;
            return Ok(());
        }
        require(
            self.extents.len() as u64 == self.total_length.div_ceil(self.extent_bytes),
            "incomplete extent coverage",
        )?;
        let mut next = 0;
        for (index, extent) in self.extents.iter().enumerate() {
            let length = (self.total_length - next).min(self.extent_bytes);
            require(
                u64::from(extent.index) == index as u64
                    && extent.offset == next
                    && extent.length == length
                    && extent.logical_member_id
                        == extent_member_id(&self.base_member_id, extent.index)?,
                "invalid extent order, range, or identity",
            )?;
            extent_path_digest(&self.path, extent.offset, extent.length)?;
            digest(&extent.sha256)?;
            next += length;
        }
        require(
            next == self.total_length,
            "extent coverage does not reach the whole file",
        )
    }

    /// Binds one canonical inventory member to the exact manifest member.
    ///
    /// # Errors
    ///
    /// Returns an error for a wrong index, identity, path, length, or digest.
    pub fn verify_member(&self, index: usize, member: &FrozenPackMember) -> Result<(), PackError> {
        let (id, path, length, hash) = if self.extents.is_empty() {
            require(index == 0, "small file member index mismatch")?;
            (
                &self.base_member_id,
                super::extent::base_path_digest(&self.path)?,
                self.total_length,
                &self.whole_file_sha256,
            )
        } else {
            let extent = self
                .extents
                .get(index)
                .ok_or_else(|| super::invalid("extent member index mismatch"))?;
            (
                &extent.logical_member_id,
                extent_path_digest(&self.path, extent.offset, extent.length)?,
                extent.length,
                &extent.sha256,
            )
        };
        require(
            member.logical_member_id == *id
                && member.logical_path_digest == path
                && member.length == length
                && member.sha256 == *hash,
            "pack member disagrees with canonical inventory",
        )
    }
}

/// Native verification evidence included in recovery packs for every data pack.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NativeVerificationEvidence {
    /// Schema identity.
    pub schema: String,
    /// Data object ordinal.
    pub ordinal: String,
    /// Exact whole pack digest.
    pub plaintext_sha256_hex: String,
    /// Exact whole pack bytes.
    pub plaintext_bytes: u64,
    /// Canonical frozen manifest commitment.
    pub frozen_manifest_sha256_hex: String,
    /// Verified canonical recovery-footer digest.
    pub footer_sha256_hex: String,
    /// Verified member count.
    pub member_count: u64,
    /// Verified sum of decoded member lengths.
    pub logical_bytes: u64,
    /// Exact CARRENC1 plaintext frame-manifest commitment.
    pub frame_manifest_digest_hex: String,
    /// Exact pack writer revision.
    pub packer_revision: String,
    /// Exact native verification algorithm revision.
    pub native_verifier_revision: String,
}

impl NativeVerificationEvidence {
    /// Verifies that this native receipt binds precisely the pinned data pack.
    ///
    /// # Errors
    ///
    /// Returns an error for incomplete or mismatched evidence.
    pub fn verify(
        &self,
        entry: &ObjectPlanEntry,
        manifest: &FrozenPackManifest,
    ) -> Result<(), PackError> {
        entry.verify_manifest(manifest)?;
        require(
            entry.role() == ObjectRole::Data
                && self.schema == NATIVE_VERIFICATION_SCHEMA
                && self.ordinal == entry.ordinal()
                && self.plaintext_sha256_hex == entry.plaintext_sha256_hex()
                && self.plaintext_bytes == entry.plaintext_bytes()
                && self.frozen_manifest_sha256_hex == canonical_sha256(manifest)?
                && self.member_count == manifest.members.len() as u64
                && self.frame_manifest_digest_hex == entry.frame_manifest_digest_hex()
                && self.packer_revision == V4_PACK_FORMAT_REVISION
                && self.native_verifier_revision == NATIVE_VERIFIER_REVISION,
            "native evidence disagrees with object plan",
        )?;
        exact_positive(self.member_count)?;
        let total = manifest
            .members
            .iter()
            .try_fold(0_u64, |total, member| total.checked_add(member.length))
            .ok_or_else(|| super::invalid("logical byte total overflow"))?;
        require(
            total == self.logical_bytes,
            "native evidence logical byte mismatch",
        )?;
        digest(&self.footer_sha256_hex)
    }
}
