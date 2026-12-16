use carrack_backup_index::LogicalMemberRecord;
use carrack_backup_layout::ScalarValue;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Failure to plan, write, recover, or extract a raw backup pack.
#[derive(Debug, Error)]
pub enum PackError {
    /// Input membership, policy, identity, or boundaries are invalid.
    #[error("invalid backup pack input: {0}")]
    InvalidInput(String),
    /// A pack, footer, trailer, member, or plan is corrupt.
    #[error("corrupt backup pack: {0}")]
    Corrupt(String),
    /// Canonical JSON encoding unexpectedly failed.
    #[error("encode canonical backup pack value: {0}")]
    CanonicalEncoding(String),
    /// Canonical JSON decoding failed.
    #[error("decode canonical backup pack value: {0}")]
    CanonicalDecoding(String),
    /// Opening a byte-pinned member source failed.
    #[error("open backup pack member source: {0}")]
    Source(String),
    /// Streaming pack I/O failed.
    #[cfg(feature = "writer")]
    #[error("stream backup pack bytes: {0}")]
    Io(#[from] std::io::Error),
}

/// Frozen destination capabilities consumed by the generic physical planner.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DestinationCapabilities {
    /// Immutable capability-generation identity.
    pub generation: String,
    /// Digest of the exact frozen live-canary capability artifact.
    pub capability_digest: String,
    /// Maximum bytes in one remote immutable content object.
    pub maximum_object_bytes: u64,
    /// Whether exact byte-range reads were independently verified.
    pub exact_range_reads: bool,
    /// Largest exact byte range verified for one destination read request.
    pub maximum_range_bytes: Option<u64>,
}

/// Deterministic destination-specific physical-planning policy.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PhysicalPlanPolicy {
    /// Policy schema identity.
    pub schema: String,
    /// Immutable physical planner revision.
    pub planner_revision: String,
    /// Exact raw pack writer revision.
    pub packer_revision: String,
    /// Preferred complete pack-object size.
    pub target_pack_bytes: u64,
    /// Hard maximum complete pack-object size including metadata.
    pub maximum_pack_bytes: u64,
    /// Hard maximum members in one pack.
    pub maximum_pack_members: u32,
    /// Members at or above this size remain byte-identical standalone objects.
    pub standalone_threshold_bytes: u64,
    /// Whether provider-declared standalone hints are mandatory.
    pub honor_standalone_hints: bool,
    /// Whether compatible usage batches may share one pack.
    pub allow_cross_usage_batch_packs: bool,
    /// Frozen destination capability generation.
    pub destination: DestinationCapabilities,
}

impl PhysicalPlanPolicy {
    /// Returns range-aware version-three physical-planning defaults bound to
    /// an explicit frozen destination capability artifact.
    #[must_use]
    pub fn range_aware_v3(destination: DestinationCapabilities) -> Self {
        Self {
            schema: crate::PHYSICAL_PLAN_POLICY_SCHEMA.to_owned(),
            planner_revision: crate::PHYSICAL_PLANNER_REVISION_V3.to_owned(),
            packer_revision: crate::RAW_PACK_FORMAT_REVISION.to_owned(),
            target_pack_bytes: 768 * 1024 * 1024,
            maximum_pack_bytes: 1024 * 1024 * 1024,
            maximum_pack_members: 65_536,
            standalone_threshold_bytes: 256 * 1024 * 1024,
            honor_standalone_hints: true,
            allow_cross_usage_batch_packs: true,
            destination,
        }
    }

    /// Returns batch-preserving range-aware version-four physical-planning
    /// defaults bound to an explicit frozen destination capability artifact.
    #[must_use]
    pub fn range_aware_v4(destination: DestinationCapabilities) -> Self {
        Self {
            planner_revision: crate::PHYSICAL_PLANNER_REVISION_V4.to_owned(),
            ..Self::range_aware_v3(destination)
        }
    }

    /// Returns empty-member-aware, batch-preserving version-five defaults.
    #[must_use]
    pub fn range_aware_v5(destination: DestinationCapabilities) -> Self {
        Self {
            planner_revision: crate::PHYSICAL_PLANNER_REVISION_V5.to_owned(),
            ..Self::range_aware_v3(destination)
        }
    }
}

/// Exact finite input to one physical-plan computation.
#[derive(Clone, Debug)]
pub struct PhysicalPlanRequest {
    /// Logical-index root introducing these new members.
    pub logical_root_sha256: String,
    /// Optional accepted predecessor replica root.
    pub predecessor_replica_root_sha256: Option<String>,
    /// Accepted root over the exact new logical member records.
    pub expected_new_member_root: String,
    /// Exact new members only; old accepted locations are not replanned.
    pub new_members: Vec<LogicalMemberRecord>,
    /// Frozen destination-specific policy and capability generation.
    pub policy: PhysicalPlanPolicy,
}

/// One byte-identical standalone source object.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StandaloneObjectPlan {
    /// Stable logical member identity.
    pub logical_member_id: String,
    /// Exact object bytes.
    pub bytes: u64,
    /// SHA-256 of the complete object and logical member.
    pub sha256: String,
}

/// One exact empty logical member that requires no destination content object.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EmptyMemberPlan {
    /// Stable logical member identity.
    pub logical_member_id: String,
    /// SHA-256 of the empty byte string.
    pub sha256: String,
}

/// One ordered source range used when a member exceeds destination limits.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExtentObjectPlan {
    /// Stable logical member identity.
    pub logical_member_id: String,
    /// Zero-based ordinal in member reconstruction order.
    pub ordinal: u32,
    /// Zero-based byte offset in the original logical member.
    pub source_offset: u64,
    /// Exact extent length.
    pub length: u64,
    /// Content-independent immutable plan identity for this source range.
    pub extent_plan_digest: String,
}

/// Exact original member range inside one aggregate pack.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PackMemberPlan {
    /// Stable logical member identity.
    pub logical_member_id: String,
    /// Digest of the portable logical path.
    pub logical_path_digest: String,
    /// Zero-based byte offset in the complete pack object.
    pub offset: u64,
    /// Exact original member byte length.
    pub length: u64,
    /// SHA-256 of exact original member bytes.
    pub sha256: String,
    /// Immutable logical batch-segment identity.
    pub batch_segment_digest: String,
    /// Provider-declared usage batch retained for audit and amplification.
    pub usage_batch_tuple: Vec<ScalarValue>,
}

/// One deterministic aggregate pack boundary before body bytes are read.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PackPlan {
    /// Content-independent immutable plan identity.
    pub pack_plan_digest: String,
    /// Maximum semantic co-location boundary shared by all members.
    pub pack_affinity_tuple: Vec<ScalarValue>,
    /// Ordered unique batch segments represented in this pack.
    pub batch_segment_digests: Vec<String>,
    /// Original members in exact physical byte order.
    pub members: Vec<PackMemberPlan>,
    /// Sum of exact original member bytes.
    pub member_payload_bytes: u64,
    /// Exact canonical recovery-footer length.
    pub footer_bytes: u64,
    /// Exact complete pack length including header, footer, and trailer.
    pub complete_pack_bytes: u64,
}

/// Complete deterministic physical plan for one finite new-member set.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PhysicalPlan {
    /// Plan schema identity.
    pub schema: String,
    /// Logical-index root introducing the planned members.
    pub logical_root_sha256: String,
    /// Optional accepted predecessor replica root.
    pub predecessor_replica_root_sha256: Option<String>,
    /// Root over exact new logical member records.
    pub new_member_root: String,
    /// Digest of the complete frozen physical policy.
    pub policy_digest: String,
    /// Exact new member count.
    pub new_member_count: u64,
    /// Sum of exact new logical member bytes.
    pub new_logical_bytes: u64,
    /// Number of planned immutable content objects.
    pub content_object_count: u64,
    /// Empty logical members reconstructed without provider I/O.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub empty_members: Vec<EmptyMemberPlan>,
    /// Byte-identical standalone objects.
    pub standalone_objects: Vec<StandaloneObjectPlan>,
    /// Source ranges for members exceeding destination object limits.
    pub extent_objects: Vec<ExtentObjectPlan>,
    /// Deterministic aggregate pack objects.
    pub packs: Vec<PackPlan>,
}

/// Canonical physical plan bytes and content-addressed identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PhysicalPlanArtifact {
    /// Parsed deterministic plan.
    pub plan: PhysicalPlan,
    /// Exact canonical compact JSON bytes.
    pub body: Vec<u8>,
    /// SHA-256 of exact canonical plan bytes.
    pub sha256: String,
}

/// One member entry in a raw pack recovery footer.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PackFooterMember {
    /// Stable logical member identity.
    pub logical_member_id: String,
    /// Digest of the portable logical path.
    pub logical_path_digest: String,
    /// Zero-based member offset in the complete pack.
    pub offset: u64,
    /// Exact original member length.
    pub length: u64,
    /// SHA-256 of exact original member bytes.
    pub sha256: String,
    /// Explicit storage encoding in wire version 3. Absent in wire version 2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoding: Option<PackMemberEncoding>,
}

/// How the original bytes of one member are stored.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PackMemberCodec {
    /// Byte-identical original data.
    Raw,
    /// One dictionary-free zstd frame.
    Zstd,
}

/// Wire version 3 or 4 member storage geometry.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PackMemberEncoding {
    /// Payload codec.
    pub codec: PackMemberCodec,
    /// Exact bytes occupied in the pack, before encryption.
    pub stored_bytes: u64,
    /// SHA-256 of the exact stored zstd frame, required for compressed v4
    /// members and absent for raw members and all legacy v3 members.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stored_sha256: Option<String>,
}

impl PackFooterMember {
    /// Exact bytes occupied in the pack, before encryption.
    #[must_use]
    pub fn stored_bytes(&self) -> u64 {
        self.encoding
            .as_ref()
            .map_or(self.length, |encoding| encoding.stored_bytes)
    }
}

/// Canonical self-contained recovery footer for one raw pack.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PackFooter {
    /// Footer schema identity.
    pub schema: String,
    /// Pack format revision.
    pub format_revision: String,
    /// Fixed header length.
    pub header_bytes: u64,
    /// Sum of original member bytes.
    pub member_bytes: u64,
    /// Members in exact physical byte order.
    pub members: Vec<PackFooterMember>,
}

/// Validated recovery metadata read from a sealed pack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecoveredPack {
    /// Parsed and validated canonical recovery footer.
    pub footer: PackFooter,
    /// Zero-based recovery-footer offset.
    pub footer_offset: u64,
    /// Exact canonical footer length.
    pub footer_bytes: u64,
    /// SHA-256 of exact canonical footer bytes.
    pub footer_sha256: String,
    /// Exact complete pack length.
    pub pack_bytes: u64,
}

/// Evidence returned after streaming one complete pack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackWriteReceipt {
    /// Exact physical pack-plan identity consumed by the writer.
    pub(crate) pack_plan_digest: String,
    /// SHA-256 of exact complete pack bytes.
    pub(crate) stored_sha256: String,
    /// Exact complete pack length.
    pub(crate) stored_bytes: u64,
    /// SHA-256 of exact recovery-footer bytes.
    pub(crate) footer_sha256: String,
    /// Zero-based recovery-footer offset.
    pub(crate) footer_offset: u64,
    /// Exact recovery-footer length.
    pub(crate) footer_bytes: u64,
    /// Exact written member count.
    pub(crate) member_count: u64,
}

impl PackWriteReceipt {
    /// Exact physical pack-plan identity consumed by the writer.
    #[must_use]
    pub fn pack_plan_digest(&self) -> &str {
        &self.pack_plan_digest
    }

    /// SHA-256 of exact complete pack bytes.
    #[must_use]
    pub fn stored_sha256(&self) -> &str {
        &self.stored_sha256
    }

    /// Exact complete pack length.
    #[must_use]
    pub const fn stored_bytes(&self) -> u64 {
        self.stored_bytes
    }

    /// SHA-256 of exact recovery-footer bytes.
    #[must_use]
    pub fn footer_sha256(&self) -> &str {
        &self.footer_sha256
    }

    /// Zero-based recovery-footer offset.
    #[must_use]
    pub const fn footer_offset(&self) -> u64 {
        self.footer_offset
    }

    /// Exact recovery-footer length.
    #[must_use]
    pub const fn footer_bytes(&self) -> u64 {
        self.footer_bytes
    }

    /// Exact written member count.
    #[must_use]
    pub const fn member_count(&self) -> u64 {
        self.member_count
    }
}

/// Evidence returned for one planned extent after its complete extent set was
/// streamed with one full-source rehash. Fields are crate-owned so callers
/// cannot detach bytes from the exact plan consumed by the writer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtentWriteReceipt {
    pub(crate) extent_plan_digest: String,
    pub(crate) logical_member_id: String,
    pub(crate) source_offset: u64,
    pub(crate) verified_source_sha256: String,
    pub(crate) stored_sha256: String,
    pub(crate) stored_bytes: u64,
}

impl ExtentWriteReceipt {
    /// Exact physical extent-plan identity consumed by the writer.
    #[must_use]
    pub fn extent_plan_digest(&self) -> &str {
        &self.extent_plan_digest
    }

    /// Logical member whose exact range was streamed.
    #[must_use]
    pub fn logical_member_id(&self) -> &str {
        &self.logical_member_id
    }

    /// Zero-based source offset consumed by the writer.
    #[must_use]
    pub const fn source_offset(&self) -> u64 {
        self.source_offset
    }

    /// Full-source SHA-256 observed in the same pass.
    #[must_use]
    pub fn verified_source_sha256(&self) -> &str {
        &self.verified_source_sha256
    }

    /// SHA-256 of exact stored extent bytes.
    #[must_use]
    pub fn stored_sha256(&self) -> &str {
        &self.stored_sha256
    }

    /// Exact stored extent length.
    #[must_use]
    pub const fn stored_bytes(&self) -> u64 {
        self.stored_bytes
    }
}

/// Evidence returned after exact member range extraction and rehashing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractReceipt {
    /// Extracted logical member identity.
    pub logical_member_id: String,
    /// Exact extracted byte count.
    pub bytes: u64,
    /// SHA-256 of exact extracted bytes.
    pub sha256: String,
}
