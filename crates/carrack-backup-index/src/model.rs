#[cfg(feature = "writer")]
use carrack_backup_layout::LayoutRecord;
use carrack_backup_layout::{AccessKey, LayoutPlan, MemberDescriptor, ScalarValue};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Failure to build, validate, or select from a portable logical index.
#[derive(Debug, Error)]
pub enum IndexError {
    /// A layout plan or exact member set failed the shared layout contract.
    #[error(transparent)]
    Layout(#[from] carrack_backup_layout::LayoutError),
    /// The frozen index policy is invalid or unsupported.
    #[error("invalid logical index policy: {0}")]
    InvalidPolicy(String),
    /// Input membership or identity is malformed or inconsistent.
    #[error("invalid logical index input: {0}")]
    InvalidInput(String),
    /// A predecessor is not an immutable subset or has incompatible policy.
    #[error("invalid logical index predecessor: {0}")]
    InvalidPredecessor(String),
    /// An immutable page, shard, root, or compressed body is corrupt.
    #[error("corrupt logical index artifact: {0}")]
    CorruptArtifact(String),
    /// Canonical JSON encoding unexpectedly failed.
    #[error("encode canonical logical index value: {0}")]
    CanonicalEncoding(String),
    /// Canonical JSON decoding failed.
    #[error("decode canonical logical index value: {0}")]
    CanonicalDecoding(String),
    /// Deterministic zstd compression or decompression failed.
    #[error("process logical index zstd body: {0}")]
    Compression(String),
    /// Disposable `SQLite` projection operation failed.
    #[cfg(feature = "sqlite")]
    #[error("update disposable backup index projection: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

/// Compression identity frozen into a logical index policy.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CompressionSpec {
    /// Closed algorithm identity; version one accepts only `zstd`.
    pub algorithm: String,
    /// Single-threaded zstd compression level.
    pub level: i32,
    /// Exact writer implementation revision.
    pub writer_revision: String,
}

/// Bounded deterministic policy for logical shards and manifest-list pages.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LogicalIndexPolicy {
    /// Policy schema identity.
    pub schema: String,
    /// Maximum stored bytes in one compressed logical shard.
    pub maximum_compressed_shard_bytes: u64,
    /// Maximum canonical JSON Lines bytes before compression.
    pub maximum_uncompressed_shard_bytes: u64,
    /// Maximum logical members in one shard.
    pub maximum_members_per_shard: u32,
    /// Maximum shard descriptors in one immutable manifest-list page.
    pub maximum_shards_per_page: u32,
    /// Frozen compression identity.
    pub compression: CompressionSpec,
}

impl LogicalIndexPolicy {
    /// Returns the production version-one bounds from the design contract.
    #[must_use]
    pub fn production_v1() -> Self {
        Self {
            schema: crate::LOGICAL_INDEX_POLICY_SCHEMA.to_owned(),
            maximum_compressed_shard_bytes: 8 * 1024 * 1024,
            maximum_uncompressed_shard_bytes: 32 * 1024 * 1024,
            maximum_members_per_shard: 65_536,
            maximum_shards_per_page: 32,
            compression: CompressionSpec {
                algorithm: "zstd".to_owned(),
                level: 3,
                writer_revision: crate::LOGICAL_INDEX_WRITER_REVISION.to_owned(),
            },
        }
    }
}

/// One exact layout plan and the byte-pinned members it classified.
#[derive(Clone, Debug)]
pub struct LayoutGroup {
    /// Frozen layout output.
    pub plan: LayoutPlan,
    /// Exact descriptors bound by `plan.member_root`.
    pub members: Vec<MemberDescriptor>,
}

/// Complete input for one logical-index backup-set generation.
#[derive(Clone, Debug)]
pub struct LogicalIndexRequest {
    /// Stable backup-set identity.
    pub backup_set_id: String,
    /// Exact compiled provider-layout registry authorizing every group.
    pub layout_registry: carrack_backup_layout::LayoutRegistry,
    /// Exact disjoint layout groups covering complete membership.
    pub layout_groups: Vec<LayoutGroup>,
    /// Frozen deterministic sharding policy.
    pub policy: LogicalIndexPolicy,
}

/// Exact semantic query partition carried by one or more logical records.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct LogicalPartitionKey {
    /// Provider identity.
    pub provider_id: String,
    /// Source dataset identity.
    pub source_dataset_id: String,
    /// Exact provider schema identity.
    pub provider_schema_id: String,
    /// Layout revision retained by every member in the shard.
    pub layout_revision: String,
    /// Provider-declared typed index partition.
    pub index_partition_tuple: Vec<ScalarValue>,
}

/// Portable exact member plus its frozen provider layout classification.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LogicalMemberRecord {
    /// Record schema identity.
    pub schema: String,
    /// Provider identity.
    pub provider_id: String,
    /// Stable logical member identity.
    pub logical_member_id: String,
    /// Portable normalized logical path.
    pub logical_path: String,
    /// Source dataset identity.
    pub source_dataset_id: String,
    /// Exact physical encoding.
    pub physical_format: String,
    /// Provider-owned decoder or schema identity.
    pub provider_schema_id: String,
    /// Inclusive event-time start in UTC nanoseconds.
    pub event_start_utc_ns: i64,
    /// Exclusive event-time end in UTC nanoseconds.
    pub event_end_utc_ns: i64,
    /// Exact member length.
    pub bytes: u64,
    /// Lowercase SHA-256 of exact member bytes.
    pub sha256: String,
    /// Immutable upstream identity.
    pub source_identity: String,
    /// Exact declarative layout-spec digest.
    pub layout_spec_digest: String,
    /// Layout revision retained for this member.
    pub layout_revision: String,
    /// Provider-declared typed logical-index partition.
    pub index_partition_tuple: Vec<ScalarValue>,
    /// Provider-declared typed usage-batch identity.
    pub usage_batch_tuple: Vec<ScalarValue>,
    /// Provider-declared maximum pack co-location boundary.
    pub pack_affinity_tuple: Vec<ScalarValue>,
    /// Provider-declared stable total order within the usage batch.
    pub batch_sort_tuple: Vec<ScalarValue>,
    /// Provider-declared executable secondary lookup keys.
    pub access_keys: Vec<AccessKey>,
    /// Immutable batch-segment identity assigned when this member first appears.
    pub batch_segment_digest: String,
    /// Whether provider semantics prefer the native source object.
    pub standalone_hint: bool,
}

#[cfg(feature = "writer")]
impl LogicalMemberRecord {
    /// Returns the exact provider-declared partition carried by this member.
    #[must_use]
    pub fn partition_key(&self) -> LogicalPartitionKey {
        LogicalPartitionKey {
            provider_id: self.provider_id.clone(),
            source_dataset_id: self.source_dataset_id.clone(),
            provider_schema_id: self.provider_schema_id.clone(),
            layout_revision: self.layout_revision.clone(),
            index_partition_tuple: self.index_partition_tuple.clone(),
        }
    }

    pub(crate) fn matches_layout_record(&self, layout: &LayoutRecord) -> bool {
        self.provider_id == layout.provider_id
            && self.logical_member_id == layout.logical_member_id
            && self.source_dataset_id == layout.source_dataset_id
            && self.provider_schema_id == layout.provider_schema_id
            && self.layout_revision == layout.layout_revision
            && self.index_partition_tuple == layout.index_partition_tuple
            && self.usage_batch_tuple == layout.usage_batch_tuple
            && self.pack_affinity_tuple == layout.pack_affinity_tuple
            && self.batch_sort_tuple == layout.batch_sort_tuple
            && self.access_keys == layout.access_keys
            && self.standalone_hint == layout.standalone_hint
    }
}

/// Content-addressed descriptor for one compressed JSON Lines logical shard.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LogicalShardDescriptor {
    /// Descriptor schema identity.
    pub schema: String,
    /// SHA-256 of exact compressed object bytes.
    pub stored_sha256: String,
    /// SHA-256 of exact canonical JSON Lines before compression.
    pub uncompressed_sha256: String,
    /// Digest of the policy that created this shard.
    pub policy_digest: String,
    /// Exact compression identity.
    pub compression: CompressionSpec,
    /// Lowest exact semantic partition represented by this immutable shard.
    pub first_partition: LogicalPartitionKey,
    /// Highest exact semantic partition represented by this immutable shard.
    pub last_partition: LogicalPartitionKey,
    /// First provider-declared sort tuple in the shard.
    pub first_sort_tuple: Vec<ScalarValue>,
    /// Last provider-declared sort tuple in the shard.
    pub last_sort_tuple: Vec<ScalarValue>,
    /// First logical member identity in shard order.
    pub first_member_id: String,
    /// Last logical member identity in shard order.
    pub last_member_id: String,
    /// Exact number of member records.
    pub member_count: u64,
    /// Sum of original logical member lengths.
    pub total_logical_bytes: u64,
    /// Canonical JSON Lines byte length.
    pub uncompressed_bytes: u64,
    /// Compressed object byte length.
    pub stored_bytes: u64,
}

/// One immutable compressed logical shard and its validated descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogicalShardArtifact {
    /// Content-addressed descriptor.
    pub descriptor: LogicalShardDescriptor,
    /// Exact zstd-compressed JSON Lines bytes.
    pub stored_body: Vec<u8>,
}

/// Immutable page listing a bounded set of logical shards.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManifestListPage {
    /// Page schema identity.
    pub schema: String,
    /// Zero-based immutable sequence within the complete root.
    pub sequence: u32,
    /// Ordered shard descriptors.
    pub shards: Vec<LogicalShardDescriptor>,
}

/// Root-level bounded descriptor for one manifest-list page.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ManifestListPageDescriptor {
    /// Descriptor schema identity.
    pub schema: String,
    /// Page sequence copied from its body.
    pub sequence: u32,
    /// SHA-256 of exact canonical page bytes.
    pub page_sha256: String,
    /// Canonical page byte length.
    pub page_bytes: u64,
    /// Number of referenced logical shards.
    pub shard_count: u64,
    /// Number of logical members covered by the page.
    pub member_count: u64,
    /// Sum of original logical member lengths.
    pub total_logical_bytes: u64,
    /// Lowest exact partition in this page.
    pub first_partition: LogicalPartitionKey,
    /// Highest exact partition in this page.
    pub last_partition: LogicalPartitionKey,
}

/// One immutable manifest-list page and its root-level descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestListPageArtifact {
    /// Parsed immutable page.
    pub page: ManifestListPage,
    /// Root-level descriptor.
    pub descriptor: ManifestListPageDescriptor,
    /// Exact canonical compact JSON bytes.
    pub body: Vec<u8>,
}

/// Complete directly resolvable logical-index root.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LogicalIndexRoot {
    /// Root schema identity.
    pub schema: String,
    /// Stable backup-set identity.
    pub backup_set_id: String,
    /// Exact predecessor root when this is an incremental publication.
    pub predecessor_root_sha256: Option<String>,
    /// Root over source identity and exact bytes, excluding layout decisions.
    pub source_membership_root: String,
    /// Selected registry root covering every layout revision used by this set.
    pub layout_registry_root: String,
    /// Digest of the sharding policy used by every referenced shard.
    pub policy_digest: String,
    /// Root over complete portable logical member records.
    pub logical_manifest_root: String,
    /// Root over ordered immutable manifest-list page descriptors.
    pub manifest_list_root: String,
    /// Exact number of logical members.
    pub member_count: u64,
    /// Sum of original logical member lengths.
    pub total_logical_bytes: u64,
    /// Exact number of referenced logical shards.
    pub shard_count: u64,
    /// Exact number of referenced manifest-list pages.
    pub page_count: u64,
    /// Ordered descriptors resolving the complete index without delta replay.
    pub pages: Vec<ManifestListPageDescriptor>,
}

/// Canonical logical root bytes and their content-addressed identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogicalIndexRootArtifact {
    /// Parsed immutable logical root.
    pub root: LogicalIndexRoot,
    /// Exact canonical compact JSON bytes.
    pub body: Vec<u8>,
    /// SHA-256 of exact root bytes.
    pub sha256: String,
}

/// Complete in-memory portable index and every directly reachable artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogicalIndex {
    /// Parsed logical root.
    pub root: LogicalIndexRoot,
    /// Exact canonical compact root bytes.
    pub root_body: Vec<u8>,
    /// SHA-256 of exact root bytes.
    pub root_sha256: String,
    /// Every directly referenced manifest-list page.
    pub pages: Vec<ManifestListPageArtifact>,
    /// Every directly referenced logical shard.
    pub shards: Vec<LogicalShardArtifact>,
    /// Number of predecessor pages reused byte-for-byte.
    pub reused_page_count: u64,
    /// Number of predecessor shards reused byte-for-byte.
    pub reused_shard_count: u64,
}
