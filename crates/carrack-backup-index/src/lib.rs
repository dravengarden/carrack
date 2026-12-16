//! Immutable portable backup indexes over exact byte-pinned Carrack members.
//!
//! The common model is Worker-Wasm portable. Native construction, zstd
//! compression, full body validation, and pruned reads are behind the `writer`
//! feature because Cloudflare stores only bounded roots and receipts.

mod model;
mod replica_model;

#[cfg(feature = "writer")]
mod fetch;
#[cfg(feature = "writer")]
mod hash;
#[cfg(feature = "sqlite")]
mod projection;
#[cfg(feature = "writer")]
mod replica;
#[cfg(feature = "writer")]
mod writer;

pub use model::{
    CompressionSpec, IndexError, LayoutGroup, LogicalIndex, LogicalIndexPolicy,
    LogicalIndexRequest, LogicalIndexRoot, LogicalIndexRootArtifact, LogicalMemberRecord,
    LogicalPartitionKey, LogicalShardArtifact, LogicalShardDescriptor, ManifestListPage,
    ManifestListPageArtifact, ManifestListPageDescriptor,
};
pub use replica_model::{
    ContentObjectRef, MemberStorageLocation, ReplicaContentSummary, ReplicaIndex,
    ReplicaIndexRequest, ReplicaIndexRoot, ReplicaIndexRootArtifact, ReplicaLocationInput,
    ReplicaLocationRecord, ReplicaLocationShardArtifact, ReplicaLocationShardDescriptor,
    ReplicaManifestListPage, ReplicaManifestListPageArtifact, ReplicaManifestListPageDescriptor,
    StoredExtent, summarize_replica_content_objects,
};

#[cfg(feature = "writer")]
pub use fetch::{
    FetchMember, FetchObjectPlan, FetchPlan, FetchPlanArtifact, FetchPlanPolicy, FetchRangePlan,
    FetchSlice, plan_member_fetches,
};
#[cfg(feature = "sqlite")]
pub use projection::{
    ProjectedAccessQuery, ProjectedMember, ProjectionIdentity, ProjectionStats, projected_identity,
    query_projected_access, query_projected_partition, rebuild_sqlite_projection,
};
#[cfg(feature = "writer")]
pub use replica::{
    build_replica_index, decode_replica_index, decode_replica_index_root,
    decode_replica_location_shard, decode_replica_manifest_list_page,
    replica_index_publication_reservation_bytes, replica_pages_for_partition,
    replica_shards_for_partition, select_replica_partition, validate_replica_index,
};
#[cfg(feature = "writer")]
pub use writer::{
    build_logical_index, decode_logical_index, decode_logical_index_root,
    decode_logical_manifest_list_page, decode_logical_shard, logical_pages_for_partition,
    logical_shards_for_partition, read_logical_members, select_exact_partition,
    validate_logical_index,
};

/// Schema identity for a logical member record.
pub const LOGICAL_MEMBER_SCHEMA: &str = "carrack-backup-logical-member/v2";
/// Schema identity for a compressed logical-member shard descriptor.
pub const LOGICAL_SHARD_SCHEMA: &str = "carrack-backup-logical-shard/v1";
/// Schema identity for one manifest-list page.
pub const MANIFEST_LIST_PAGE_SCHEMA: &str = "carrack-backup-manifest-list-page/v1";
/// Schema identity for a manifest-list page descriptor.
pub const MANIFEST_LIST_PAGE_DESCRIPTOR_SCHEMA: &str =
    "carrack-backup-manifest-list-page-descriptor/v1";
/// Schema identity for a complete directly resolvable logical index root.
pub const LOGICAL_INDEX_ROOT_SCHEMA: &str = "carrack-backup-logical-index-root/v1";
/// Schema identity for a frozen logical-index policy.
pub const LOGICAL_INDEX_POLICY_SCHEMA: &str = "carrack-backup-logical-index-policy/v1";
/// Native writer revision pinned into every shard descriptor.
pub const LOGICAL_INDEX_WRITER_REVISION: &str = "carrack-backup-index-writer/v1";
/// Hard canonical byte bound for one logical or replica manifest-list page.
///
/// This leaves room for a signed control-plane request envelope under the
/// shared 64 KiB executor request limit.
pub const MAX_MANIFEST_LIST_PAGE_BYTES: usize = 48 * 1024;
/// Schema identity for a non-empty destination-specific member location.
pub const REPLICA_LOCATION_SCHEMA: &str = "carrack-backup-replica-location/v1";
/// Schema identity for an explicit empty destination member location.
pub const EMPTY_REPLICA_LOCATION_SCHEMA: &str = "carrack-backup-replica-location/v2";
/// Schema identity for a compressed location-shard descriptor.
pub const REPLICA_LOCATION_SHARD_SCHEMA: &str = "carrack-backup-replica-location-shard/v1";
/// Schema identity for one replica manifest-list page.
pub const REPLICA_MANIFEST_LIST_PAGE_SCHEMA: &str = "carrack-backup-replica-manifest-list-page/v1";
/// Schema identity for a replica manifest-list page descriptor.
pub const REPLICA_MANIFEST_LIST_PAGE_DESCRIPTOR_SCHEMA: &str =
    "carrack-backup-replica-manifest-list-page-descriptor/v1";
/// Schema identity for a complete destination replica root.
pub const REPLICA_INDEX_ROOT_SCHEMA: &str = "carrack-backup-replica-index-root/v1";
/// Schema identity for one deterministic exact-range fetch plan.
pub const FETCH_PLAN_SCHEMA: &str = "carrack-backup-fetch-plan/v1";
/// Schema identity for destination-specific exact-range planning policy.
pub const FETCH_PLAN_POLICY_SCHEMA: &str = "carrack-backup-fetch-plan-policy/v1";
