use crate::{CompressionSpec, LogicalIndexPolicy, LogicalPartitionKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeSet;

/// Exact immutable content object stored by one destination replica.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct ContentObjectRef {
    /// SHA-256 of the complete stored object bytes.
    pub stored_sha256: String,
    /// Exact complete stored object length.
    pub stored_bytes: u64,
    /// Digest of the adapter-normalized remote object identity and stat.
    pub remote_identity_digest: String,
}

/// Deterministic authority summary over unique complete remote content objects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplicaContentSummary {
    /// Domain-separated root over the canonical ordered object identities.
    pub remote_identity_root: String,
    /// Exact number of distinct remote objects.
    pub content_object_count: u64,
    /// Sum of complete bytes across the distinct remote objects.
    pub total_stored_bytes: u64,
}

/// Summarizes exact remote objects using the replica-index identity algorithm.
///
/// Equal content at distinct provider identities remains distinct. This is
/// required for planned extents whose reconstruction binding forbids collapsing
/// two equal byte ranges onto one caller-selected key. Exact duplicate
/// references remain shared.
///
/// # Errors
///
/// Returns an error for malformed digests, zero-length objects, count or byte
/// overflow, or unexpected canonical JSON encoding failure.
pub fn summarize_replica_content_objects(
    objects: &[ContentObjectRef],
) -> Result<ReplicaContentSummary, crate::IndexError> {
    let mut unique = BTreeSet::new();
    for object in objects {
        validate_content_object_ref(object)?;
        unique.insert(object.clone());
    }
    let content_object_count = u64::try_from(unique.len()).map_err(|error| {
        crate::IndexError::InvalidInput(format!("content object count conversion: {error}"))
    })?;
    let total_stored_bytes = unique.iter().try_fold(0_u64, |total, object| {
        total.checked_add(object.stored_bytes).ok_or_else(|| {
            crate::IndexError::InvalidInput("content object stored-byte total overflow".to_owned())
        })
    })?;
    let canonical = serde_json::to_vec(&unique.iter().collect::<Vec<_>>())
        .map_err(|error| crate::IndexError::CanonicalEncoding(error.to_string()))?;
    let mut hasher = Sha256::new();
    hasher.update(b"carrack-backup-replica-content-identities/v1");
    hasher.update([0]);
    hasher.update(canonical);
    Ok(ReplicaContentSummary {
        remote_identity_root: hex::encode(hasher.finalize()),
        content_object_count,
        total_stored_bytes,
    })
}

fn validate_content_object_ref(object: &ContentObjectRef) -> Result<(), crate::IndexError> {
    for (name, value) in [
        (
            "content object stored sha256",
            object.stored_sha256.as_str(),
        ),
        (
            "content object remote identity digest",
            object.remote_identity_digest.as_str(),
        ),
    ] {
        if value.len() != 64
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
        {
            return Err(crate::IndexError::InvalidInput(format!(
                "{name} must be lowercase SHA-256"
            )));
        }
    }
    if object.stored_bytes == 0 {
        return Err(crate::IndexError::InvalidInput(
            "content object must not be empty".to_owned(),
        ));
    }
    Ok(())
}

/// One exact byte range within an immutable content object.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StoredExtent {
    /// Content object containing this extent.
    pub object: ContentObjectRef,
    /// Zero-based byte offset in the content object.
    pub offset: u64,
    /// Exact number of member bytes in this extent.
    pub length: u64,
}

/// Destination-specific physical location for one logical member.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum MemberStorageLocation {
    /// The logical member is exactly empty and requires no remote object.
    Empty,
    /// The content object is the byte-identical native logical member.
    Standalone {
        /// Exact immutable remote content object.
        object: ContentObjectRef,
    },
    /// The logical member occupies one exact range in a pack object.
    PackRange {
        /// Exact immutable remote content object.
        object: ContentObjectRef,
        /// Zero-based byte offset in the pack.
        offset: u64,
        /// Exact member byte length in the pack.
        length: u64,
    },
    /// The logical member is the concatenation of bounded ordered extents.
    OrderedExtents {
        /// Ordered non-empty extents forming the exact member bytes.
        extents: Vec<StoredExtent>,
    },
}

/// Newly uploaded or adopted physical location supplied to replica indexing.
#[derive(Clone, Debug)]
pub struct ReplicaLocationInput {
    /// Exact logical member identity receiving this location.
    pub logical_member_id: String,
    /// Verified physical location.
    pub storage: MemberStorageLocation,
}

/// Complete input for one immutable replica-location index generation.
#[derive(Clone, Debug)]
pub struct ReplicaIndexRequest {
    /// Stable replica lineage identity.
    pub replica_id: String,
    /// Closed destination adapter kind and contract revision.
    pub destination_kind: String,
    /// Immutable destination authorization and capability generation.
    pub destination_generation: String,
    /// Exact physical planner revision.
    pub physical_plan_revision: String,
    /// Exact pack writer revision.
    pub packer_revision: String,
    /// Locations for every logical member not already in the predecessor.
    pub new_locations: Vec<ReplicaLocationInput>,
    /// Frozen deterministic location-shard policy.
    pub policy: LogicalIndexPolicy,
}

/// Portable exact member-to-content-object mapping.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReplicaLocationRecord {
    /// Record schema identity.
    pub schema: String,
    /// Stable logical member identity.
    pub logical_member_id: String,
    /// SHA-256 of exact logical member bytes.
    pub logical_member_sha256: String,
    /// Exact logical member length.
    pub logical_bytes: u64,
    /// Logical shard whose member range this record mirrors.
    pub logical_shard_stored_sha256: String,
    /// Exact provider-declared logical partition copied from the logical record.
    pub partition: LogicalPartitionKey,
    /// Verified destination-specific physical location.
    pub storage: MemberStorageLocation,
}

/// Content-addressed descriptor for one compressed location shard.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReplicaLocationShardDescriptor {
    /// Descriptor schema identity.
    pub schema: String,
    /// SHA-256 of exact compressed location-shard bytes.
    pub stored_sha256: String,
    /// SHA-256 of exact canonical JSON Lines before compression.
    pub uncompressed_sha256: String,
    /// Digest of the policy that created this shard.
    pub policy_digest: String,
    /// Exact compression identity.
    pub compression: CompressionSpec,
    /// Logical shard mirrored by this location-shard segment.
    pub logical_shard_stored_sha256: String,
    /// Lowest exact semantic partition represented by this location shard.
    pub first_partition: LogicalPartitionKey,
    /// Highest exact semantic partition represented by this location shard.
    pub last_partition: LogicalPartitionKey,
    /// First logical member identity in this segment.
    pub first_member_id: String,
    /// Last logical member identity in this segment.
    pub last_member_id: String,
    /// Exact number of location records.
    pub member_count: u64,
    /// Sum of original logical member lengths.
    pub total_logical_bytes: u64,
    /// Canonical JSON Lines byte length.
    pub uncompressed_bytes: u64,
    /// Compressed object byte length.
    pub stored_bytes: u64,
}

/// One immutable compressed location shard and its descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplicaLocationShardArtifact {
    /// Content-addressed descriptor.
    pub descriptor: ReplicaLocationShardDescriptor,
    /// Exact zstd-compressed JSON Lines bytes.
    pub stored_body: Vec<u8>,
}

/// Immutable page listing a bounded set of location shards.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReplicaManifestListPage {
    /// Page schema identity.
    pub schema: String,
    /// Zero-based immutable sequence within the complete replica root.
    pub sequence: u32,
    /// Ordered location-shard descriptors.
    pub shards: Vec<ReplicaLocationShardDescriptor>,
}

/// Root-level descriptor for one replica manifest-list page.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReplicaManifestListPageDescriptor {
    /// Descriptor schema identity.
    pub schema: String,
    /// Page sequence copied from its body.
    pub sequence: u32,
    /// SHA-256 of exact canonical page bytes.
    pub page_sha256: String,
    /// Canonical page byte length.
    pub page_bytes: u64,
    /// Number of referenced location shards.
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

/// One immutable replica manifest-list page and its descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplicaManifestListPageArtifact {
    /// Parsed immutable page.
    pub page: ReplicaManifestListPage,
    /// Root-level descriptor.
    pub descriptor: ReplicaManifestListPageDescriptor,
    /// Exact canonical compact JSON bytes.
    pub body: Vec<u8>,
}

/// Complete directly resolvable destination replica root.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReplicaIndexRoot {
    /// Root schema identity.
    pub schema: String,
    /// Stable replica lineage identity.
    pub replica_id: String,
    /// Exact predecessor replica root for append-only publication.
    pub predecessor_root_sha256: Option<String>,
    /// Exact logical-index root represented by this replica.
    pub logical_root_sha256: String,
    /// Closed destination adapter kind and revision.
    pub destination_kind: String,
    /// Immutable destination authorization and capability generation.
    pub destination_generation: String,
    /// Exact physical planner revision.
    pub physical_plan_revision: String,
    /// Exact pack writer revision.
    pub packer_revision: String,
    /// Digest of the location-shard policy.
    pub policy_digest: String,
    /// Root over complete portable member locations.
    pub physical_location_root: String,
    /// Root over unique exact remote content-object identities.
    pub remote_identity_root: String,
    /// Root over ordered replica manifest-list page descriptors.
    pub manifest_list_root: String,
    /// Exact number of represented logical members.
    pub member_count: u64,
    /// Sum of original logical member lengths.
    pub total_logical_bytes: u64,
    /// Number of unique content objects referenced by locations.
    pub content_object_count: u64,
    /// Sum of unique complete remote content-object lengths.
    pub total_stored_bytes: u64,
    /// Number of referenced location shards.
    pub shard_count: u64,
    /// Number of referenced replica manifest-list pages.
    pub page_count: u64,
    /// Ordered descriptors resolving the complete location index directly.
    pub pages: Vec<ReplicaManifestListPageDescriptor>,
}

/// Canonical replica root bytes and their content-addressed identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplicaIndexRootArtifact {
    /// Parsed immutable replica root.
    pub root: ReplicaIndexRoot,
    /// Exact canonical compact JSON bytes.
    pub body: Vec<u8>,
    /// SHA-256 of exact root bytes.
    pub sha256: String,
}

/// Complete in-memory replica index and every directly reachable artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplicaIndex {
    /// Parsed immutable replica root.
    pub root: ReplicaIndexRoot,
    /// Exact canonical compact root bytes.
    pub root_body: Vec<u8>,
    /// SHA-256 of exact root bytes.
    pub root_sha256: String,
    /// Every directly referenced replica manifest-list page.
    pub pages: Vec<ReplicaManifestListPageArtifact>,
    /// Every directly referenced location shard.
    pub shards: Vec<ReplicaLocationShardArtifact>,
    /// Number of predecessor pages reused byte-for-byte.
    pub reused_page_count: u64,
    /// Number of predecessor shards reused byte-for-byte.
    pub reused_shard_count: u64,
}
