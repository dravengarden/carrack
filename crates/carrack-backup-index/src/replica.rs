use crate::hash::{body_sha256, canonical_bytes, canonical_digest, validate_sha256};
use crate::writer::{decode_canonical_body, read_shard, validate_policy, validate_token};
use crate::{
    ContentObjectRef, EMPTY_REPLICA_LOCATION_SCHEMA, IndexError, LOGICAL_INDEX_WRITER_REVISION,
    LogicalIndex, LogicalIndexPolicy, LogicalMemberRecord, LogicalPartitionKey,
    MemberStorageLocation, REPLICA_INDEX_ROOT_SCHEMA, REPLICA_LOCATION_SCHEMA,
    REPLICA_LOCATION_SHARD_SCHEMA, REPLICA_MANIFEST_LIST_PAGE_DESCRIPTOR_SCHEMA,
    REPLICA_MANIFEST_LIST_PAGE_SCHEMA, ReplicaIndex, ReplicaIndexRequest, ReplicaIndexRoot,
    ReplicaIndexRootArtifact, ReplicaLocationRecord, ReplicaLocationShardArtifact,
    ReplicaLocationShardDescriptor, ReplicaManifestListPage, ReplicaManifestListPageArtifact,
    ReplicaManifestListPageDescriptor, StoredExtent, summarize_replica_content_objects,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Read as _;

const MAX_COMPRESSED_SHARD_BYTES: u64 = 8 * 1024 * 1024;
const MAX_UNCOMPRESSED_SHARD_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MEMBERS_PER_SHARD: u64 = 65_536;
const MAX_SHARDS_PER_PAGE: usize = 1_024;
const MAX_EXTENTS_PER_MEMBER: usize = 1_024;
const MAX_PAGES: usize = 100_000;

#[derive(Clone)]
struct LogicalPlacement {
    record: LogicalMemberRecord,
    logical_shard_stored_sha256: String,
}

/// Builds one complete immutable destination replica index.
///
/// With a predecessor, `request.new_locations` must contain exactly the
/// members newly introduced by the append-only logical root. Existing pages,
/// shards, records, and remote locations are reused byte-for-byte. The old
/// replica and its exact old logical index are required as one proof pair.
///
/// # Errors
///
/// Returns an error for invalid logical coverage, destination-generation
/// drift, predecessor mutation, malformed or incomplete byte ranges, size
/// overflow, canonical encoding failure, or zstd failure.
pub fn build_replica_index(
    logical: &LogicalIndex,
    request: &ReplicaIndexRequest,
    predecessor: Option<(&ReplicaIndex, &LogicalIndex)>,
) -> Result<ReplicaIndex, IndexError> {
    crate::validate_logical_index(logical)?;
    validate_request(request)?;
    let policy_digest = canonical_digest(b"carrack-backup-index-policy/v1", &request.policy)?;
    let placements = logical_placements(logical)?;
    let predecessor_records = read_predecessor(logical, request, predecessor, &policy_digest)?;
    let new_locations = validate_new_locations(request, &placements, &predecessor_records)?;
    let records = join_locations(&placements, &predecessor_records, &new_locations)?;

    let predecessor_logical_shards: HashSet<&str> = predecessor_records
        .values()
        .map(|record| record.logical_shard_stored_sha256.as_str())
        .collect();
    let new_shards = build_new_location_shards(
        logical,
        &records,
        &predecessor_logical_shards,
        &request.policy,
        &policy_digest,
    )?;
    let predecessor_replica = predecessor.map(|(replica, _)| replica);
    let (mut pages, mut shards, reused_page_count, reused_shard_count) =
        reuse_artifacts(predecessor_replica)?;
    let first_sequence = u32::try_from(pages.len()).map_err(|error| {
        IndexError::InvalidInput(format!(
            "predecessor replica page count conversion: {error}"
        ))
    })?;
    pages.extend(build_new_pages(
        &new_shards,
        first_sequence,
        request.policy.maximum_shards_per_page,
    )?);
    shards.extend(new_shards);

    let index = assemble_replica(
        logical,
        request,
        predecessor_replica,
        policy_digest,
        &records,
        pages,
        shards,
        reused_page_count,
        reused_shard_count,
    )?;
    validate_replica_index(&index, logical)?;
    Ok(index)
}

/// Reconstructs and fully validates a portable replica index from its bodies.
///
/// Bodies may arrive in any order. The canonical root determines exact page
/// order and every reachable shard; missing, duplicate, extra, or corrupt
/// bodies are rejected before the index becomes usable.
///
/// # Errors
///
/// Returns an error for malformed canonical JSON, digest drift, incomplete or
/// extra reachability, invalid compressed shards, or aggregate-root mismatch.
pub fn decode_replica_index(
    root_body: Vec<u8>,
    page_bodies: Vec<Vec<u8>>,
    shard_bodies: Vec<Vec<u8>>,
) -> Result<ReplicaIndex, IndexError> {
    let root_artifact = decode_replica_index_root(root_body)?;
    let mut pages_by_digest = bodies_by_digest("replica page", page_bodies)?;
    let mut pages = Vec::with_capacity(root_artifact.root.pages.len());
    let mut reachable_shards = Vec::new();
    let mut observed_shards = HashSet::new();
    for descriptor in &root_artifact.root.pages {
        let body = pages_by_digest
            .remove(&descriptor.page_sha256)
            .ok_or_else(|| {
                IndexError::CorruptArtifact(format!(
                    "portable replica page {} is missing",
                    descriptor.page_sha256
                ))
            })?;
        let page = decode_replica_manifest_list_page(&root_artifact, body)?;
        for shard in &page.page.shards {
            if !observed_shards.insert(shard.stored_sha256.clone()) {
                return Err(IndexError::CorruptArtifact(format!(
                    "portable replica shard {} is referenced more than once",
                    shard.stored_sha256
                )));
            }
            reachable_shards.push(shard.clone());
        }
        pages.push(page);
    }
    if !pages_by_digest.is_empty() {
        return Err(IndexError::CorruptArtifact(
            "portable replica index contains unreachable page bodies".to_owned(),
        ));
    }

    let mut shards_by_digest = bodies_by_digest("replica shard", shard_bodies)?;
    let mut shards = Vec::with_capacity(reachable_shards.len());
    for descriptor in &reachable_shards {
        let body = shards_by_digest
            .remove(&descriptor.stored_sha256)
            .ok_or_else(|| {
                IndexError::CorruptArtifact(format!(
                    "portable replica shard {} is missing",
                    descriptor.stored_sha256
                ))
            })?;
        let records = decode_replica_location_shard(
            descriptor,
            &root_artifact.root.policy_digest,
            body.clone(),
        )?;
        if records.is_empty() {
            return Err(IndexError::CorruptArtifact(
                "portable replica shard unexpectedly decoded empty".to_owned(),
            ));
        }
        shards.push(ReplicaLocationShardArtifact {
            descriptor: descriptor.clone(),
            stored_body: body,
        });
    }
    if !shards_by_digest.is_empty() {
        return Err(IndexError::CorruptArtifact(
            "portable replica index contains unreachable shard bodies".to_owned(),
        ));
    }
    let index = ReplicaIndex {
        root: root_artifact.root,
        root_body: root_artifact.body,
        root_sha256: root_artifact.sha256,
        pages,
        shards,
        reused_page_count: 0,
        reused_shard_count: 0,
    };
    validate_and_read(&index)?;
    Ok(index)
}

/// Decodes and validates one canonical replica root without fetching children.
///
/// # Errors
///
/// Returns an error for non-canonical JSON, malformed root identity, invalid
/// page ordering, or a manifest-list root mismatch.
pub fn decode_replica_index_root(body: Vec<u8>) -> Result<ReplicaIndexRootArtifact, IndexError> {
    let root: ReplicaIndexRoot = decode_canonical_body("replica root", &body)?;
    validate_root_value(&root)?;
    Ok(ReplicaIndexRootArtifact {
        sha256: body_sha256(&body),
        root,
        body,
    })
}

/// Returns only root pages whose provider-declared partition range can contain
/// an exact requested partition.
#[must_use]
pub fn replica_pages_for_partition(
    root: &ReplicaIndexRootArtifact,
    partition: &LogicalPartitionKey,
) -> Vec<ReplicaManifestListPageDescriptor> {
    root.root
        .pages
        .iter()
        .filter(|page| partition >= &page.first_partition && partition <= &page.last_partition)
        .cloned()
        .collect()
}

/// Decodes one canonical page and proves it is directly referenced by the root.
///
/// # Errors
///
/// Returns an error for an unreferenced digest, non-canonical JSON, or any
/// descriptor, policy, ordering, or aggregate mismatch.
pub fn decode_replica_manifest_list_page(
    root: &ReplicaIndexRootArtifact,
    body: Vec<u8>,
) -> Result<ReplicaManifestListPageArtifact, IndexError> {
    let digest = body_sha256(&body);
    let descriptor = root
        .root
        .pages
        .iter()
        .find(|descriptor| descriptor.page_sha256 == digest)
        .ok_or_else(|| {
            IndexError::CorruptArtifact(format!(
                "replica page {digest} is not referenced by the root"
            ))
        })?
        .clone();
    let page: ReplicaManifestListPage = decode_canonical_body("replica page", &body)?;
    let artifact = ReplicaManifestListPageArtifact {
        page,
        descriptor: descriptor.clone(),
        body,
    };
    validate_page(&descriptor, &artifact, &root.root.policy_digest)?;
    Ok(artifact)
}

/// Returns only location shards whose range can contain an exact partition.
#[must_use]
pub fn replica_shards_for_partition(
    page: &ReplicaManifestListPageArtifact,
    partition: &LogicalPartitionKey,
) -> Vec<ReplicaLocationShardDescriptor> {
    page.page
        .shards
        .iter()
        .filter(|shard| partition >= &shard.first_partition && partition <= &shard.last_partition)
        .cloned()
        .collect()
}

/// Decodes one exact compressed location shard against its trusted descriptor.
///
/// # Errors
///
/// Returns an error for digest, compression, canonical JSON Lines, policy,
/// ordering, partition, membership, or byte-total drift.
pub fn decode_replica_location_shard(
    descriptor: &ReplicaLocationShardDescriptor,
    policy_digest: &str,
    body: Vec<u8>,
) -> Result<Vec<ReplicaLocationRecord>, IndexError> {
    read_location_shard(
        &ReplicaLocationShardArtifact {
            descriptor: descriptor.clone(),
            stored_body: body,
        },
        policy_digest,
    )
}

fn bodies_by_digest(
    kind: &str,
    bodies: Vec<Vec<u8>>,
) -> Result<BTreeMap<String, Vec<u8>>, IndexError> {
    let mut by_digest = BTreeMap::new();
    for body in bodies {
        let digest = body_sha256(&body);
        if by_digest.insert(digest, body).is_some() {
            return Err(IndexError::CorruptArtifact(format!(
                "portable {kind} bodies contain a duplicate digest"
            )));
        }
    }
    Ok(by_digest)
}

/// Computes a hard upload-byte reservation for any replica index whose remote
/// identity values retain the contract's fixed-width digest shape.
///
/// Location-shard bodies use zstd's own single-pass compression bound. Page
/// and root JSON reserve additional bytes for every numeric descriptor field
/// whose value may grow when the final compressed bodies replace planning
/// placeholders.
///
/// # Errors
///
/// Returns an error if any bound or aggregate cannot be represented.
pub fn replica_index_publication_reservation_bytes(
    index: &ReplicaIndex,
) -> Result<u64, IndexError> {
    const NUMERIC_DESCRIPTOR_SLACK_BYTES: u64 = 32;
    const FIXED_METADATA_SLACK_BYTES: u64 = 4 * 1024;

    let shard_bytes = index.shards.iter().try_fold(0_u64, |total, shard| {
        let uncompressed =
            usize::try_from(shard.descriptor.uncompressed_bytes).map_err(|error| {
                IndexError::InvalidInput(format!(
                    "replica reservation shard length conversion: {error}"
                ))
            })?;
        let bound =
            u64::try_from(zstd::zstd_safe::compress_bound(uncompressed)).map_err(|error| {
                IndexError::InvalidInput(format!(
                    "replica reservation compression bound conversion: {error}"
                ))
            })?;
        total.checked_add(bound).ok_or_else(|| {
            IndexError::InvalidInput("replica reservation shard total overflow".to_owned())
        })
    })?;
    let page_bytes = index.pages.iter().try_fold(0_u64, |total, page| {
        let body = u64::try_from(page.body.len()).map_err(|error| {
            IndexError::InvalidInput(format!(
                "replica reservation page length conversion: {error}"
            ))
        })?;
        let descriptors = u64::try_from(page.page.shards.len()).map_err(|error| {
            IndexError::InvalidInput(format!(
                "replica reservation page descriptor conversion: {error}"
            ))
        })?;
        let bound = body
            .checked_add(
                descriptors
                    .checked_mul(NUMERIC_DESCRIPTOR_SLACK_BYTES)
                    .ok_or_else(|| {
                        IndexError::InvalidInput(
                            "replica reservation page slack overflow".to_owned(),
                        )
                    })?,
            )
            .ok_or_else(|| {
                IndexError::InvalidInput("replica reservation page bound overflow".to_owned())
            })?;
        total.checked_add(bound).ok_or_else(|| {
            IndexError::InvalidInput("replica reservation page total overflow".to_owned())
        })
    })?;
    let root_body = u64::try_from(index.root_body.len()).map_err(|error| {
        IndexError::InvalidInput(format!(
            "replica reservation root length conversion: {error}"
        ))
    })?;
    let root_descriptors = u64::try_from(index.root.pages.len()).map_err(|error| {
        IndexError::InvalidInput(format!(
            "replica reservation root descriptor conversion: {error}"
        ))
    })?;
    shard_bytes
        .checked_add(page_bytes)
        .and_then(|total| total.checked_add(root_body))
        .and_then(|total| {
            total.checked_add(root_descriptors.checked_mul(NUMERIC_DESCRIPTOR_SLACK_BYTES)?)
        })
        .and_then(|total| total.checked_add(FIXED_METADATA_SLACK_BYTES))
        .ok_or_else(|| {
            IndexError::InvalidInput("replica publication reservation overflow".to_owned())
        })
}

/// Fully validates a replica root, every reachable page and location shard,
/// exact logical-member coverage, byte ranges, and unique content-object
/// accounting.
///
/// # Errors
///
/// Returns an error for any logical-root, schema, digest, length, ordering,
/// coverage, compression, count, range, content-object, or reachability drift.
pub fn validate_replica_index(
    index: &ReplicaIndex,
    logical: &LogicalIndex,
) -> Result<(), IndexError> {
    crate::validate_logical_index(logical)?;
    let records = validate_and_read(index)?;
    if index.root.logical_root_sha256 != logical.root_sha256 {
        return Err(IndexError::CorruptArtifact(
            "replica root does not bind the supplied logical root".to_owned(),
        ));
    }
    let placements = logical_placements(logical)?;
    if records.len() != placements.len() {
        return Err(IndexError::CorruptArtifact(
            "replica location count does not cover exact logical membership".to_owned(),
        ));
    }
    for record in &records {
        let placement = placements.get(&record.logical_member_id).ok_or_else(|| {
            IndexError::CorruptArtifact(format!(
                "replica contains unknown logical member {:?}",
                record.logical_member_id
            ))
        })?;
        if !record_matches_placement(record, placement) {
            return Err(IndexError::CorruptArtifact(format!(
                "replica member {:?} does not match its logical shard",
                record.logical_member_id
            )));
        }
    }
    Ok(())
}

/// Reads only location shards matching one exact semantic partition.
///
/// Root and page bodies are verified before descriptors are trusted. Shards
/// from unrelated partitions are not decompressed.
///
/// # Errors
///
/// Returns an error for root or page corruption, a missing selected shard, or
/// corruption within a selected location shard.
pub fn select_replica_partition(
    index: &ReplicaIndex,
    partition: &LogicalPartitionKey,
) -> Result<Vec<ReplicaLocationRecord>, IndexError> {
    validate_root_shell(index)?;
    let shard_by_digest: HashMap<&str, &ReplicaLocationShardArtifact> = index
        .shards
        .iter()
        .map(|artifact| (artifact.descriptor.stored_sha256.as_str(), artifact))
        .collect();
    let mut selected = Vec::new();
    for (root_descriptor, page_artifact) in index.root.pages.iter().zip(&index.pages) {
        validate_page(root_descriptor, page_artifact, &index.root.policy_digest)?;
        if partition < &root_descriptor.first_partition
            || partition > &root_descriptor.last_partition
        {
            continue;
        }
        for descriptor in page_artifact.page.shards.iter().filter(|descriptor| {
            partition >= &descriptor.first_partition && partition <= &descriptor.last_partition
        }) {
            let artifact = shard_by_digest
                .get(descriptor.stored_sha256.as_str())
                .ok_or_else(|| {
                    IndexError::CorruptArtifact(format!(
                        "selected location shard {} is missing",
                        descriptor.stored_sha256
                    ))
                })?;
            if artifact.descriptor != *descriptor {
                return Err(IndexError::CorruptArtifact(format!(
                    "selected location shard {} descriptor drifted",
                    descriptor.stored_sha256
                )));
            }
            selected.extend(
                read_location_shard(artifact, &index.root.policy_digest)?
                    .into_iter()
                    .filter(|record| record.partition == *partition),
            );
        }
    }
    selected.sort_by(|left, right| left.logical_member_id.cmp(&right.logical_member_id));
    if selected
        .windows(2)
        .any(|pair| pair[0].logical_member_id == pair[1].logical_member_id)
    {
        return Err(IndexError::CorruptArtifact(
            "selected replica partition contains duplicate member identity".to_owned(),
        ));
    }
    Ok(selected)
}

fn validate_request(request: &ReplicaIndexRequest) -> Result<(), IndexError> {
    for (name, value) in [
        ("replica_id", request.replica_id.as_str()),
        ("destination_kind", request.destination_kind.as_str()),
        (
            "destination_generation",
            request.destination_generation.as_str(),
        ),
        (
            "physical_plan_revision",
            request.physical_plan_revision.as_str(),
        ),
        ("packer_revision", request.packer_revision.as_str()),
    ] {
        validate_token(name, value)?;
    }
    validate_policy(&request.policy)
}

fn logical_placements(
    logical: &LogicalIndex,
) -> Result<BTreeMap<String, LogicalPlacement>, IndexError> {
    let mut placements = BTreeMap::new();
    for shard in &logical.shards {
        for record in read_shard(shard, &logical.root.policy_digest)? {
            let placement = LogicalPlacement {
                logical_shard_stored_sha256: shard.descriptor.stored_sha256.clone(),
                record,
            };
            if placements
                .insert(placement.record.logical_member_id.clone(), placement)
                .is_some()
            {
                return Err(IndexError::CorruptArtifact(
                    "logical index contains duplicate member placement".to_owned(),
                ));
            }
        }
    }
    Ok(placements)
}

fn read_predecessor(
    logical: &LogicalIndex,
    request: &ReplicaIndexRequest,
    predecessor: Option<(&ReplicaIndex, &LogicalIndex)>,
    policy_digest: &str,
) -> Result<BTreeMap<String, ReplicaLocationRecord>, IndexError> {
    let Some((index, predecessor_logical)) = predecessor else {
        return Ok(BTreeMap::new());
    };
    validate_replica_index(index, predecessor_logical)?;
    let records = validate_and_read(index)?;
    if logical.root.predecessor_root_sha256.as_deref()
        != Some(predecessor_logical.root_sha256.as_str())
        || index.root.replica_id != request.replica_id
        || index.root.destination_kind != request.destination_kind
        || index.root.destination_generation != request.destination_generation
        || index.root.physical_plan_revision != request.physical_plan_revision
        || index.root.packer_revision != request.packer_revision
        || index.root.policy_digest != policy_digest
    {
        return Err(IndexError::InvalidPredecessor(
            "replica predecessor lineage, generation, revision, or policy drifted".to_owned(),
        ));
    }
    let placements = logical_placements(logical)?;
    let mut by_id = BTreeMap::new();
    for record in records {
        let placement = placements.get(&record.logical_member_id).ok_or_else(|| {
            IndexError::InvalidPredecessor(format!(
                "predecessor replica member {:?} is absent from current logical membership",
                record.logical_member_id
            ))
        })?;
        if !record_matches_placement(&record, placement) {
            return Err(IndexError::InvalidPredecessor(format!(
                "predecessor replica member {:?} changed logical placement",
                record.logical_member_id
            )));
        }
        by_id.insert(record.logical_member_id.clone(), record);
    }
    validate_reusable_logical_shards(index, &placements, &by_id)?;
    Ok(by_id)
}

fn validate_reusable_logical_shards(
    predecessor: &ReplicaIndex,
    placements: &BTreeMap<String, LogicalPlacement>,
    records: &BTreeMap<String, ReplicaLocationRecord>,
) -> Result<(), IndexError> {
    let predecessor_shards: HashSet<&str> = predecessor
        .shards
        .iter()
        .map(|artifact| artifact.descriptor.logical_shard_stored_sha256.as_str())
        .collect();
    for placement in placements.values().filter(|placement| {
        predecessor_shards.contains(placement.logical_shard_stored_sha256.as_str())
    }) {
        if !records.contains_key(&placement.record.logical_member_id) {
            return Err(IndexError::InvalidPredecessor(format!(
                "reused logical shard {} was only partially located",
                placement.logical_shard_stored_sha256
            )));
        }
    }
    Ok(())
}

fn validate_new_locations<'a>(
    request: &'a ReplicaIndexRequest,
    placements: &BTreeMap<String, LogicalPlacement>,
    predecessor: &BTreeMap<String, ReplicaLocationRecord>,
) -> Result<BTreeMap<&'a str, &'a MemberStorageLocation>, IndexError> {
    let mut locations = BTreeMap::new();
    for input in &request.new_locations {
        if predecessor.contains_key(&input.logical_member_id) {
            return Err(IndexError::InvalidPredecessor(format!(
                "existing member {:?} cannot replace its immutable location",
                input.logical_member_id
            )));
        }
        if !placements.contains_key(&input.logical_member_id) {
            return Err(IndexError::InvalidInput(format!(
                "location references unknown logical member {:?}",
                input.logical_member_id
            )));
        }
        if locations
            .insert(input.logical_member_id.as_str(), &input.storage)
            .is_some()
        {
            return Err(IndexError::InvalidInput(format!(
                "duplicate new location for logical member {:?}",
                input.logical_member_id
            )));
        }
    }
    let expected = placements
        .len()
        .checked_sub(predecessor.len())
        .ok_or_else(|| {
            IndexError::InvalidPredecessor(
                "predecessor replica exceeds current logical membership".to_owned(),
            )
        })?;
    if locations.len() != expected {
        return Err(IndexError::InvalidInput(format!(
            "new location count {} does not cover {expected} new logical members",
            locations.len()
        )));
    }
    Ok(locations)
}

fn join_locations(
    placements: &BTreeMap<String, LogicalPlacement>,
    predecessor: &BTreeMap<String, ReplicaLocationRecord>,
    new_locations: &BTreeMap<&str, &MemberStorageLocation>,
) -> Result<BTreeMap<String, ReplicaLocationRecord>, IndexError> {
    let mut records = BTreeMap::new();
    for (member_id, placement) in placements {
        let record = if let Some(existing) = predecessor.get(member_id) {
            existing.clone()
        } else {
            let storage = new_locations.get(member_id.as_str()).ok_or_else(|| {
                IndexError::InvalidInput(format!(
                    "logical member {member_id:?} has no physical location"
                ))
            })?;
            let record = ReplicaLocationRecord {
                schema: if matches!(storage, MemberStorageLocation::Empty) {
                    EMPTY_REPLICA_LOCATION_SCHEMA
                } else {
                    REPLICA_LOCATION_SCHEMA
                }
                .to_owned(),
                logical_member_id: member_id.clone(),
                logical_member_sha256: placement.record.sha256.clone(),
                logical_bytes: placement.record.bytes,
                logical_shard_stored_sha256: placement.logical_shard_stored_sha256.clone(),
                partition: placement.record.partition_key(),
                storage: (*storage).clone(),
            };
            validate_location_record(&record)?;
            record
        };
        records.insert(member_id.clone(), record);
    }
    Ok(records)
}

fn reuse_artifacts(
    predecessor: Option<&ReplicaIndex>,
) -> Result<
    (
        Vec<ReplicaManifestListPageArtifact>,
        Vec<ReplicaLocationShardArtifact>,
        u64,
        u64,
    ),
    IndexError,
> {
    let Some(index) = predecessor else {
        return Ok((Vec::new(), Vec::new(), 0, 0));
    };
    Ok((
        index.pages.clone(),
        index.shards.clone(),
        u64::try_from(index.pages.len()).map_err(|error| {
            IndexError::InvalidPredecessor(format!(
                "predecessor replica page count conversion: {error}"
            ))
        })?,
        u64::try_from(index.shards.len()).map_err(|error| {
            IndexError::InvalidPredecessor(format!(
                "predecessor replica shard count conversion: {error}"
            ))
        })?,
    ))
}

#[expect(
    clippy::too_many_arguments,
    reason = "all immutable root bindings are explicit"
)]
fn assemble_replica(
    logical: &LogicalIndex,
    request: &ReplicaIndexRequest,
    predecessor: Option<&ReplicaIndex>,
    policy_digest: String,
    records: &BTreeMap<String, ReplicaLocationRecord>,
    pages: Vec<ReplicaManifestListPageArtifact>,
    shards: Vec<ReplicaLocationShardArtifact>,
    reused_page_count: u64,
    reused_shard_count: u64,
) -> Result<ReplicaIndex, IndexError> {
    let complete_records: Vec<&ReplicaLocationRecord> = records.values().collect();
    let physical_location_root =
        canonical_digest(b"carrack-backup-physical-locations/v1", &complete_records)?;
    let content_objects = content_objects(records.values());
    let content_summary =
        summarize_replica_content_objects(&content_objects.iter().cloned().collect::<Vec<_>>())?;
    let page_descriptors: Vec<ReplicaManifestListPageDescriptor> = pages
        .iter()
        .map(|artifact| artifact.descriptor.clone())
        .collect();
    let manifest_list_root = canonical_digest(
        b"carrack-backup-replica-manifest-list/v1",
        &page_descriptors,
    )?;
    let root = ReplicaIndexRoot {
        schema: REPLICA_INDEX_ROOT_SCHEMA.to_owned(),
        replica_id: request.replica_id.clone(),
        predecessor_root_sha256: predecessor.map(|index| index.root_sha256.clone()),
        logical_root_sha256: logical.root_sha256.clone(),
        destination_kind: request.destination_kind.clone(),
        destination_generation: request.destination_generation.clone(),
        physical_plan_revision: request.physical_plan_revision.clone(),
        packer_revision: request.packer_revision.clone(),
        policy_digest,
        physical_location_root,
        remote_identity_root: content_summary.remote_identity_root,
        manifest_list_root,
        member_count: logical.root.member_count,
        total_logical_bytes: logical.root.total_logical_bytes,
        content_object_count: content_summary.content_object_count,
        total_stored_bytes: content_summary.total_stored_bytes,
        shard_count: u64::try_from(shards.len()).map_err(|error| {
            IndexError::InvalidInput(format!("location shard count conversion: {error}"))
        })?,
        page_count: u64::try_from(pages.len()).map_err(|error| {
            IndexError::InvalidInput(format!("replica page count conversion: {error}"))
        })?,
        pages: page_descriptors,
    };
    let root_body = canonical_bytes(&root)?;
    Ok(ReplicaIndex {
        root_sha256: body_sha256(&root_body),
        root,
        root_body,
        pages,
        shards,
        reused_page_count,
        reused_shard_count,
    })
}

fn record_matches_placement(record: &ReplicaLocationRecord, placement: &LogicalPlacement) -> bool {
    record.logical_member_id == placement.record.logical_member_id
        && record.logical_member_sha256 == placement.record.sha256
        && record.logical_bytes == placement.record.bytes
        && record.logical_shard_stored_sha256 == placement.logical_shard_stored_sha256
        && record.partition == placement.record.partition_key()
}

fn validate_location_record(record: &ReplicaLocationRecord) -> Result<(), IndexError> {
    if !matches!(
        record.schema.as_str(),
        REPLICA_LOCATION_SCHEMA | EMPTY_REPLICA_LOCATION_SCHEMA
    ) || record.logical_member_id.is_empty()
        || record.logical_member_id.len() > 192
    {
        return Err(IndexError::InvalidInput(format!(
            "replica location {:?} violates its closed schema",
            record.logical_member_id
        )));
    }
    validate_sha256("logical member sha256", &record.logical_member_sha256)?;
    validate_sha256(
        "logical shard stored sha256",
        &record.logical_shard_stored_sha256,
    )?;
    if matches!(&record.storage, MemberStorageLocation::Empty)
        != (record.schema == EMPTY_REPLICA_LOCATION_SCHEMA)
    {
        return Err(IndexError::InvalidInput(
            "replica location schema does not match empty-member storage".to_owned(),
        ));
    }
    validate_storage(
        record.logical_bytes,
        &record.logical_member_sha256,
        &record.storage,
    )
}

fn validate_storage(
    logical_bytes: u64,
    logical_sha256: &str,
    storage: &MemberStorageLocation,
) -> Result<(), IndexError> {
    const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    match storage {
        MemberStorageLocation::Empty => {
            if logical_bytes != 0 || logical_sha256 != EMPTY_SHA256 {
                return Err(IndexError::InvalidInput(
                    "empty storage requires zero logical bytes and SHA-256(empty)".to_owned(),
                ));
            }
        }
        MemberStorageLocation::Standalone { object } => {
            if logical_bytes == 0 {
                return Err(IndexError::InvalidInput(
                    "non-empty storage cannot represent an empty logical member".to_owned(),
                ));
            }
            validate_content_object(object)?;
            if object.stored_sha256 != logical_sha256 || object.stored_bytes != logical_bytes {
                return Err(IndexError::InvalidInput(
                    "standalone object is not byte-identical to its logical member".to_owned(),
                ));
            }
        }
        MemberStorageLocation::PackRange {
            object,
            offset,
            length,
        } => {
            if logical_bytes == 0 {
                return Err(IndexError::InvalidInput(
                    "non-empty storage cannot represent an empty logical member".to_owned(),
                ));
            }
            validate_content_object(object)?;
            validate_extent_bounds(object, *offset, *length)?;
            if *length != logical_bytes {
                return Err(IndexError::InvalidInput(
                    "pack range length does not equal logical member bytes".to_owned(),
                ));
            }
        }
        MemberStorageLocation::OrderedExtents { extents } => {
            if logical_bytes == 0 {
                return Err(IndexError::InvalidInput(
                    "non-empty storage cannot represent an empty logical member".to_owned(),
                ));
            }
            if extents.is_empty() || extents.len() > MAX_EXTENTS_PER_MEMBER {
                return Err(IndexError::InvalidInput(format!(
                    "ordered extent count must be between 1 and {MAX_EXTENTS_PER_MEMBER}"
                )));
            }
            let mut total = 0_u64;
            for extent in extents {
                validate_extent(extent)?;
                total = total.checked_add(extent.length).ok_or_else(|| {
                    IndexError::InvalidInput("ordered extent length overflow".to_owned())
                })?;
            }
            if total != logical_bytes {
                return Err(IndexError::InvalidInput(
                    "ordered extents do not cover exact logical member bytes".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

fn validate_extent(extent: &StoredExtent) -> Result<(), IndexError> {
    validate_content_object(&extent.object)?;
    validate_extent_bounds(&extent.object, extent.offset, extent.length)
}

fn validate_extent_bounds(
    object: &ContentObjectRef,
    offset: u64,
    length: u64,
) -> Result<(), IndexError> {
    let end = offset
        .checked_add(length)
        .ok_or_else(|| IndexError::InvalidInput("content-object range overflow".to_owned()))?;
    if length == 0 || end > object.stored_bytes {
        return Err(IndexError::InvalidInput(
            "content-object range is empty or exceeds exact object bytes".to_owned(),
        ));
    }
    Ok(())
}

fn validate_content_object(object: &ContentObjectRef) -> Result<(), IndexError> {
    validate_sha256("content object stored sha256", &object.stored_sha256)?;
    validate_sha256(
        "content object remote identity digest",
        &object.remote_identity_digest,
    )?;
    if object.stored_bytes == 0 {
        return Err(IndexError::InvalidInput(
            "content object must not be empty".to_owned(),
        ));
    }
    Ok(())
}

fn content_objects<'a>(
    records: impl Iterator<Item = &'a ReplicaLocationRecord>,
) -> BTreeSet<ContentObjectRef> {
    let mut objects = BTreeSet::new();
    for record in records {
        for object in storage_objects(&record.storage) {
            objects.insert(object.clone());
        }
    }
    objects
}

pub(crate) fn storage_objects(storage: &MemberStorageLocation) -> Vec<&ContentObjectRef> {
    match storage {
        MemberStorageLocation::Empty => Vec::new(),
        MemberStorageLocation::Standalone { object }
        | MemberStorageLocation::PackRange { object, .. } => vec![object],
        MemberStorageLocation::OrderedExtents { extents } => {
            extents.iter().map(|extent| &extent.object).collect()
        }
    }
}

fn build_new_location_shards(
    logical: &LogicalIndex,
    records: &BTreeMap<String, ReplicaLocationRecord>,
    predecessor_logical_shards: &HashSet<&str>,
    policy: &LogicalIndexPolicy,
    policy_digest: &str,
) -> Result<Vec<ReplicaLocationShardArtifact>, IndexError> {
    let mut artifacts = Vec::new();
    for logical_shard in &logical.shards {
        if predecessor_logical_shards.contains(logical_shard.descriptor.stored_sha256.as_str()) {
            continue;
        }
        let logical_records = read_shard(logical_shard, &logical.root.policy_digest)?;
        let mut location_records: Vec<ReplicaLocationRecord> = logical_records
            .iter()
            .map(|record| {
                records
                    .get(&record.logical_member_id)
                    .cloned()
                    .ok_or_else(|| {
                        IndexError::InvalidInput(format!(
                            "logical shard member {:?} has no replica location",
                            record.logical_member_id
                        ))
                    })
            })
            .collect::<Result<_, _>>()?;
        location_records.sort_by(compare_location_record);
        artifacts.extend(shard_location_records(
            &logical_shard.descriptor.stored_sha256,
            &location_records,
            policy,
            policy_digest,
        )?);
    }
    Ok(artifacts)
}

fn shard_location_records(
    logical_shard_stored_sha256: &str,
    records: &[ReplicaLocationRecord],
    policy: &LogicalIndexPolicy,
    policy_digest: &str,
) -> Result<Vec<ReplicaLocationShardArtifact>, IndexError> {
    let maximum_members = usize::try_from(policy.maximum_members_per_shard).map_err(|error| {
        IndexError::InvalidPolicy(format!("maximum location member conversion: {error}"))
    })?;
    let maximum_uncompressed =
        usize::try_from(policy.maximum_uncompressed_shard_bytes).map_err(|error| {
            IndexError::InvalidPolicy(format!("maximum location uncompressed conversion: {error}"))
        })?;
    let maximum_compressed =
        usize::try_from(policy.maximum_compressed_shard_bytes).map_err(|error| {
            IndexError::InvalidPolicy(format!("maximum location compressed conversion: {error}"))
        })?;
    let mut artifacts = Vec::new();
    let mut start = 0;
    while start < records.len() {
        let mut body = Vec::new();
        let mut end = start;
        while end < records.len() && end - start < maximum_members {
            let mut line = canonical_bytes(&records[end])?;
            line.push(b'\n');
            let candidate_length = body.len().checked_add(line.len()).ok_or_else(|| {
                IndexError::InvalidInput("location shard byte length overflow".to_owned())
            })?;
            if candidate_length > maximum_uncompressed
                || zstd::zstd_safe::compress_bound(candidate_length) > maximum_compressed
            {
                break;
            }
            body.extend(line);
            end += 1;
        }
        if end == start {
            return Err(IndexError::InvalidPolicy(format!(
                "location for member {:?} cannot fit one bounded shard",
                records[start].logical_member_id
            )));
        }
        artifacts.push(create_location_shard(
            logical_shard_stored_sha256,
            &records[start..end],
            &body,
            policy,
            policy_digest,
        )?);
        start = end;
    }
    Ok(artifacts)
}

fn create_location_shard(
    logical_shard_stored_sha256: &str,
    records: &[ReplicaLocationRecord],
    uncompressed: &[u8],
    policy: &LogicalIndexPolicy,
    policy_digest: &str,
) -> Result<ReplicaLocationShardArtifact, IndexError> {
    let stored_body = zstd::stream::encode_all(uncompressed, policy.compression.level)
        .map_err(|error| IndexError::Compression(error.to_string()))?;
    let stored_bytes = u64::try_from(stored_body.len()).map_err(|error| {
        IndexError::InvalidInput(format!("stored location shard length conversion: {error}"))
    })?;
    if stored_bytes > policy.maximum_compressed_shard_bytes {
        return Err(IndexError::InvalidPolicy(
            "zstd location output exceeded its preflight compression bound".to_owned(),
        ));
    }
    let first = &records[0];
    let last = records
        .last()
        .expect("non-empty location shard checked by caller");
    Ok(ReplicaLocationShardArtifact {
        descriptor: ReplicaLocationShardDescriptor {
            schema: REPLICA_LOCATION_SHARD_SCHEMA.to_owned(),
            stored_sha256: body_sha256(&stored_body),
            uncompressed_sha256: body_sha256(uncompressed),
            policy_digest: policy_digest.to_owned(),
            compression: policy.compression.clone(),
            logical_shard_stored_sha256: logical_shard_stored_sha256.to_owned(),
            first_partition: first.partition.clone(),
            last_partition: last.partition.clone(),
            first_member_id: first.logical_member_id.clone(),
            last_member_id: last.logical_member_id.clone(),
            member_count: u64::try_from(records.len()).map_err(|error| {
                IndexError::InvalidInput(format!("location shard member count conversion: {error}"))
            })?,
            total_logical_bytes: sum_location_bytes(records.iter())?,
            uncompressed_bytes: u64::try_from(uncompressed.len()).map_err(|error| {
                IndexError::InvalidInput(format!(
                    "uncompressed location length conversion: {error}"
                ))
            })?,
            stored_bytes,
        },
        stored_body,
    })
}

fn build_new_pages(
    shards: &[ReplicaLocationShardArtifact],
    first_sequence: u32,
    maximum_shards_per_page: u32,
) -> Result<Vec<ReplicaManifestListPageArtifact>, IndexError> {
    let maximum = usize::try_from(maximum_shards_per_page).map_err(|error| {
        IndexError::InvalidPolicy(format!("maximum replica page shards conversion: {error}"))
    })?;
    let mut pages = Vec::new();
    let mut start = 0_usize;
    while start < shards.len() {
        let offset = u32::try_from(pages.len()).map_err(|error| {
            IndexError::InvalidInput(format!("replica page offset conversion: {error}"))
        })?;
        let sequence = first_sequence.checked_add(offset).ok_or_else(|| {
            IndexError::InvalidInput("replica manifest-list page sequence overflow".to_owned())
        })?;
        let upper = start.saturating_add(maximum).min(shards.len());
        let mut end = start;
        let mut selected = None;
        while end < upper {
            let candidate = create_page(sequence, &shards[start..=end])?;
            if candidate.body.len() > crate::MAX_MANIFEST_LIST_PAGE_BYTES {
                break;
            }
            selected = Some(candidate);
            end += 1;
        }
        let Some(page) = selected else {
            return Err(IndexError::InvalidPolicy(
                "one replica shard descriptor cannot fit the bounded manifest-list page".to_owned(),
            ));
        };
        pages.push(page);
        start = end;
    }
    Ok(pages)
}

fn create_page(
    sequence: u32,
    shards: &[ReplicaLocationShardArtifact],
) -> Result<ReplicaManifestListPageArtifact, IndexError> {
    let page = ReplicaManifestListPage {
        schema: REPLICA_MANIFEST_LIST_PAGE_SCHEMA.to_owned(),
        sequence,
        shards: shards
            .iter()
            .map(|artifact| artifact.descriptor.clone())
            .collect(),
    };
    let body = canonical_bytes(&page)?;
    let descriptor = page_descriptor(&page, &body)?;
    Ok(ReplicaManifestListPageArtifact {
        page,
        descriptor,
        body,
    })
}

fn page_descriptor(
    page: &ReplicaManifestListPage,
    body: &[u8],
) -> Result<ReplicaManifestListPageDescriptor, IndexError> {
    let first = page.shards.first().ok_or_else(|| {
        IndexError::InvalidInput("replica manifest-list page must not be empty".to_owned())
    })?;
    let last = page
        .shards
        .last()
        .expect("non-empty replica page checked above");
    Ok(ReplicaManifestListPageDescriptor {
        schema: REPLICA_MANIFEST_LIST_PAGE_DESCRIPTOR_SCHEMA.to_owned(),
        sequence: page.sequence,
        page_sha256: body_sha256(body),
        page_bytes: u64::try_from(body.len()).map_err(|error| {
            IndexError::InvalidInput(format!("replica page length conversion: {error}"))
        })?,
        shard_count: u64::try_from(page.shards.len()).map_err(|error| {
            IndexError::InvalidInput(format!("replica page shard count conversion: {error}"))
        })?,
        member_count: sum_shard_members(page.shards.iter())?,
        total_logical_bytes: sum_shard_logical_bytes(page.shards.iter())?,
        first_partition: first.first_partition.clone(),
        last_partition: last.last_partition.clone(),
    })
}

pub(crate) fn validate_and_read(
    index: &ReplicaIndex,
) -> Result<Vec<ReplicaLocationRecord>, IndexError> {
    validate_root_shell(index)?;
    let mut records = Vec::new();
    let mut expected_shards = Vec::new();
    for (root_descriptor, page_artifact) in index.root.pages.iter().zip(&index.pages) {
        validate_page(root_descriptor, page_artifact, &index.root.policy_digest)?;
        expected_shards.extend(page_artifact.page.shards.iter());
    }
    if expected_shards.len() != index.shards.len() {
        return Err(IndexError::CorruptArtifact(
            "reachable location-shard count does not match supplied artifacts".to_owned(),
        ));
    }
    let mut observed_shards = HashSet::new();
    for (descriptor, artifact) in expected_shards.into_iter().zip(&index.shards) {
        if artifact.descriptor != *descriptor {
            return Err(IndexError::CorruptArtifact(format!(
                "location shard {} does not match its page",
                descriptor.stored_sha256
            )));
        }
        if !observed_shards.insert(descriptor.stored_sha256.as_str()) {
            return Err(IndexError::CorruptArtifact(format!(
                "location shard {} is referenced more than once",
                descriptor.stored_sha256
            )));
        }
        records.extend(read_location_shard(artifact, &index.root.policy_digest)?);
    }
    validate_complete_records(index, &mut records)?;
    Ok(records)
}

fn validate_root_shell(index: &ReplicaIndex) -> Result<(), IndexError> {
    validate_root_value(&index.root)?;
    validate_sha256("replica root sha256", &index.root_sha256)?;
    let expected_body = canonical_bytes(&index.root)?;
    if expected_body != index.root_body || body_sha256(&index.root_body) != index.root_sha256 {
        return Err(IndexError::CorruptArtifact(
            "replica root body or digest does not match parsed root".to_owned(),
        ));
    }
    if index.root.pages.len() != index.pages.len() {
        return Err(IndexError::CorruptArtifact(
            "replica root page count does not match supplied pages".to_owned(),
        ));
    }
    if index.reused_page_count > index.root.page_count
        || index.reused_shard_count > index.root.shard_count
    {
        return Err(IndexError::CorruptArtifact(
            "replica reuse counts exceed reachable artifacts".to_owned(),
        ));
    }
    Ok(())
}

fn validate_root_value(root: &ReplicaIndexRoot) -> Result<(), IndexError> {
    if root.schema != REPLICA_INDEX_ROOT_SCHEMA {
        return Err(IndexError::CorruptArtifact(format!(
            "unsupported replica root schema {:?}",
            root.schema
        )));
    }
    for (name, value) in [
        ("replica_id", root.replica_id.as_str()),
        ("destination_kind", root.destination_kind.as_str()),
        (
            "destination_generation",
            root.destination_generation.as_str(),
        ),
        (
            "physical_plan_revision",
            root.physical_plan_revision.as_str(),
        ),
        ("packer_revision", root.packer_revision.as_str()),
    ] {
        validate_token(name, value)?;
    }
    for (name, digest) in [
        (
            "replica logical root sha256",
            root.logical_root_sha256.as_str(),
        ),
        ("replica policy digest", root.policy_digest.as_str()),
        (
            "physical location root",
            root.physical_location_root.as_str(),
        ),
        ("remote identity root", root.remote_identity_root.as_str()),
        (
            "replica manifest-list root",
            root.manifest_list_root.as_str(),
        ),
    ] {
        validate_sha256(name, digest)?;
    }
    if let Some(predecessor) = &root.predecessor_root_sha256 {
        validate_sha256("predecessor replica root sha256", predecessor)?;
    }
    if root.pages.is_empty()
        || root.page_count
            != u64::try_from(root.pages.len()).map_err(|error| {
                IndexError::CorruptArtifact(format!("replica page count conversion: {error}"))
            })?
        || root.pages.len() > MAX_PAGES
    {
        return Err(IndexError::CorruptArtifact(
            "replica root page count is inconsistent or excessive".to_owned(),
        ));
    }
    validate_root_page_descriptors(root)?;
    let manifest_list_root =
        canonical_digest(b"carrack-backup-replica-manifest-list/v1", &root.pages)?;
    if manifest_list_root != root.manifest_list_root {
        return Err(IndexError::CorruptArtifact(
            "replica manifest-list root does not match page descriptors".to_owned(),
        ));
    }
    Ok(())
}

fn validate_root_page_descriptors(root: &ReplicaIndexRoot) -> Result<(), IndexError> {
    let maximum_page_bytes =
        u64::try_from(crate::MAX_MANIFEST_LIST_PAGE_BYTES).map_err(|error| {
            IndexError::CorruptArtifact(format!("maximum replica page length conversion: {error}"))
        })?;
    let maximum_shards_per_page = u64::try_from(MAX_SHARDS_PER_PAGE).map_err(|error| {
        IndexError::CorruptArtifact(format!("maximum replica shard count conversion: {error}"))
    })?;
    let mut descriptor_shard_count = 0_u64;
    let mut descriptor_member_count = 0_u64;
    let mut descriptor_logical_bytes = 0_u64;
    for (sequence, descriptor) in root.pages.iter().enumerate() {
        if descriptor.sequence
            != u32::try_from(sequence).map_err(|error| {
                IndexError::CorruptArtifact(format!("replica page sequence conversion: {error}"))
            })?
        {
            return Err(IndexError::CorruptArtifact(
                "replica manifest-list page sequences are not contiguous".to_owned(),
            ));
        }
        validate_sha256("replica manifest-list page sha256", &descriptor.page_sha256)?;
        let maximum_page_members = descriptor
            .shard_count
            .checked_mul(MAX_MEMBERS_PER_SHARD)
            .ok_or_else(|| {
                IndexError::CorruptArtifact(
                    "replica manifest-list page member capacity overflowed".to_owned(),
                )
            })?;
        if descriptor.schema != REPLICA_MANIFEST_LIST_PAGE_DESCRIPTOR_SCHEMA
            || !(1..=maximum_page_bytes).contains(&descriptor.page_bytes)
            || !(1..=maximum_shards_per_page).contains(&descriptor.shard_count)
            || descriptor.member_count == 0
            || descriptor.member_count > maximum_page_members
            || descriptor.first_partition > descriptor.last_partition
        {
            return Err(IndexError::CorruptArtifact(format!(
                "replica manifest-list page descriptor {} violates its bounded contract",
                descriptor.sequence
            )));
        }
        descriptor_shard_count = descriptor_shard_count
            .checked_add(descriptor.shard_count)
            .ok_or_else(|| {
                IndexError::CorruptArtifact("replica root shard count overflowed".to_owned())
            })?;
        descriptor_member_count = descriptor_member_count
            .checked_add(descriptor.member_count)
            .ok_or_else(|| {
                IndexError::CorruptArtifact("replica root member count overflowed".to_owned())
            })?;
        descriptor_logical_bytes = descriptor_logical_bytes
            .checked_add(descriptor.total_logical_bytes)
            .ok_or_else(|| {
                IndexError::CorruptArtifact("replica root byte total overflowed".to_owned())
            })?;
    }
    if root.pages.windows(2).any(|pair| {
        pair[0].first_partition > pair[1].first_partition
            || pair[0].last_partition > pair[1].last_partition
    }) || descriptor_shard_count != root.shard_count
        || descriptor_member_count != root.member_count
        || descriptor_logical_bytes != root.total_logical_bytes
    {
        return Err(IndexError::CorruptArtifact(
            "replica root page ranges, counts, or totals are inconsistent".to_owned(),
        ));
    }
    Ok(())
}

fn validate_page(
    root_descriptor: &ReplicaManifestListPageDescriptor,
    artifact: &ReplicaManifestListPageArtifact,
    policy_digest: &str,
) -> Result<(), IndexError> {
    if root_descriptor.schema != REPLICA_MANIFEST_LIST_PAGE_DESCRIPTOR_SCHEMA
        || artifact.page.schema != REPLICA_MANIFEST_LIST_PAGE_SCHEMA
        || artifact.descriptor != *root_descriptor
        || artifact.page.sequence != root_descriptor.sequence
        || artifact.page.shards.is_empty()
        || artifact.page.shards.len() > MAX_SHARDS_PER_PAGE
    {
        return Err(IndexError::CorruptArtifact(format!(
            "replica page {} schema, sequence, size, or descriptor drifted",
            root_descriptor.sequence
        )));
    }
    let expected_body = canonical_bytes(&artifact.page)?;
    let expected_descriptor = page_descriptor(&artifact.page, &expected_body)?;
    if expected_body.len() > crate::MAX_MANIFEST_LIST_PAGE_BYTES
        || artifact.body != expected_body
        || expected_descriptor != *root_descriptor
    {
        return Err(IndexError::CorruptArtifact(format!(
            "replica page {} body does not match its descriptor",
            root_descriptor.sequence
        )));
    }
    if artifact
        .page
        .shards
        .windows(2)
        .any(|pair| compare_shard_descriptor(&pair[0], &pair[1]).is_gt())
        || artifact
            .page
            .shards
            .iter()
            .any(|shard| shard.policy_digest != policy_digest)
    {
        return Err(IndexError::CorruptArtifact(format!(
            "replica page {} has unordered shards or policy drift",
            root_descriptor.sequence
        )));
    }
    Ok(())
}

fn compare_shard_descriptor(
    left: &ReplicaLocationShardDescriptor,
    right: &ReplicaLocationShardDescriptor,
) -> std::cmp::Ordering {
    left.first_partition
        .cmp(&right.first_partition)
        .then_with(|| {
            left.logical_shard_stored_sha256
                .cmp(&right.logical_shard_stored_sha256)
        })
        .then_with(|| left.first_member_id.cmp(&right.first_member_id))
}

fn read_location_shard(
    artifact: &ReplicaLocationShardArtifact,
    policy_digest: &str,
) -> Result<Vec<ReplicaLocationRecord>, IndexError> {
    let descriptor = &artifact.descriptor;
    if descriptor.schema != REPLICA_LOCATION_SHARD_SCHEMA
        || descriptor.policy_digest != policy_digest
        || descriptor.compression.algorithm != "zstd"
        || !(1..=9).contains(&descriptor.compression.level)
        || descriptor.compression.writer_revision != LOGICAL_INDEX_WRITER_REVISION
    {
        return Err(IndexError::CorruptArtifact(format!(
            "location shard {} contract identity drifted",
            descriptor.stored_sha256
        )));
    }
    for (name, digest) in [
        ("location stored sha256", descriptor.stored_sha256.as_str()),
        (
            "location uncompressed sha256",
            descriptor.uncompressed_sha256.as_str(),
        ),
        (
            "location logical shard sha256",
            descriptor.logical_shard_stored_sha256.as_str(),
        ),
    ] {
        validate_sha256(name, digest)?;
    }
    if descriptor.stored_bytes > MAX_COMPRESSED_SHARD_BYTES
        || descriptor.uncompressed_bytes > MAX_UNCOMPRESSED_SHARD_BYTES
        || descriptor.member_count == 0
        || descriptor.member_count > MAX_MEMBERS_PER_SHARD
        || descriptor.stored_bytes
            != u64::try_from(artifact.stored_body.len()).map_err(|error| {
                IndexError::CorruptArtifact(format!(
                    "stored location shard length conversion: {error}"
                ))
            })?
        || body_sha256(&artifact.stored_body) != descriptor.stored_sha256
    {
        return Err(IndexError::CorruptArtifact(format!(
            "stored location shard {} bounds, length, or digest mismatch",
            descriptor.stored_sha256
        )));
    }
    let decoder = zstd::stream::read::Decoder::new(&artifact.stored_body[..])
        .map_err(|error| IndexError::Compression(error.to_string()))?;
    let mut uncompressed = Vec::new();
    decoder
        .take(MAX_UNCOMPRESSED_SHARD_BYTES + 1)
        .read_to_end(&mut uncompressed)
        .map_err(|error| IndexError::Compression(error.to_string()))?;
    if u64::try_from(uncompressed.len()).map_err(|error| {
        IndexError::CorruptArtifact(format!("uncompressed location length conversion: {error}"))
    })? > MAX_UNCOMPRESSED_SHARD_BYTES
    {
        return Err(IndexError::CorruptArtifact(format!(
            "uncompressed location shard {} exceeds the hard memory bound",
            descriptor.stored_sha256
        )));
    }
    if descriptor.uncompressed_bytes
        != u64::try_from(uncompressed.len()).map_err(|error| {
            IndexError::CorruptArtifact(format!("uncompressed location length conversion: {error}"))
        })?
        || body_sha256(&uncompressed) != descriptor.uncompressed_sha256
        || uncompressed.last() != Some(&b'\n')
    {
        return Err(IndexError::CorruptArtifact(format!(
            "uncompressed location shard {} length, digest, or terminator mismatch",
            descriptor.stored_sha256
        )));
    }
    let mut records = Vec::new();
    for line in uncompressed.split(|byte| *byte == b'\n') {
        if line.is_empty() {
            continue;
        }
        let record: ReplicaLocationRecord = serde_json::from_slice(line)
            .map_err(|error| IndexError::CanonicalDecoding(error.to_string()))?;
        validate_location_record(&record)?;
        records.push(record);
    }
    validate_shard_records(descriptor, &records)?;
    Ok(records)
}

fn validate_shard_records(
    descriptor: &ReplicaLocationShardDescriptor,
    records: &[ReplicaLocationRecord],
) -> Result<(), IndexError> {
    let first = records.first().ok_or_else(|| {
        IndexError::CorruptArtifact(format!(
            "location shard {} contains no records",
            descriptor.stored_sha256
        ))
    })?;
    let last = records
        .last()
        .expect("non-empty location records checked above");
    if records
        .windows(2)
        .any(|pair| compare_location_record(&pair[0], &pair[1]).is_ge())
        || records.iter().any(|record| {
            record.logical_shard_stored_sha256 != descriptor.logical_shard_stored_sha256
        })
        || descriptor.first_partition != first.partition
        || descriptor.last_partition != last.partition
        || descriptor.first_partition > descriptor.last_partition
        || descriptor.first_member_id != first.logical_member_id
        || descriptor.last_member_id != last.logical_member_id
        || descriptor.member_count
            != u64::try_from(records.len()).map_err(|error| {
                IndexError::CorruptArtifact(format!(
                    "location shard member count conversion: {error}"
                ))
            })?
        || descriptor.total_logical_bytes != sum_location_bytes(records.iter())?
    {
        return Err(IndexError::CorruptArtifact(format!(
            "location shard {} membership, order, bounds, or totals drifted",
            descriptor.stored_sha256
        )));
    }
    Ok(())
}

fn compare_location_record(
    left: &ReplicaLocationRecord,
    right: &ReplicaLocationRecord,
) -> std::cmp::Ordering {
    left.partition
        .cmp(&right.partition)
        .then_with(|| left.logical_member_id.cmp(&right.logical_member_id))
}

fn validate_complete_records(
    index: &ReplicaIndex,
    records: &mut [ReplicaLocationRecord],
) -> Result<(), IndexError> {
    records.sort_by(|left, right| left.logical_member_id.cmp(&right.logical_member_id));
    if records
        .windows(2)
        .any(|pair| pair[0].logical_member_id == pair[1].logical_member_id)
        || index.root.member_count
            != u64::try_from(records.len()).map_err(|error| {
                IndexError::CorruptArtifact(format!(
                    "complete replica member count conversion: {error}"
                ))
            })?
        || index.root.total_logical_bytes != sum_location_bytes(records.iter())?
        || index.root.shard_count
            != u64::try_from(index.shards.len()).map_err(|error| {
                IndexError::CorruptArtifact(format!(
                    "complete location shard count conversion: {error}"
                ))
            })?
    {
        return Err(IndexError::CorruptArtifact(
            "complete replica membership counts, totals, or identities drifted".to_owned(),
        ));
    }
    let record_refs: Vec<&ReplicaLocationRecord> = records.iter().collect();
    if canonical_digest(b"carrack-backup-physical-locations/v1", &record_refs)?
        != index.root.physical_location_root
    {
        return Err(IndexError::CorruptArtifact(
            "complete physical-location root drifted".to_owned(),
        ));
    }
    let objects = content_objects(records.iter());
    let content_summary =
        summarize_replica_content_objects(&objects.iter().cloned().collect::<Vec<_>>())?;
    if index.root.content_object_count != content_summary.content_object_count
        || index.root.total_stored_bytes != content_summary.total_stored_bytes
        || index.root.remote_identity_root != content_summary.remote_identity_root
    {
        return Err(IndexError::CorruptArtifact(
            "replica content-object counts, bytes, or identity root drifted".to_owned(),
        ));
    }
    Ok(())
}

fn sum_location_bytes<'a>(
    mut records: impl Iterator<Item = &'a ReplicaLocationRecord>,
) -> Result<u64, IndexError> {
    records.try_fold(0_u64, |total, record| {
        total.checked_add(record.logical_bytes).ok_or_else(|| {
            IndexError::InvalidInput("replica logical-byte total overflow".to_owned())
        })
    })
}

fn sum_shard_members<'a>(
    mut shards: impl Iterator<Item = &'a ReplicaLocationShardDescriptor>,
) -> Result<u64, IndexError> {
    shards.try_fold(0_u64, |total, shard| {
        total.checked_add(shard.member_count).ok_or_else(|| {
            IndexError::InvalidInput("replica page member count overflow".to_owned())
        })
    })
}

fn sum_shard_logical_bytes<'a>(
    mut shards: impl Iterator<Item = &'a ReplicaLocationShardDescriptor>,
) -> Result<u64, IndexError> {
    shards.try_fold(0_u64, |total, shard| {
        total.checked_add(shard.total_logical_bytes).ok_or_else(|| {
            IndexError::InvalidInput("replica page logical-byte total overflow".to_owned())
        })
    })
}
