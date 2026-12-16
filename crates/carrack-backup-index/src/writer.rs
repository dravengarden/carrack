use crate::hash::{body_sha256, canonical_bytes, canonical_digest, validate_sha256};
use crate::{
    IndexError, LOGICAL_INDEX_POLICY_SCHEMA, LOGICAL_INDEX_ROOT_SCHEMA,
    LOGICAL_INDEX_WRITER_REVISION, LOGICAL_MEMBER_SCHEMA, LOGICAL_SHARD_SCHEMA, LayoutGroup,
    LogicalIndex, LogicalIndexPolicy, LogicalIndexRequest, LogicalIndexRoot,
    LogicalIndexRootArtifact, LogicalMemberRecord, LogicalPartitionKey, LogicalShardArtifact,
    LogicalShardDescriptor, MANIFEST_LIST_PAGE_DESCRIPTOR_SCHEMA, MANIFEST_LIST_PAGE_SCHEMA,
    ManifestListPage, ManifestListPageArtifact, ManifestListPageDescriptor,
};
use carrack_backup_layout::{
    LayoutRecord, MemberDescriptor, ScalarValue, plan_incremental_segments,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read as _;

const MAX_COMPRESSED_SHARD_BYTES: u64 = 8 * 1024 * 1024;
const MAX_UNCOMPRESSED_SHARD_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MEMBERS_PER_SHARD: u32 = 65_536;
const MAX_SHARDS_PER_PAGE: u32 = 1_024;
const MAX_LAYOUT_GROUPS: usize = 4_096;
const MAX_PAGES: usize = 100_000;

#[derive(Serialize)]
struct SourceMemberIdentity<'a> {
    provider_id: &'a str,
    logical_member_id: &'a str,
    logical_path: &'a str,
    source_dataset_id: &'a str,
    physical_format: &'a str,
    provider_schema_id: &'a str,
    event_start_utc_ns: i64,
    event_end_utc_ns: i64,
    bytes: u64,
    sha256: &'a str,
    source_identity: &'a str,
}

/// Builds one complete immutable logical index, optionally reusing an exact
/// append-only predecessor byte-for-byte.
///
/// The resulting root directly references every page needed for restore. It
/// never requires replaying the predecessor chain. Existing pages and shards
/// remain immutable; only new members create new artifacts.
///
/// # Errors
///
/// Returns an error for invalid policy or identity, incomplete or overlapping
/// layout groups, predecessor deletion or reclassification, size overflow,
/// canonical encoding failure, or zstd failure.
pub fn build_logical_index(
    request: &LogicalIndexRequest,
    predecessor: Option<&LogicalIndex>,
) -> Result<LogicalIndex, IndexError> {
    validate_request(request)?;
    let policy_digest = canonical_digest(b"carrack-backup-index-policy/v1", &request.policy)?;
    let predecessor_by_id = read_predecessor(predecessor, &policy_digest)?;

    let complete_records = join_layout_groups(
        &request.layout_groups,
        &request.layout_registry,
        &predecessor_by_id,
    )?;
    let selected_layout_registry_root = request
        .layout_registry
        .selected_root(request.layout_groups.iter().map(|group| &group.plan))?;
    if predecessor_by_id
        .keys()
        .any(|member_id| !complete_records.contains_key(member_id))
    {
        return Err(IndexError::InvalidPredecessor(
            "current membership removed a predecessor member".to_owned(),
        ));
    }

    let mut records: Vec<LogicalMemberRecord> = complete_records.into_values().collect();
    records.sort_by(|left, right| left.logical_member_id.cmp(&right.logical_member_id));
    let source_membership_root = source_membership_root(&records)?;
    let logical_manifest_root = canonical_digest(b"carrack-backup-logical-manifest/v1", &records)?;
    let total_logical_bytes = sum_record_bytes(&records)?;

    let predecessor_ids: HashSet<&str> = predecessor_by_id.keys().map(String::as_str).collect();
    let new_records: Vec<LogicalMemberRecord> = records
        .iter()
        .filter(|record| !predecessor_ids.contains(record.logical_member_id.as_str()))
        .cloned()
        .collect();
    let new_shards = build_new_shards(&new_records, &request.policy, &policy_digest)?;

    let (mut pages, mut shards, reused_page_count, reused_shard_count) = match predecessor {
        Some(index) => (
            index.pages.clone(),
            index.shards.clone(),
            u64::try_from(index.pages.len()).map_err(|error| {
                IndexError::InvalidPredecessor(format!(
                    "predecessor page count conversion: {error}"
                ))
            })?,
            u64::try_from(index.shards.len()).map_err(|error| {
                IndexError::InvalidPredecessor(format!(
                    "predecessor shard count conversion: {error}"
                ))
            })?,
        ),
        None => (Vec::new(), Vec::new(), 0, 0),
    };
    let page_sequence = u32::try_from(pages.len()).map_err(|error| {
        IndexError::InvalidInput(format!("predecessor page count conversion: {error}"))
    })?;
    let new_pages = build_new_pages(
        &new_shards,
        page_sequence,
        request.policy.maximum_shards_per_page,
    )?;
    pages.extend(new_pages);
    shards.extend(new_shards);

    let page_descriptors: Vec<ManifestListPageDescriptor> = pages
        .iter()
        .map(|artifact| artifact.descriptor.clone())
        .collect();
    let manifest_list_root =
        canonical_digest(b"carrack-backup-manifest-list/v1", &page_descriptors)?;
    let root = LogicalIndexRoot {
        schema: LOGICAL_INDEX_ROOT_SCHEMA.to_owned(),
        backup_set_id: request.backup_set_id.clone(),
        predecessor_root_sha256: predecessor.map(|index| index.root_sha256.clone()),
        source_membership_root,
        layout_registry_root: selected_layout_registry_root,
        policy_digest,
        logical_manifest_root,
        manifest_list_root,
        member_count: u64::try_from(records.len()).map_err(|error| {
            IndexError::InvalidInput(format!("member count conversion: {error}"))
        })?,
        total_logical_bytes,
        shard_count: u64::try_from(shards.len()).map_err(|error| {
            IndexError::InvalidInput(format!("shard count conversion: {error}"))
        })?,
        page_count: u64::try_from(pages.len())
            .map_err(|error| IndexError::InvalidInput(format!("page count conversion: {error}")))?,
        pages: page_descriptors,
    };
    let root_body = canonical_bytes(&root)?;
    let index = LogicalIndex {
        root_sha256: body_sha256(&root_body),
        root,
        root_body,
        pages,
        shards,
        reused_page_count,
        reused_shard_count,
    };
    validate_logical_index(&index)?;
    Ok(index)
}

/// Fully validates a logical root and every directly reachable page and shard.
///
/// # Errors
///
/// Returns an error for any schema, digest, length, ordering, membership,
/// compression, count, total, or reachability mismatch.
pub fn validate_logical_index(index: &LogicalIndex) -> Result<(), IndexError> {
    validate_and_read(index).map(|_| ())
}

/// Reconstructs and fully validates a logical index from its portable bodies.
///
/// Bodies may arrive in any order. The root determines the exact page order
/// and every reachable shard; missing, duplicated, extra, non-canonical, or
/// digest-drifted bodies are rejected before an index is returned.
///
/// # Errors
///
/// Returns an error for malformed JSON, non-canonical bodies, incomplete or
/// extra reachability, digest drift, or any normal logical-index invariant.
pub fn decode_logical_index(
    root_body: Vec<u8>,
    page_bodies: Vec<Vec<u8>>,
    shard_bodies: Vec<Vec<u8>>,
) -> Result<LogicalIndex, IndexError> {
    let root: LogicalIndexRoot = decode_canonical_body("logical root", &root_body)?;
    let root_sha256 = body_sha256(&root_body);

    let mut pages_by_digest = BTreeMap::new();
    for body in page_bodies {
        let digest = body_sha256(&body);
        if pages_by_digest.insert(digest, body).is_some() {
            return Err(IndexError::CorruptArtifact(
                "portable logical index contains a duplicate page body".to_owned(),
            ));
        }
    }
    let mut pages = Vec::with_capacity(root.pages.len());
    let mut reachable_shards = Vec::new();
    let mut reachable_shard_digests = HashSet::new();
    for descriptor in &root.pages {
        let body = pages_by_digest
            .remove(&descriptor.page_sha256)
            .ok_or_else(|| {
                IndexError::CorruptArtifact(format!(
                    "portable logical page {} is missing",
                    descriptor.page_sha256
                ))
            })?;
        let page: ManifestListPage = decode_canonical_body("logical page", &body)?;
        for shard in &page.shards {
            if reachable_shard_digests.insert(shard.stored_sha256.clone()) {
                reachable_shards.push(shard.clone());
            }
        }
        pages.push(ManifestListPageArtifact {
            page,
            descriptor: descriptor.clone(),
            body,
        });
    }
    if !pages_by_digest.is_empty() {
        return Err(IndexError::CorruptArtifact(
            "portable logical index contains unreachable page bodies".to_owned(),
        ));
    }

    let mut shards_by_digest = BTreeMap::new();
    for body in shard_bodies {
        let digest = body_sha256(&body);
        if shards_by_digest.insert(digest, body).is_some() {
            return Err(IndexError::CorruptArtifact(
                "portable logical index contains a duplicate shard body".to_owned(),
            ));
        }
    }
    let mut shards = Vec::with_capacity(reachable_shards.len());
    for descriptor in reachable_shards {
        let body = shards_by_digest
            .remove(&descriptor.stored_sha256)
            .ok_or_else(|| {
                IndexError::CorruptArtifact(format!(
                    "portable logical shard {} is missing",
                    descriptor.stored_sha256
                ))
            })?;
        shards.push(LogicalShardArtifact {
            descriptor,
            stored_body: body,
        });
    }
    if !shards_by_digest.is_empty() {
        return Err(IndexError::CorruptArtifact(
            "portable logical index contains unreachable shard bodies".to_owned(),
        ));
    }
    let index = LogicalIndex {
        root,
        root_body,
        root_sha256,
        pages,
        shards,
        reused_page_count: 0,
        reused_shard_count: 0,
    };
    validate_logical_index(&index)?;
    Ok(index)
}

/// Decodes and validates one canonical logical root without fetching children.
///
/// # Errors
///
/// Returns an error for non-canonical JSON, malformed root identity, invalid
/// page ordering, or a manifest-list root mismatch.
pub fn decode_logical_index_root(body: Vec<u8>) -> Result<LogicalIndexRootArtifact, IndexError> {
    let root: LogicalIndexRoot = decode_canonical_body("logical root", &body)?;
    validate_root_value(&root)?;
    Ok(LogicalIndexRootArtifact {
        sha256: body_sha256(&body),
        root,
        body,
    })
}

/// Returns only logical pages whose provider-declared range can contain an
/// exact partition.
#[must_use]
pub fn logical_pages_for_partition(
    root: &LogicalIndexRootArtifact,
    partition: &LogicalPartitionKey,
) -> Vec<ManifestListPageDescriptor> {
    root.root
        .pages
        .iter()
        .filter(|page| partition >= &page.first_partition && partition <= &page.last_partition)
        .cloned()
        .collect()
}

/// Decodes one canonical logical page and proves direct root reachability.
///
/// # Errors
///
/// Returns an error for an unreferenced digest, non-canonical JSON, or any
/// descriptor, policy, ordering, or aggregate mismatch.
pub fn decode_logical_manifest_list_page(
    root: &LogicalIndexRootArtifact,
    body: Vec<u8>,
) -> Result<ManifestListPageArtifact, IndexError> {
    let digest = body_sha256(&body);
    let descriptor = root
        .root
        .pages
        .iter()
        .find(|descriptor| descriptor.page_sha256 == digest)
        .ok_or_else(|| {
            IndexError::CorruptArtifact(format!(
                "logical page {digest} is not referenced by the root"
            ))
        })?
        .clone();
    let page: ManifestListPage = decode_canonical_body("logical page", &body)?;
    let artifact = ManifestListPageArtifact {
        page,
        descriptor: descriptor.clone(),
        body,
    };
    validate_page(&descriptor, &artifact, &root.root.policy_digest)?;
    Ok(artifact)
}

/// Returns only logical shards whose range can contain an exact partition.
#[must_use]
pub fn logical_shards_for_partition(
    page: &ManifestListPageArtifact,
    partition: &LogicalPartitionKey,
) -> Vec<LogicalShardDescriptor> {
    page.page
        .shards
        .iter()
        .filter(|shard| partition >= &shard.first_partition && partition <= &shard.last_partition)
        .cloned()
        .collect()
}

/// Decodes one exact compressed logical shard against its trusted descriptor.
///
/// # Errors
///
/// Returns an error for digest, compression, canonical JSON Lines, policy,
/// ordering, partition, membership, or byte-total drift.
pub fn decode_logical_shard(
    descriptor: &LogicalShardDescriptor,
    policy_digest: &str,
    body: Vec<u8>,
) -> Result<Vec<LogicalMemberRecord>, IndexError> {
    read_shard(
        &LogicalShardArtifact {
            descriptor: descriptor.clone(),
            stored_body: body,
        },
        policy_digest,
    )
}

pub(crate) fn decode_canonical_body<T: for<'de> Deserialize<'de> + Serialize>(
    name: &str,
    body: &[u8],
) -> Result<T, IndexError> {
    let value: T = serde_json::from_slice(body)
        .map_err(|error| IndexError::CanonicalDecoding(error.to_string()))?;
    if canonical_bytes(&value)? != body {
        return Err(IndexError::CorruptArtifact(format!(
            "portable {name} body is not canonical compact JSON"
        )));
    }
    Ok(value)
}

/// Fully validates and returns every logical member in identity order.
///
/// This is the only supported bridge from immutable index artifacts into a
/// complete physical-plan computation. Callers must not rediscover membership
/// by walking a filesystem or listing a backup destination.
///
/// # Errors
///
/// Returns an error for any root, page, shard, membership, ordering, length,
/// digest, compression, or reachability mismatch.
pub fn read_logical_members(index: &LogicalIndex) -> Result<Vec<LogicalMemberRecord>, IndexError> {
    validate_and_read(index)
}

/// Reads only shards matching one exact semantic partition.
///
/// Page bodies are verified before their shard descriptors are trusted. Shards
/// from unrelated partitions are not decompressed, enabling bounded remote
/// selection while full validation remains available separately.
///
/// # Errors
///
/// Returns an error for root or page corruption, a missing selected shard, or
/// corruption within a selected shard.
pub fn select_exact_partition(
    index: &LogicalIndex,
    partition: &LogicalPartitionKey,
) -> Result<Vec<LogicalMemberRecord>, IndexError> {
    validate_root_shell(index)?;
    let shard_by_digest: HashMap<&str, &LogicalShardArtifact> = index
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
                        "selected shard {} is missing",
                        descriptor.stored_sha256
                    ))
                })?;
            if artifact.descriptor != *descriptor {
                return Err(IndexError::CorruptArtifact(format!(
                    "selected shard {} descriptor drifted",
                    descriptor.stored_sha256
                )));
            }
            selected.extend(
                read_shard(artifact, &index.root.policy_digest)?
                    .into_iter()
                    .filter(|record| record.partition_key() == *partition),
            );
        }
    }
    selected.sort_by(compare_record_order);
    if selected
        .windows(2)
        .any(|pair| pair[0].logical_member_id == pair[1].logical_member_id)
    {
        return Err(IndexError::CorruptArtifact(
            "selected partition contains duplicate member identity".to_owned(),
        ));
    }
    Ok(selected)
}

fn validate_request(request: &LogicalIndexRequest) -> Result<(), IndexError> {
    validate_token("backup_set_id", &request.backup_set_id)?;
    validate_policy(&request.policy)?;
    if request.layout_groups.is_empty() || request.layout_groups.len() > MAX_LAYOUT_GROUPS {
        return Err(IndexError::InvalidInput(format!(
            "layout group count must be between 1 and {MAX_LAYOUT_GROUPS}"
        )));
    }
    Ok(())
}

fn read_predecessor(
    predecessor: Option<&LogicalIndex>,
    policy_digest: &str,
) -> Result<HashMap<String, LogicalMemberRecord>, IndexError> {
    let records = if let Some(index) = predecessor {
        let records = validate_and_read(index)?;
        if index.root.policy_digest != policy_digest {
            return Err(IndexError::InvalidPredecessor(
                "sharding policy digest changed across an incremental root".to_owned(),
            ));
        }
        records
    } else {
        Vec::new()
    };
    Ok(records
        .into_iter()
        .map(|record| (record.logical_member_id.clone(), record))
        .collect())
}

pub(crate) fn validate_policy(policy: &LogicalIndexPolicy) -> Result<(), IndexError> {
    if policy.schema != LOGICAL_INDEX_POLICY_SCHEMA {
        return Err(IndexError::InvalidPolicy(format!(
            "unsupported schema {:?}",
            policy.schema
        )));
    }
    if !(256..=MAX_COMPRESSED_SHARD_BYTES).contains(&policy.maximum_compressed_shard_bytes)
        || !(256..=MAX_UNCOMPRESSED_SHARD_BYTES).contains(&policy.maximum_uncompressed_shard_bytes)
        || !(1..=MAX_MEMBERS_PER_SHARD).contains(&policy.maximum_members_per_shard)
        || !(1..=MAX_SHARDS_PER_PAGE).contains(&policy.maximum_shards_per_page)
    {
        return Err(IndexError::InvalidPolicy(
            "shard or page bounds are outside version-one limits".to_owned(),
        ));
    }
    if policy.compression.algorithm != "zstd"
        || !(1..=9).contains(&policy.compression.level)
        || policy.compression.writer_revision != LOGICAL_INDEX_WRITER_REVISION
    {
        return Err(IndexError::InvalidPolicy(
            "compression must use the pinned single-threaded zstd writer".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn validate_token(name: &str, value: &str) -> Result<(), IndexError> {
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
        return Err(IndexError::InvalidInput(format!(
            "{name} must be a bounded lowercase stable identifier"
        )));
    }
    Ok(())
}

fn join_layout_groups(
    groups: &[LayoutGroup],
    registry: &carrack_backup_layout::LayoutRegistry,
    predecessor: &HashMap<String, LogicalMemberRecord>,
) -> Result<BTreeMap<String, LogicalMemberRecord>, IndexError> {
    let mut complete = BTreeMap::new();
    for group in groups {
        registry.validate_plan(&group.plan, &group.members)?;
        validate_sha256("layout_spec_digest", &group.plan.layout_spec_digest)?;
        let members: HashMap<&str, &MemberDescriptor> = group
            .members
            .iter()
            .map(|member| (member.logical_member_id.as_str(), member))
            .collect();
        let predecessor_ids: Vec<String> = group
            .plan
            .records
            .iter()
            .filter(|record| predecessor.contains_key(&record.logical_member_id))
            .map(|record| record.logical_member_id.clone())
            .collect();
        let segments = plan_incremental_segments(&group.plan, &predecessor_ids)?;
        let segment_by_member = segment_membership(&segments.segments)?;

        for layout in &group.plan.records {
            let member = members
                .get(layout.logical_member_id.as_str())
                .ok_or_else(|| {
                    IndexError::InvalidInput(format!(
                        "layout member {:?} has no exact descriptor",
                        layout.logical_member_id
                    ))
                })?;
            let record = if let Some(existing) = predecessor.get(&layout.logical_member_id) {
                if !record_matches(existing, member, layout, &group.plan.layout_spec_digest) {
                    return Err(IndexError::InvalidPredecessor(format!(
                        "member {:?} was changed or reclassified",
                        layout.logical_member_id
                    )));
                }
                existing.clone()
            } else {
                let segment_digest = segment_by_member
                    .get(layout.logical_member_id.as_str())
                    .ok_or_else(|| {
                        IndexError::InvalidInput(format!(
                            "new member {:?} has no batch segment",
                            layout.logical_member_id
                        ))
                    })?;
                logical_record(
                    member,
                    layout,
                    &group.plan.layout_spec_digest,
                    segment_digest,
                )
            };
            if complete
                .insert(record.logical_member_id.clone(), record)
                .is_some()
            {
                return Err(IndexError::InvalidInput(format!(
                    "logical member {:?} appears in multiple layout groups",
                    layout.logical_member_id
                )));
            }
        }
    }
    Ok(complete)
}

fn segment_membership(
    segments: &[carrack_backup_layout::BatchSegment],
) -> Result<HashMap<&str, &str>, IndexError> {
    let mut membership = HashMap::new();
    for segment in segments {
        validate_sha256("batch_segment_digest", &segment.segment_digest)?;
        for member_id in &segment.ordered_member_ids {
            if membership
                .insert(member_id.as_str(), segment.segment_digest.as_str())
                .is_some()
            {
                return Err(IndexError::InvalidInput(format!(
                    "new member {member_id:?} appears in multiple batch segments"
                )));
            }
        }
    }
    Ok(membership)
}

fn logical_record(
    member: &MemberDescriptor,
    layout: &LayoutRecord,
    layout_spec_digest: &str,
    batch_segment_digest: &str,
) -> LogicalMemberRecord {
    LogicalMemberRecord {
        schema: LOGICAL_MEMBER_SCHEMA.to_owned(),
        provider_id: member.provider_id.clone(),
        logical_member_id: member.logical_member_id.clone(),
        logical_path: member.logical_path.clone(),
        source_dataset_id: member.source_dataset_id.clone(),
        physical_format: member.physical_format.clone(),
        provider_schema_id: member.provider_schema_id.clone(),
        event_start_utc_ns: member.event_start_utc_ns,
        event_end_utc_ns: member.event_end_utc_ns,
        bytes: member.bytes,
        sha256: member.sha256.clone(),
        source_identity: member.source_identity.clone(),
        layout_spec_digest: layout_spec_digest.to_owned(),
        layout_revision: layout.layout_revision.clone(),
        index_partition_tuple: layout.index_partition_tuple.clone(),
        usage_batch_tuple: layout.usage_batch_tuple.clone(),
        pack_affinity_tuple: layout.pack_affinity_tuple.clone(),
        batch_sort_tuple: layout.batch_sort_tuple.clone(),
        access_keys: layout.access_keys.clone(),
        batch_segment_digest: batch_segment_digest.to_owned(),
        standalone_hint: layout.standalone_hint,
    }
}

fn record_matches(
    existing: &LogicalMemberRecord,
    member: &MemberDescriptor,
    layout: &LayoutRecord,
    layout_spec_digest: &str,
) -> bool {
    existing.matches_layout_record(layout)
        && existing.provider_id == member.provider_id
        && existing.logical_member_id == member.logical_member_id
        && existing.logical_path == member.logical_path
        && existing.source_dataset_id == member.source_dataset_id
        && existing.physical_format == member.physical_format
        && existing.provider_schema_id == member.provider_schema_id
        && existing.event_start_utc_ns == member.event_start_utc_ns
        && existing.event_end_utc_ns == member.event_end_utc_ns
        && existing.bytes == member.bytes
        && existing.sha256 == member.sha256
        && existing.source_identity == member.source_identity
        && existing.layout_spec_digest == layout_spec_digest
}

fn source_membership_root(records: &[LogicalMemberRecord]) -> Result<String, IndexError> {
    let identities: Vec<SourceMemberIdentity<'_>> = records
        .iter()
        .map(|record| SourceMemberIdentity {
            provider_id: &record.provider_id,
            logical_member_id: &record.logical_member_id,
            logical_path: &record.logical_path,
            source_dataset_id: &record.source_dataset_id,
            physical_format: &record.physical_format,
            provider_schema_id: &record.provider_schema_id,
            event_start_utc_ns: record.event_start_utc_ns,
            event_end_utc_ns: record.event_end_utc_ns,
            bytes: record.bytes,
            sha256: &record.sha256,
            source_identity: &record.source_identity,
        })
        .collect();
    canonical_digest(b"carrack-backup-source-membership/v1", &identities)
}

fn build_new_shards(
    records: &[LogicalMemberRecord],
    policy: &LogicalIndexPolicy,
    policy_digest: &str,
) -> Result<Vec<LogicalShardArtifact>, IndexError> {
    let mut ordered = records.to_vec();
    ordered.sort_by(compare_record_order);
    shard_records(&ordered, policy, policy_digest)
}

fn shard_records(
    records: &[LogicalMemberRecord],
    policy: &LogicalIndexPolicy,
    policy_digest: &str,
) -> Result<Vec<LogicalShardArtifact>, IndexError> {
    let maximum_members = usize::try_from(policy.maximum_members_per_shard).map_err(|error| {
        IndexError::InvalidPolicy(format!("maximum member conversion: {error}"))
    })?;
    let maximum_uncompressed =
        usize::try_from(policy.maximum_uncompressed_shard_bytes).map_err(|error| {
            IndexError::InvalidPolicy(format!("maximum uncompressed conversion: {error}"))
        })?;
    let maximum_compressed =
        usize::try_from(policy.maximum_compressed_shard_bytes).map_err(|error| {
            IndexError::InvalidPolicy(format!("maximum compressed conversion: {error}"))
        })?;

    let mut result = Vec::new();
    let mut start = 0;
    while start < records.len() {
        let mut body = Vec::new();
        let mut end = start;
        while end < records.len() && end - start < maximum_members {
            let mut line = canonical_bytes(&records[end])?;
            line.push(b'\n');
            let candidate_length = body.len().checked_add(line.len()).ok_or_else(|| {
                IndexError::InvalidInput("logical shard byte length overflow".to_owned())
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
                "member {:?} cannot fit one bounded logical shard",
                records[start].logical_member_id
            )));
        }
        result.push(create_shard(
            &records[start..end],
            &body,
            policy,
            policy_digest,
        )?);
        start = end;
    }
    Ok(result)
}

fn create_shard(
    records: &[LogicalMemberRecord],
    uncompressed: &[u8],
    policy: &LogicalIndexPolicy,
    policy_digest: &str,
) -> Result<LogicalShardArtifact, IndexError> {
    let stored_body = zstd::stream::encode_all(uncompressed, policy.compression.level)
        .map_err(|error| IndexError::Compression(error.to_string()))?;
    let stored_bytes = u64::try_from(stored_body.len()).map_err(|error| {
        IndexError::InvalidInput(format!("stored shard length conversion: {error}"))
    })?;
    if stored_bytes > policy.maximum_compressed_shard_bytes {
        return Err(IndexError::InvalidPolicy(
            "zstd output exceeded its preflight compression bound".to_owned(),
        ));
    }
    let first = &records[0];
    let last = records.last().expect("non-empty shard checked by caller");
    let descriptor = LogicalShardDescriptor {
        schema: LOGICAL_SHARD_SCHEMA.to_owned(),
        stored_sha256: body_sha256(&stored_body),
        uncompressed_sha256: body_sha256(uncompressed),
        policy_digest: policy_digest.to_owned(),
        compression: policy.compression.clone(),
        first_partition: first.partition_key(),
        last_partition: last.partition_key(),
        first_sort_tuple: first.batch_sort_tuple.clone(),
        last_sort_tuple: last.batch_sort_tuple.clone(),
        first_member_id: first.logical_member_id.clone(),
        last_member_id: last.logical_member_id.clone(),
        member_count: u64::try_from(records.len()).map_err(|error| {
            IndexError::InvalidInput(format!("shard member count conversion: {error}"))
        })?,
        total_logical_bytes: sum_record_bytes(records)?,
        uncompressed_bytes: u64::try_from(uncompressed.len()).map_err(|error| {
            IndexError::InvalidInput(format!("uncompressed length conversion: {error}"))
        })?,
        stored_bytes,
    };
    Ok(LogicalShardArtifact {
        descriptor,
        stored_body,
    })
}

fn build_new_pages(
    shards: &[LogicalShardArtifact],
    first_sequence: u32,
    maximum_shards_per_page: u32,
) -> Result<Vec<ManifestListPageArtifact>, IndexError> {
    let maximum = usize::try_from(maximum_shards_per_page).map_err(|error| {
        IndexError::InvalidPolicy(format!("maximum page shards conversion: {error}"))
    })?;
    let mut pages = Vec::new();
    let mut start = 0_usize;
    while start < shards.len() {
        let offset = u32::try_from(pages.len())
            .map_err(|error| IndexError::InvalidInput(format!("page offset: {error}")))?;
        let sequence = first_sequence.checked_add(offset).ok_or_else(|| {
            IndexError::InvalidInput("manifest-list page sequence overflow".to_owned())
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
                "one logical shard descriptor cannot fit the bounded manifest-list page".to_owned(),
            ));
        };
        pages.push(page);
        start = end;
    }
    Ok(pages)
}

fn create_page(
    sequence: u32,
    shards: &[LogicalShardArtifact],
) -> Result<ManifestListPageArtifact, IndexError> {
    let page = ManifestListPage {
        schema: MANIFEST_LIST_PAGE_SCHEMA.to_owned(),
        sequence,
        shards: shards
            .iter()
            .map(|artifact| artifact.descriptor.clone())
            .collect(),
    };
    let body = canonical_bytes(&page)?;
    let descriptor = page_descriptor(&page, &body)?;
    Ok(ManifestListPageArtifact {
        page,
        descriptor,
        body,
    })
}

fn page_descriptor(
    page: &ManifestListPage,
    body: &[u8],
) -> Result<ManifestListPageDescriptor, IndexError> {
    let first = page.shards.first().ok_or_else(|| {
        IndexError::InvalidInput("manifest-list page must not be empty".to_owned())
    })?;
    let last = page.shards.last().expect("non-empty page checked above");
    let member_count = page.shards.iter().try_fold(0_u64, |total, shard| {
        total
            .checked_add(shard.member_count)
            .ok_or_else(|| IndexError::InvalidInput("page member count overflow".to_owned()))
    })?;
    let total_logical_bytes = page.shards.iter().try_fold(0_u64, |total, shard| {
        total
            .checked_add(shard.total_logical_bytes)
            .ok_or_else(|| IndexError::InvalidInput("page logical byte total overflow".to_owned()))
    })?;
    Ok(ManifestListPageDescriptor {
        schema: MANIFEST_LIST_PAGE_DESCRIPTOR_SCHEMA.to_owned(),
        sequence: page.sequence,
        page_sha256: body_sha256(body),
        page_bytes: u64::try_from(body.len()).map_err(|error| {
            IndexError::InvalidInput(format!("page length conversion: {error}"))
        })?,
        shard_count: u64::try_from(page.shards.len()).map_err(|error| {
            IndexError::InvalidInput(format!("page shard count conversion: {error}"))
        })?,
        member_count,
        total_logical_bytes,
        first_partition: first.first_partition.clone(),
        last_partition: last.last_partition.clone(),
    })
}

pub(crate) fn validate_and_read(
    index: &LogicalIndex,
) -> Result<Vec<LogicalMemberRecord>, IndexError> {
    validate_root_shell(index)?;
    let mut records = Vec::new();
    let mut expected_shards = Vec::new();
    for (root_descriptor, page_artifact) in index.root.pages.iter().zip(&index.pages) {
        validate_page(root_descriptor, page_artifact, &index.root.policy_digest)?;
        expected_shards.extend(page_artifact.page.shards.iter());
    }
    if expected_shards.len() != index.shards.len() {
        return Err(IndexError::CorruptArtifact(
            "reachable shard count does not match supplied artifacts".to_owned(),
        ));
    }
    let mut observed_shards = HashSet::new();
    for (descriptor, artifact) in expected_shards.into_iter().zip(&index.shards) {
        if artifact.descriptor != *descriptor {
            return Err(IndexError::CorruptArtifact(format!(
                "shard descriptor {} does not match its page",
                descriptor.stored_sha256
            )));
        }
        if !observed_shards.insert(descriptor.stored_sha256.as_str()) {
            return Err(IndexError::CorruptArtifact(format!(
                "shard {} is referenced more than once",
                descriptor.stored_sha256
            )));
        }
        records.extend(read_shard(artifact, &index.root.policy_digest)?);
    }
    validate_complete_records(index, &mut records)?;
    Ok(records)
}

fn validate_root_shell(index: &LogicalIndex) -> Result<(), IndexError> {
    validate_root_value(&index.root)?;
    validate_sha256("root_sha256", &index.root_sha256)?;
    let expected_body = canonical_bytes(&index.root)?;
    if expected_body != index.root_body || body_sha256(&index.root_body) != index.root_sha256 {
        return Err(IndexError::CorruptArtifact(
            "logical root body or digest does not match parsed root".to_owned(),
        ));
    }
    if index.root.pages.len() != index.pages.len() {
        return Err(IndexError::CorruptArtifact(
            "logical root page count does not match supplied pages".to_owned(),
        ));
    }
    if index.reused_page_count > index.root.page_count
        || index.reused_shard_count > index.root.shard_count
    {
        return Err(IndexError::CorruptArtifact(
            "operational reuse counts exceed reachable artifacts".to_owned(),
        ));
    }
    Ok(())
}

fn validate_root_value(root: &LogicalIndexRoot) -> Result<(), IndexError> {
    if root.schema != LOGICAL_INDEX_ROOT_SCHEMA {
        return Err(IndexError::CorruptArtifact(format!(
            "unsupported root schema {:?}",
            root.schema
        )));
    }
    validate_token("backup_set_id", &root.backup_set_id)?;
    for (name, digest) in [
        (
            "source_membership_root",
            root.source_membership_root.as_str(),
        ),
        ("layout_registry_root", root.layout_registry_root.as_str()),
        ("policy_digest", root.policy_digest.as_str()),
        ("logical_manifest_root", root.logical_manifest_root.as_str()),
        ("manifest_list_root", root.manifest_list_root.as_str()),
    ] {
        validate_sha256(name, digest)?;
    }
    if let Some(predecessor) = &root.predecessor_root_sha256 {
        validate_sha256("predecessor_root_sha256", predecessor)?;
    }
    if root.pages.is_empty()
        || root.page_count
            != u64::try_from(root.pages.len()).map_err(|error| {
                IndexError::CorruptArtifact(format!("page count conversion: {error}"))
            })?
        || root.pages.len() > MAX_PAGES
    {
        return Err(IndexError::CorruptArtifact(
            "logical root page count is inconsistent or excessive".to_owned(),
        ));
    }
    validate_root_page_descriptors(root)?;
    let manifest_list_root = canonical_digest(b"carrack-backup-manifest-list/v1", &root.pages)?;
    if manifest_list_root != root.manifest_list_root {
        return Err(IndexError::CorruptArtifact(
            "manifest-list root does not match page descriptors".to_owned(),
        ));
    }
    Ok(())
}

fn validate_root_page_descriptors(root: &LogicalIndexRoot) -> Result<(), IndexError> {
    let maximum_page_bytes =
        u64::try_from(crate::MAX_MANIFEST_LIST_PAGE_BYTES).map_err(|error| {
            IndexError::CorruptArtifact(format!("maximum page length conversion: {error}"))
        })?;
    let mut descriptor_shard_count = 0_u64;
    let mut descriptor_member_count = 0_u64;
    let mut descriptor_logical_bytes = 0_u64;
    for (sequence, descriptor) in root.pages.iter().enumerate() {
        if descriptor.sequence
            != u32::try_from(sequence).map_err(|error| {
                IndexError::CorruptArtifact(format!("page sequence conversion: {error}"))
            })?
        {
            return Err(IndexError::CorruptArtifact(
                "manifest-list page sequences are not contiguous".to_owned(),
            ));
        }
        validate_sha256("manifest-list page sha256", &descriptor.page_sha256)?;
        let maximum_page_members = descriptor
            .shard_count
            .checked_mul(u64::from(MAX_MEMBERS_PER_SHARD))
            .ok_or_else(|| {
                IndexError::CorruptArtifact(
                    "manifest-list page member capacity overflowed".to_owned(),
                )
            })?;
        if descriptor.schema != MANIFEST_LIST_PAGE_DESCRIPTOR_SCHEMA
            || !(1..=maximum_page_bytes).contains(&descriptor.page_bytes)
            || !(1..=u64::from(MAX_SHARDS_PER_PAGE)).contains(&descriptor.shard_count)
            || descriptor.member_count == 0
            || descriptor.member_count > maximum_page_members
            || descriptor.first_partition > descriptor.last_partition
        {
            return Err(IndexError::CorruptArtifact(format!(
                "manifest-list page descriptor {} violates its bounded contract",
                descriptor.sequence
            )));
        }
        descriptor_shard_count = descriptor_shard_count
            .checked_add(descriptor.shard_count)
            .ok_or_else(|| {
                IndexError::CorruptArtifact("logical root shard count overflowed".to_owned())
            })?;
        descriptor_member_count = descriptor_member_count
            .checked_add(descriptor.member_count)
            .ok_or_else(|| {
                IndexError::CorruptArtifact("logical root member count overflowed".to_owned())
            })?;
        descriptor_logical_bytes = descriptor_logical_bytes
            .checked_add(descriptor.total_logical_bytes)
            .ok_or_else(|| {
                IndexError::CorruptArtifact("logical root byte total overflowed".to_owned())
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
            "logical root page ranges, counts, or totals are inconsistent".to_owned(),
        ));
    }
    Ok(())
}

fn validate_page(
    root_descriptor: &ManifestListPageDescriptor,
    artifact: &ManifestListPageArtifact,
    policy_digest: &str,
) -> Result<(), IndexError> {
    if root_descriptor.schema != MANIFEST_LIST_PAGE_DESCRIPTOR_SCHEMA
        || artifact.page.schema != MANIFEST_LIST_PAGE_SCHEMA
        || artifact.descriptor != *root_descriptor
        || artifact.page.sequence != root_descriptor.sequence
    {
        return Err(IndexError::CorruptArtifact(format!(
            "manifest-list page {} schema, sequence, or descriptor drifted",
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
            "manifest-list page {} body does not match its descriptor",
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
            "manifest-list page {} has unordered partitions or policy drift",
            root_descriptor.sequence
        )));
    }
    Ok(())
}

fn compare_shard_descriptor(
    left: &LogicalShardDescriptor,
    right: &LogicalShardDescriptor,
) -> std::cmp::Ordering {
    left.first_partition
        .cmp(&right.first_partition)
        .then_with(|| left.first_sort_tuple.cmp(&right.first_sort_tuple))
        .then_with(|| left.first_member_id.cmp(&right.first_member_id))
}

pub(crate) fn read_shard(
    artifact: &LogicalShardArtifact,
    policy_digest: &str,
) -> Result<Vec<LogicalMemberRecord>, IndexError> {
    let descriptor = &artifact.descriptor;
    if descriptor.schema != LOGICAL_SHARD_SCHEMA
        || descriptor.policy_digest != policy_digest
        || descriptor.compression.algorithm != "zstd"
        || !(1..=9).contains(&descriptor.compression.level)
        || descriptor.compression.writer_revision != LOGICAL_INDEX_WRITER_REVISION
    {
        return Err(IndexError::CorruptArtifact(format!(
            "shard {} contract identity drifted",
            descriptor.stored_sha256
        )));
    }
    for (name, digest) in [
        ("stored_sha256", descriptor.stored_sha256.as_str()),
        (
            "uncompressed_sha256",
            descriptor.uncompressed_sha256.as_str(),
        ),
    ] {
        validate_sha256(name, digest)?;
    }
    if descriptor.stored_bytes > MAX_COMPRESSED_SHARD_BYTES
        || descriptor.uncompressed_bytes > MAX_UNCOMPRESSED_SHARD_BYTES
        || descriptor.member_count == 0
        || descriptor.member_count > u64::from(MAX_MEMBERS_PER_SHARD)
        || descriptor.stored_bytes
            != u64::try_from(artifact.stored_body.len()).map_err(|error| {
                IndexError::CorruptArtifact(format!("stored shard length conversion: {error}"))
            })?
        || body_sha256(&artifact.stored_body) != descriptor.stored_sha256
    {
        return Err(IndexError::CorruptArtifact(format!(
            "stored shard {} length or digest mismatch",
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
        IndexError::CorruptArtifact(format!("uncompressed length conversion: {error}"))
    })? > MAX_UNCOMPRESSED_SHARD_BYTES
    {
        return Err(IndexError::CorruptArtifact(format!(
            "uncompressed shard {} exceeds the hard memory bound",
            descriptor.stored_sha256
        )));
    }
    if descriptor.uncompressed_bytes
        != u64::try_from(uncompressed.len()).map_err(|error| {
            IndexError::CorruptArtifact(format!("uncompressed length conversion: {error}"))
        })?
        || body_sha256(&uncompressed) != descriptor.uncompressed_sha256
        || uncompressed.last() != Some(&b'\n')
    {
        return Err(IndexError::CorruptArtifact(format!(
            "uncompressed shard {} length, digest, or terminator mismatch",
            descriptor.stored_sha256
        )));
    }
    let mut records = Vec::new();
    for line in uncompressed.split(|byte| *byte == b'\n') {
        if line.is_empty() {
            continue;
        }
        let record: LogicalMemberRecord = serde_json::from_slice(line)
            .map_err(|error| IndexError::CanonicalDecoding(error.to_string()))?;
        validate_record(&record)?;
        records.push(record);
    }
    validate_shard_records(descriptor, &records)?;
    Ok(records)
}

fn validate_record(record: &LogicalMemberRecord) -> Result<(), IndexError> {
    if record.schema != LOGICAL_MEMBER_SCHEMA
        || record.logical_member_id.is_empty()
        || record.logical_member_id.len() > 192
        || record.logical_path.is_empty()
        || record.logical_path.starts_with('/')
        || record.logical_path.contains('\\')
        || record
            .logical_path
            .split('/')
            .any(|component| component.is_empty() || matches!(component, "." | ".."))
        || record.event_start_utc_ns >= record.event_end_utc_ns
        || record.index_partition_tuple.is_empty()
        || record.usage_batch_tuple.is_empty()
        || record.pack_affinity_tuple.is_empty()
        || record.access_keys.is_empty()
        || record.batch_sort_tuple.last()
            != Some(&ScalarValue::Utf8(record.logical_member_id.clone()))
    {
        return Err(IndexError::CorruptArtifact(format!(
            "logical member {:?} violates the closed record contract",
            record.logical_member_id
        )));
    }
    let mut access_names = HashSet::new();
    if record.access_keys.iter().any(|key| {
        key.name.is_empty()
            || key.exact_match_tuple.is_empty()
            || !access_names.insert(key.name.as_str())
    }) {
        return Err(IndexError::CorruptArtifact(format!(
            "logical member {:?} has malformed access keys",
            record.logical_member_id
        )));
    }
    for (name, digest) in [
        ("member sha256", record.sha256.as_str()),
        ("layout spec digest", record.layout_spec_digest.as_str()),
        ("batch segment digest", record.batch_segment_digest.as_str()),
    ] {
        validate_sha256(name, digest)?;
    }
    Ok(())
}

fn validate_shard_records(
    descriptor: &LogicalShardDescriptor,
    records: &[LogicalMemberRecord],
) -> Result<(), IndexError> {
    let first = records.first().ok_or_else(|| {
        IndexError::CorruptArtifact(format!(
            "shard {} contains no records",
            descriptor.stored_sha256
        ))
    })?;
    let last = records.last().expect("non-empty records checked above");
    if records
        .windows(2)
        .any(|pair| compare_record_order(&pair[0], &pair[1]) != std::cmp::Ordering::Less)
        || descriptor.first_partition != first.partition_key()
        || descriptor.last_partition != last.partition_key()
        || descriptor.first_partition > descriptor.last_partition
        || descriptor.first_sort_tuple != first.batch_sort_tuple
        || descriptor.last_sort_tuple != last.batch_sort_tuple
        || descriptor.first_member_id != first.logical_member_id
        || descriptor.last_member_id != last.logical_member_id
        || descriptor.member_count
            != u64::try_from(records.len()).map_err(|error| {
                IndexError::CorruptArtifact(format!("shard member count conversion: {error}"))
            })?
        || descriptor.total_logical_bytes != sum_record_bytes(records)?
    {
        return Err(IndexError::CorruptArtifact(format!(
            "shard {} record ordering, partition, bounds, or totals drifted",
            descriptor.stored_sha256
        )));
    }
    Ok(())
}

fn validate_complete_records(
    index: &LogicalIndex,
    records: &mut [LogicalMemberRecord],
) -> Result<(), IndexError> {
    records.sort_by(|left, right| left.logical_member_id.cmp(&right.logical_member_id));
    if records
        .windows(2)
        .any(|pair| pair[0].logical_member_id == pair[1].logical_member_id)
        || index.root.member_count
            != u64::try_from(records.len()).map_err(|error| {
                IndexError::CorruptArtifact(format!("complete member count conversion: {error}"))
            })?
        || index.root.total_logical_bytes != sum_record_bytes(records)?
        || index.root.shard_count
            != u64::try_from(index.shards.len()).map_err(|error| {
                IndexError::CorruptArtifact(format!("complete shard count conversion: {error}"))
            })?
    {
        return Err(IndexError::CorruptArtifact(
            "complete logical membership counts, totals, or identities drifted".to_owned(),
        ));
    }
    if source_membership_root(records)? != index.root.source_membership_root
        || canonical_digest(b"carrack-backup-logical-manifest/v1", records)?
            != index.root.logical_manifest_root
    {
        return Err(IndexError::CorruptArtifact(
            "complete source membership or logical manifest root drifted".to_owned(),
        ));
    }
    Ok(())
}

fn compare_record_order(
    left: &LogicalMemberRecord,
    right: &LogicalMemberRecord,
) -> std::cmp::Ordering {
    left.partition_key()
        .cmp(&right.partition_key())
        .then_with(|| left.batch_sort_tuple.cmp(&right.batch_sort_tuple))
        .then_with(|| left.logical_member_id.cmp(&right.logical_member_id))
}

fn sum_record_bytes(records: &[LogicalMemberRecord]) -> Result<u64, IndexError> {
    records.iter().try_fold(0_u64, |total, record| {
        total.checked_add(record.bytes).ok_or_else(|| {
            IndexError::InvalidInput("logical member byte total overflow".to_owned())
        })
    })
}
