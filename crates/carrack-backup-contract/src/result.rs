use crate::hash::{body_sha256, canonical_bytes, canonical_digest};
use crate::model::{invalid, validate_identifier, validate_sha256};
use crate::{
    CONTENT_RECEIPT_PAGE_DESCRIPTOR_SCHEMA, CONTENT_RECEIPT_PAGE_SCHEMA, ContentObjectKind,
    ContractError, ObjectVerificationLevel, REPLICA_INDEX_RECEIPT_PAGE_DESCRIPTOR_SCHEMA,
    REPLICA_INDEX_RECEIPT_PAGE_SCHEMA, REPLICA_INDEX_ROOT_SHELL_SCHEMA,
    REPLICA_PUBLISH_RESULT_SCHEMA, ReplicaContentPlan, ReplicaContentPlanArtifact,
};
use carrack_backup_index::{
    ContentObjectRef, LOGICAL_INDEX_WRITER_REVISION, MAX_MANIFEST_LIST_PAGE_BYTES,
    REPLICA_INDEX_ROOT_SCHEMA, REPLICA_LOCATION_SHARD_SCHEMA,
    REPLICA_MANIFEST_LIST_PAGE_DESCRIPTOR_SCHEMA, REPLICA_MANIFEST_LIST_PAGE_SCHEMA,
    ReplicaIndexRoot, ReplicaManifestListPage, summarize_replica_content_objects,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const MAX_CONTENT_RECEIPTS_PER_PAGE: usize = 64;
const MAX_CONTENT_RECEIPT_PAGE_BYTES: usize = 48 * 1024;
const MAX_REPLICA_PUBLISH_RESULT_BYTES: usize = 4 * 1024;
const MAX_REPLICA_INDEX_RECEIPTS_PER_PAGE: usize = 32;
const MAX_REPLICA_INDEX_RECEIPT_PAGE_BYTES: usize = 48 * 1024;
const MAX_REPLICA_SHARDS_PER_PAGE: usize = 1_024;
const MAX_REPLICA_SHARD_STORED_BYTES: u64 = 8 * 1024 * 1024;
const MAX_REPLICA_SHARD_UNCOMPRESSED_BYTES: u64 = 64 * 1024 * 1024;
const MAX_REPLICA_SHARD_MEMBERS: u64 = 65_536;

/// Verification evidence for one exact complete remote object.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ObjectVerificationReceipt {
    /// Exact verification level executed by Hawk.
    pub level: ObjectVerificationLevel,
    /// Total remote bytes independently read.
    pub verified_bytes: u64,
    /// Number of bounded provider reads contributing to the evidence root.
    pub sample_count: u64,
    /// Complete readback digest when every object byte was read.
    pub full_readback_sha256: Option<String>,
    /// Domain-separated root over the ordered bounded read observations.
    pub evidence_root: String,
}

/// Provider-normalized identity and transfer evidence for one planned object.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PublishedContentObjectReceipt {
    /// Contiguous sequence in the accepted replica content plan.
    pub object_sequence: u64,
    /// Stable provider-native object identity.
    pub remote_object_id: String,
    /// Stable provider version or content identity.
    pub provider_version: String,
    /// Adapter-normalized digest over the complete provider identity evidence.
    pub remote_identity_digest: String,
    /// Exact complete remote object bytes.
    pub object_bytes: u64,
    /// Multipart target size, absent only when an exact existing object was adopted.
    pub part_size_bytes: Option<u64>,
    /// Number of uploaded parts; zero only for exact adoption.
    pub parts_uploaded: u64,
    /// Root over ordered part receipts, absent only for exact adoption.
    pub ordered_part_receipts_digest: Option<String>,
    /// Independent remote verification evidence.
    pub verification: ObjectVerificationReceipt,
}

/// One bounded, independently admitted page of ordered content receipts.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ContentReceiptPage {
    /// Receipt page schema identity.
    pub schema: String,
    /// Exact accepted content-plan digest.
    pub contract_digest: String,
    /// Zero-based page sequence in this attempt.
    pub page_sequence: u32,
    /// First content-plan object sequence covered by this page.
    pub first_object_sequence: u64,
    /// Non-empty contiguous ordered receipts.
    pub receipts: Vec<PublishedContentObjectReceipt>,
}

/// Small immutable descriptor used to summarize admitted receipt pages.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ContentReceiptPageDescriptor {
    /// Descriptor schema identity.
    pub schema: String,
    /// Page sequence copied from its body.
    pub page_sequence: u32,
    /// First covered content-plan object sequence.
    pub first_object_sequence: u64,
    /// Last covered content-plan object sequence, inclusive.
    pub last_object_sequence: u64,
    /// Exact number of receipts in the page.
    pub receipt_count: u64,
    /// SHA-256 of exact canonical page bytes.
    pub page_sha256: String,
    /// Exact canonical page bytes.
    pub page_bytes: u64,
}

/// Canonical bounded content-receipt page and descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentReceiptPageArtifact {
    /// Parsed page body.
    pub page: ContentReceiptPage,
    /// Immutable page descriptor.
    pub descriptor: ContentReceiptPageDescriptor,
    /// Exact canonical compact JSON bytes.
    pub body: Vec<u8>,
}

/// Root and totals over all ordered receipt-page descriptors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentReceiptManifestSummary {
    /// Domain-separated root over every page descriptor.
    pub root: String,
    /// Exact number of bounded pages.
    pub page_count: u64,
    /// Exact number of covered content-plan objects.
    pub receipt_count: u64,
}

/// One bounded, independently admitted page of replica-index receipts.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReplicaIndexReceiptPage {
    /// Receipt-page schema identity.
    pub schema: String,
    /// Exact accepted content-plan digest.
    pub contract_digest: String,
    /// Zero-based page sequence.
    pub page_sequence: u32,
    /// Strictly ordered non-empty index-object receipts.
    pub receipts: Vec<PublishedReplicaIndexObjectReceipt>,
}

/// Small immutable descriptor for one replica-index receipt page.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReplicaIndexReceiptPageDescriptor {
    /// Descriptor schema identity.
    pub schema: String,
    /// Page sequence copied from its body.
    pub page_sequence: u32,
    /// Exact number of receipts.
    pub receipt_count: u64,
    /// First receipt kind in canonical order.
    pub first_kind: ReplicaIndexObjectKind,
    /// First receipt plan identity.
    pub first_plan_identity: String,
    /// Last receipt kind in canonical order.
    pub last_kind: ReplicaIndexObjectKind,
    /// Last receipt plan identity.
    pub last_plan_identity: String,
    /// SHA-256 of exact canonical page bytes.
    pub page_sha256: String,
    /// Exact canonical page bytes.
    pub page_bytes: u64,
}

/// Canonical bounded replica-index receipt page and descriptor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplicaIndexReceiptPageArtifact {
    /// Parsed page body.
    pub page: ReplicaIndexReceiptPage,
    /// Immutable page descriptor.
    pub descriptor: ReplicaIndexReceiptPageDescriptor,
    /// Exact canonical compact JSON bytes.
    pub body: Vec<u8>,
}

/// Root and totals over all replica-index receipt-page descriptors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplicaIndexReceiptManifestSummary {
    /// Domain-separated root over every page descriptor.
    pub root: String,
    /// Exact number of bounded pages.
    pub page_count: u64,
    /// Exact number of covered index objects.
    pub receipt_count: u64,
}

/// Constant-size replica-root fields submitted separately from its unbounded
/// ordered page-descriptor list.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReplicaIndexRootShell {
    /// Root-shell schema identity.
    pub schema: String,
    /// Stable replica lineage identity.
    pub replica_id: String,
    /// Exact predecessor replica root, absent for the initial generation.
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
}

/// Role of one post-upload portable replica-index object.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ReplicaIndexObjectKind {
    /// Compressed logical-member location records.
    LocationManifest,
    /// Bounded page listing location manifests.
    LocationList,
    /// Complete replica-index root.
    ReplicaRoot,
}

/// Verified remote receipt for one deterministic replica-index artifact.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PublishedReplicaIndexObjectReceipt {
    /// Closed portable index object role.
    pub kind: ReplicaIndexObjectKind,
    /// Role-specific deterministic identity.
    pub plan_identity: String,
    /// SHA-256 of the exact complete stored bytes.
    pub stored_sha256: String,
    /// Exact complete stored bytes.
    pub stored_bytes: u64,
    /// Stable provider-native object identity.
    pub remote_object_id: String,
    /// Stable provider version or content identity.
    pub provider_version: String,
    /// Adapter-normalized digest over the complete provider identity evidence.
    pub remote_identity_digest: String,
    /// Multipart target size, absent only when an exact existing object was adopted.
    pub part_size_bytes: Option<u64>,
    /// Number of uploaded parts; zero only for exact adoption.
    pub parts_uploaded: u64,
    /// Root over ordered part receipts, absent only for exact adoption.
    pub ordered_part_receipts_digest: Option<String>,
    /// Independent remote verification evidence.
    pub verification: ObjectVerificationReceipt,
}

impl PublishedReplicaIndexObjectReceipt {
    /// Derives the only permitted destination-relative key for this artifact.
    #[must_use]
    pub fn remote_key(&self, destination_id: &str, backup_set_id: &str) -> String {
        replica_index_remote_key(
            self.kind,
            &self.stored_sha256,
            destination_id,
            backup_set_id,
        )
    }
}

/// Derives the only permitted destination-relative key for a replica artifact.
#[must_use]
pub fn replica_index_remote_key(
    kind: ReplicaIndexObjectKind,
    stored_sha256: &str,
    destination_id: &str,
    backup_set_id: &str,
) -> String {
    let suffix = match kind {
        ReplicaIndexObjectKind::LocationManifest => {
            format!("indexes/replica/manifests/{stored_sha256}.jsonl.zst")
        }
        ReplicaIndexObjectKind::LocationList => {
            format!("indexes/replica/lists/{stored_sha256}.json")
        }
        ReplicaIndexObjectKind::ReplicaRoot => {
            format!("backup-sets/{backup_set_id}/replica-root-{stored_sha256}.json")
        }
    };
    format!("Carrack/destinations/{destination_id}/{suffix}")
}

/// Bounded terminal summary for one accepted production publish plan.
///
/// Individual receipts are admitted in bounded pages before this result. The
/// result binds their descriptor root so it stays far below the executor task
/// result limit even for the maximum 100,000-object content plan.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReplicaPublishResult {
    /// Production result schema identity.
    pub schema: String,
    /// SHA-256 of the exact accepted canonical replica content plan.
    pub contract_digest: String,
    /// Root over all ordered bounded content-receipt page descriptors.
    pub content_receipt_manifest_root: String,
    /// Exact admitted content-receipt page count.
    pub content_receipt_page_count: u64,
    /// Exact admitted content receipt count.
    pub content_receipt_count: u64,
    /// SHA-256 of the separately admitted exact canonical replica-root body.
    pub replica_index_root_sha256: String,
    /// Root over every exact post-upload replica-index object receipt.
    pub replica_index_receipt_manifest_root: String,
    /// Exact number of post-upload replica-index object receipts.
    pub replica_index_receipt_count: u64,
}

/// Canonical bounded production result body and its receipt identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplicaPublishResultArtifact {
    /// Parsed and validated bounded production result.
    pub result: ReplicaPublishResult,
    /// Exact canonical compact JSON body.
    pub body: Vec<u8>,
    /// SHA-256 receipt identity of the complete result body.
    pub sha256: String,
}

/// Bounded result plus the receipt pages that must be admitted before it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplicaPublishCompilation {
    /// Terminal bounded task result.
    pub result: ReplicaPublishResultArtifact,
    /// Ordered independently admissible content-receipt pages.
    pub content_receipt_pages: Vec<ContentReceiptPageArtifact>,
    /// Ordered independently admissible replica-index receipt pages.
    pub replica_index_receipt_pages: Vec<ReplicaIndexReceiptPageArtifact>,
}

/// Roots and totals independently recomputed for staged replica-index evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplicaIndexPublicationSummary {
    /// SHA-256 of the exact canonical replica-root body.
    pub root_sha256: String,
    /// Root over all canonical ordered replica-index object receipts.
    pub receipt_manifest_root: String,
    /// Exact number of reachable replica-index object receipts.
    pub receipt_count: u64,
}

/// Returns the exact destination-kind token written into a replica index.
#[must_use]
pub fn replica_destination_kind(plan: &ReplicaContentPlan) -> String {
    format!(
        "{}:{}",
        plan.destination.adapter_kind, plan.destination.adapter_version
    )
}

/// Builds one bounded canonical content-receipt page.
///
/// # Errors
///
/// Returns an error when the page is empty, too large, non-contiguous, or any
/// receipt disagrees with its exact content-plan object.
pub fn compile_content_receipt_page(
    plan: &ReplicaContentPlanArtifact,
    page_sequence: u32,
    receipts: Vec<PublishedContentObjectReceipt>,
) -> Result<ContentReceiptPageArtifact, ContractError> {
    let first_object_sequence = receipts
        .first()
        .ok_or_else(|| ContractError::Invalid("content receipt page is empty".to_owned()))?
        .object_sequence;
    let page = ContentReceiptPage {
        schema: CONTENT_RECEIPT_PAGE_SCHEMA.to_owned(),
        contract_digest: plan.sha256.clone(),
        page_sequence,
        first_object_sequence,
        receipts,
    };
    validate_content_receipt_page(plan, &page)
}

/// Validates one independently submitted canonical content-receipt page.
///
/// # Errors
///
/// Returns an error when the page is not bound to the plan, is oversized, or
/// contains a gap, reorder, or receipt that disagrees with the plan.
pub fn validate_content_receipt_page(
    plan: &ReplicaContentPlanArtifact,
    page: &ContentReceiptPage,
) -> Result<ContentReceiptPageArtifact, ContractError> {
    plan.plan.validate()?;
    if page.schema != CONTENT_RECEIPT_PAGE_SCHEMA
        || page.contract_digest != plan.sha256
        || page.receipts.is_empty()
        || page.receipts.len() > MAX_CONTENT_RECEIPTS_PER_PAGE
        || page.receipts[0].object_sequence != page.first_object_sequence
    {
        return invalid("content receipt page identity or receipt-count bound is invalid");
    }
    validate_content_receipt_slice(&plan.plan, page.first_object_sequence, &page.receipts)?;
    let body = canonical_bytes(&page)?;
    if body.len() > MAX_CONTENT_RECEIPT_PAGE_BYTES {
        return invalid("content receipt page exceeds its canonical byte bound");
    }
    let receipt_count = u64::try_from(page.receipts.len())
        .map_err(|error| ContractError::Invalid(format!("receipt count conversion: {error}")))?;
    let last_object_sequence = page
        .first_object_sequence
        .checked_add(receipt_count - 1)
        .ok_or_else(|| ContractError::Invalid("receipt sequence overflow".to_owned()))?;
    let page_bytes = u64::try_from(body.len())
        .map_err(|error| ContractError::Invalid(format!("page byte conversion: {error}")))?;
    let descriptor = ContentReceiptPageDescriptor {
        schema: CONTENT_RECEIPT_PAGE_DESCRIPTOR_SCHEMA.to_owned(),
        page_sequence: page.page_sequence,
        first_object_sequence: page.first_object_sequence,
        last_object_sequence,
        receipt_count,
        page_sha256: body_sha256(&body),
        page_bytes,
    };
    Ok(ContentReceiptPageArtifact {
        page: page.clone(),
        descriptor,
        body,
    })
}

/// Deterministically splits a complete ordered receipt set into bounded pages.
///
/// # Errors
///
/// Returns an error for incomplete, reordered, invalid, or individually
/// oversized receipts.
pub fn compile_content_receipt_pages(
    plan: &ReplicaContentPlanArtifact,
    receipts: &[PublishedContentObjectReceipt],
) -> Result<Vec<ContentReceiptPageArtifact>, ContractError> {
    validate_content_receipts(&plan.plan, receipts)?;
    let mut pages = Vec::new();
    let mut start = 0_usize;
    while start < receipts.len() {
        let mut end = (start + MAX_CONTENT_RECEIPTS_PER_PAGE).min(receipts.len());
        loop {
            let page_sequence = u32::try_from(pages.len()).map_err(|error| {
                ContractError::Invalid(format!("receipt page sequence conversion: {error}"))
            })?;
            match compile_content_receipt_page(plan, page_sequence, receipts[start..end].to_vec()) {
                Ok(page) => {
                    pages.push(page);
                    start = end;
                    break;
                }
                Err(ContractError::Invalid(message))
                    if message == "content receipt page exceeds its canonical byte bound"
                        && end > start + 1 =>
                {
                    end -= 1;
                }
                Err(error) => return Err(error),
            }
        }
    }
    Ok(pages)
}

/// Validates and summarizes ordered content-receipt page descriptors.
///
/// # Errors
///
/// Returns an error for empty, reordered, gapped, malformed, or incomplete
/// descriptor coverage.
pub fn summarize_content_receipt_pages(
    plan: &ReplicaContentPlanArtifact,
    descriptors: &[ContentReceiptPageDescriptor],
) -> Result<ContentReceiptManifestSummary, ContractError> {
    if descriptors.is_empty() {
        return invalid("content receipt manifest is empty");
    }
    let mut expected_object_sequence = 0_u64;
    let mut receipt_count = 0_u64;
    for (page_sequence, descriptor) in descriptors.iter().enumerate() {
        if descriptor.schema != CONTENT_RECEIPT_PAGE_DESCRIPTOR_SCHEMA
            || usize::try_from(descriptor.page_sequence).ok() != Some(page_sequence)
            || descriptor.first_object_sequence != expected_object_sequence
            || descriptor.receipt_count == 0
            || descriptor.receipt_count > MAX_CONTENT_RECEIPTS_PER_PAGE as u64
            || descriptor.page_bytes == 0
            || descriptor.page_bytes > MAX_CONTENT_RECEIPT_PAGE_BYTES as u64
        {
            return invalid("content receipt page descriptor is invalid or non-contiguous");
        }
        validate_sha256("content receipt page digest", &descriptor.page_sha256)?;
        let expected_last = descriptor
            .first_object_sequence
            .checked_add(descriptor.receipt_count - 1)
            .ok_or_else(|| ContractError::Invalid("receipt sequence overflow".to_owned()))?;
        if descriptor.last_object_sequence != expected_last {
            return invalid("content receipt page descriptor has a drifted sequence range");
        }
        expected_object_sequence = expected_last
            .checked_add(1)
            .ok_or_else(|| ContractError::Invalid("receipt sequence overflow".to_owned()))?;
        receipt_count = receipt_count
            .checked_add(descriptor.receipt_count)
            .ok_or_else(|| ContractError::Invalid("receipt count overflow".to_owned()))?;
    }
    if receipt_count != plan.plan.content_object_count {
        return invalid("content receipt pages do not cover the exact content plan");
    }
    Ok(ContentReceiptManifestSummary {
        root: canonical_digest(b"carrack-backup-content-receipt-pages/v1", descriptors)?,
        page_count: u64::try_from(descriptors.len()).map_err(|error| {
            ContractError::Invalid(format!("receipt page count conversion: {error}"))
        })?,
        receipt_count,
    })
}

/// Deterministically splits complete ordered replica-index receipts into
/// signed-request-safe pages.
///
/// # Errors
///
/// Returns an error for empty, reordered, duplicate, malformed, or
/// individually oversized receipts.
pub fn compile_replica_index_receipt_pages(
    plan: &ReplicaContentPlanArtifact,
    receipts: &[PublishedReplicaIndexObjectReceipt],
) -> Result<Vec<ReplicaIndexReceiptPageArtifact>, ContractError> {
    plan.plan.validate()?;
    if receipts.is_empty()
        || receipts
            .windows(2)
            .any(|pair| replica_index_receipt_key(&pair[0]) >= replica_index_receipt_key(&pair[1]))
    {
        return invalid("replica-index receipts are empty, duplicated, or unordered");
    }
    for receipt in receipts {
        validate_replica_index_receipt(&plan.plan, receipt)?;
    }
    let mut pages = Vec::new();
    let mut start = 0_usize;
    while start < receipts.len() {
        let mut end = (start + MAX_REPLICA_INDEX_RECEIPTS_PER_PAGE).min(receipts.len());
        loop {
            let page_sequence = u32::try_from(pages.len()).map_err(|error| {
                ContractError::Invalid(format!("index receipt page sequence conversion: {error}"))
            })?;
            let page = ReplicaIndexReceiptPage {
                schema: REPLICA_INDEX_RECEIPT_PAGE_SCHEMA.to_owned(),
                contract_digest: plan.sha256.clone(),
                page_sequence,
                receipts: receipts[start..end].to_vec(),
            };
            match validate_replica_index_receipt_page(plan, &page) {
                Ok(page) => {
                    pages.push(page);
                    start = end;
                    break;
                }
                Err(ContractError::Invalid(message))
                    if message == "replica-index receipt page exceeds its canonical byte bound"
                        && end > start + 1 =>
                {
                    end -= 1;
                }
                Err(error) => return Err(error),
            }
        }
    }
    Ok(pages)
}

/// Validates one independently submitted replica-index receipt page.
///
/// # Errors
///
/// Returns an error for plan drift, malformed receipt evidence, non-canonical
/// ordering, or a page that cannot fit one signed executor request.
pub fn validate_replica_index_receipt_page(
    plan: &ReplicaContentPlanArtifact,
    page: &ReplicaIndexReceiptPage,
) -> Result<ReplicaIndexReceiptPageArtifact, ContractError> {
    plan.plan.validate()?;
    if page.schema != REPLICA_INDEX_RECEIPT_PAGE_SCHEMA
        || page.contract_digest != plan.sha256
        || page.receipts.is_empty()
        || page.receipts.len() > MAX_REPLICA_INDEX_RECEIPTS_PER_PAGE
        || page
            .receipts
            .windows(2)
            .any(|pair| replica_index_receipt_key(&pair[0]) >= replica_index_receipt_key(&pair[1]))
    {
        return invalid("replica-index receipt page identity, size, or ordering is invalid");
    }
    for receipt in &page.receipts {
        validate_replica_index_receipt(&plan.plan, receipt)?;
    }
    let body = canonical_bytes(page)?;
    if body.len() > MAX_REPLICA_INDEX_RECEIPT_PAGE_BYTES {
        return invalid("replica-index receipt page exceeds its canonical byte bound");
    }
    let Some((first, last)) = page.receipts.first().zip(page.receipts.last()) else {
        return invalid("replica-index receipt page cannot be empty");
    };
    Ok(ReplicaIndexReceiptPageArtifact {
        page: page.clone(),
        descriptor: ReplicaIndexReceiptPageDescriptor {
            schema: REPLICA_INDEX_RECEIPT_PAGE_DESCRIPTOR_SCHEMA.to_owned(),
            page_sequence: page.page_sequence,
            receipt_count: u64::try_from(page.receipts.len()).map_err(|error| {
                ContractError::Invalid(format!("index receipt count conversion: {error}"))
            })?,
            first_kind: first.kind,
            first_plan_identity: first.plan_identity.clone(),
            last_kind: last.kind,
            last_plan_identity: last.plan_identity.clone(),
            page_sha256: body_sha256(&body),
            page_bytes: u64::try_from(body.len()).map_err(|error| {
                ContractError::Invalid(format!("index receipt page byte conversion: {error}"))
            })?,
        },
        body,
    })
}

/// Validates and summarizes ordered replica-index receipt-page descriptors.
///
/// # Errors
///
/// Returns an error for empty, gapped, reordered, malformed, or oversized
/// descriptor coverage.
pub fn summarize_replica_index_receipt_pages(
    descriptors: &[ReplicaIndexReceiptPageDescriptor],
) -> Result<ReplicaIndexReceiptManifestSummary, ContractError> {
    if descriptors.is_empty() {
        return invalid("replica-index receipt manifest is empty");
    }
    let mut receipt_count = 0_u64;
    let mut previous_last: Option<(ReplicaIndexObjectKind, &str)> = None;
    for (sequence, descriptor) in descriptors.iter().enumerate() {
        let first = (
            descriptor.first_kind,
            descriptor.first_plan_identity.as_str(),
        );
        let last = (descriptor.last_kind, descriptor.last_plan_identity.as_str());
        if descriptor.schema != REPLICA_INDEX_RECEIPT_PAGE_DESCRIPTOR_SCHEMA
            || usize::try_from(descriptor.page_sequence).ok() != Some(sequence)
            || descriptor.receipt_count == 0
            || descriptor.receipt_count > MAX_REPLICA_INDEX_RECEIPTS_PER_PAGE as u64
            || descriptor.page_bytes == 0
            || descriptor.page_bytes > MAX_REPLICA_INDEX_RECEIPT_PAGE_BYTES as u64
            || first > last
            || previous_last.is_some_and(|previous| previous >= first)
        {
            return invalid("replica-index receipt page descriptor is invalid or unordered");
        }
        validate_identifier(
            "first replica-index receipt identity",
            &descriptor.first_plan_identity,
        )?;
        validate_identifier(
            "last replica-index receipt identity",
            &descriptor.last_plan_identity,
        )?;
        validate_sha256("replica-index receipt page digest", &descriptor.page_sha256)?;
        receipt_count = receipt_count
            .checked_add(descriptor.receipt_count)
            .ok_or_else(|| ContractError::Invalid("index receipt count overflow".to_owned()))?;
        previous_last = Some(last);
    }
    Ok(ReplicaIndexReceiptManifestSummary {
        root: canonical_digest(
            b"carrack-backup-replica-index-receipt-pages/v1",
            descriptors,
        )?,
        page_count: u64::try_from(descriptors.len()).map_err(|error| {
            ContractError::Invalid(format!("index receipt page count conversion: {error}"))
        })?,
        receipt_count,
    })
}

/// Extracts the constant-size root shell used by the staged evidence API.
#[must_use]
pub fn replica_index_root_shell(root: &ReplicaIndexRoot) -> ReplicaIndexRootShell {
    ReplicaIndexRootShell {
        schema: REPLICA_INDEX_ROOT_SHELL_SCHEMA.to_owned(),
        replica_id: root.replica_id.clone(),
        predecessor_root_sha256: root.predecessor_root_sha256.clone(),
        logical_root_sha256: root.logical_root_sha256.clone(),
        destination_kind: root.destination_kind.clone(),
        destination_generation: root.destination_generation.clone(),
        physical_plan_revision: root.physical_plan_revision.clone(),
        packer_revision: root.packer_revision.clone(),
        policy_digest: root.policy_digest.clone(),
        physical_location_root: root.physical_location_root.clone(),
        remote_identity_root: root.remote_identity_root.clone(),
        manifest_list_root: root.manifest_list_root.clone(),
        member_count: root.member_count,
        total_logical_bytes: root.total_logical_bytes,
        content_object_count: root.content_object_count,
        total_stored_bytes: root.total_stored_bytes,
        shard_count: root.shard_count,
        page_count: root.page_count,
    }
}

/// Validates one staged constant-size root shell against its accepted plan.
///
/// # Errors
///
/// Returns an error for schema, identity, total, policy, or digest drift.
pub fn validate_replica_index_root_shell(
    plan: &ReplicaContentPlanArtifact,
    shell: &ReplicaIndexRootShell,
) -> Result<(), ContractError> {
    plan.plan.validate()?;
    if shell.schema != REPLICA_INDEX_ROOT_SHELL_SCHEMA
        || shell.page_count == 0
        || shell.shard_count == 0
        || shell.page_count > shell.shard_count
    {
        return invalid("replica-index root shell schema or page totals are invalid");
    }
    validate_replica_index_binding(
        &plan.plan,
        &assemble_replica_index_root_unchecked(shell, Vec::new()),
    )
}

/// Reassembles one exact replica root from its staged shell and independently
/// validated ordered page descriptors.
///
/// # Errors
///
/// Returns an error when descriptor counts or their manifest root disagree
/// with the shell.
pub fn assemble_replica_index_root(
    shell: &ReplicaIndexRootShell,
    pages: Vec<carrack_backup_index::ReplicaManifestListPageDescriptor>,
) -> Result<ReplicaIndexRoot, ContractError> {
    if shell.schema != REPLICA_INDEX_ROOT_SHELL_SCHEMA
        || usize::try_from(shell.page_count).ok() != Some(pages.len())
        || canonical_digest(b"carrack-backup-replica-manifest-list/v1", &pages)?
            != shell.manifest_list_root
    {
        return invalid("replica-index root shell disagrees with staged page descriptors");
    }
    Ok(assemble_replica_index_root_unchecked(shell, pages))
}

fn assemble_replica_index_root_unchecked(
    shell: &ReplicaIndexRootShell,
    pages: Vec<carrack_backup_index::ReplicaManifestListPageDescriptor>,
) -> ReplicaIndexRoot {
    ReplicaIndexRoot {
        schema: REPLICA_INDEX_ROOT_SCHEMA.to_owned(),
        replica_id: shell.replica_id.clone(),
        predecessor_root_sha256: shell.predecessor_root_sha256.clone(),
        logical_root_sha256: shell.logical_root_sha256.clone(),
        destination_kind: shell.destination_kind.clone(),
        destination_generation: shell.destination_generation.clone(),
        physical_plan_revision: shell.physical_plan_revision.clone(),
        packer_revision: shell.packer_revision.clone(),
        policy_digest: shell.policy_digest.clone(),
        physical_location_root: shell.physical_location_root.clone(),
        remote_identity_root: shell.remote_identity_root.clone(),
        manifest_list_root: shell.manifest_list_root.clone(),
        member_count: shell.member_count,
        total_logical_bytes: shell.total_logical_bytes,
        content_object_count: shell.content_object_count,
        total_stored_bytes: shell.total_stored_bytes,
        shard_count: shell.shard_count,
        page_count: shell.page_count,
        pages,
    }
}

fn replica_index_receipt_key(
    receipt: &PublishedReplicaIndexObjectReceipt,
) -> (ReplicaIndexObjectKind, &str) {
    (receipt.kind, receipt.plan_identity.as_str())
}

/// Validates one independently submitted replica manifest-list page and its
/// exact shard plus page-object receipts.
///
/// # Errors
///
/// Returns an error for malformed, unordered, policy-drifted descriptors or
/// incomplete and insufficiently verified remote receipts.
pub fn validate_replica_index_page_receipts(
    plan: &ReplicaContentPlanArtifact,
    page: &ReplicaManifestListPage,
    receipts: &[PublishedReplicaIndexObjectReceipt],
) -> Result<carrack_backup_index::ReplicaManifestListPageDescriptor, ContractError> {
    let descriptor = validate_replica_index_page(plan, page)?;
    let expected = expected_index_page_objects(page)?;
    validate_expected_index_receipts(&plan.plan, &expected, receipts)?;
    Ok(descriptor)
}

/// Validates one independently submitted replica manifest-list page without
/// requiring its separately paged remote receipts.
///
/// # Errors
///
/// Returns an error for schema, policy, ordering, size, digest, or summary
/// drift from the accepted plan.
pub fn validate_replica_index_page(
    plan: &ReplicaContentPlanArtifact,
    page: &ReplicaManifestListPage,
) -> Result<carrack_backup_index::ReplicaManifestListPageDescriptor, ContractError> {
    plan.plan.validate()?;
    replica_page_descriptor(&plan.plan, page)
}

/// Validates one separately submitted replica-root receipt against the
/// accepted plan and the exact canonical root bytes.
///
/// Complete page reachability and remote-identity authority are intentionally
/// finalized by [`summarize_replica_index_publication`].
///
/// # Errors
///
/// Returns an error when the root shell, planned totals, or remote receipt
/// differs from the accepted plan.
pub fn validate_replica_index_root_receipt(
    plan: &ReplicaContentPlanArtifact,
    root: &ReplicaIndexRoot,
    receipt: &PublishedReplicaIndexObjectReceipt,
) -> Result<(), ContractError> {
    plan.plan.validate()?;
    validate_replica_index_binding(&plan.plan, root)?;
    let expected = vec![expected_index_root_object(root)?];
    validate_expected_index_receipts(&plan.plan, &expected, std::slice::from_ref(receipt))
}

/// Recomputes complete staged replica-index authority without loading every
/// non-data content receipt into one terminal request.
///
/// # Errors
///
/// Returns an error for content identity drift, incomplete page reachability,
/// wrong roots or totals, or any missing post-upload index receipt.
pub fn summarize_replica_index_publication(
    plan: &ReplicaContentPlanArtifact,
    root: &ReplicaIndexRoot,
    pages: &[ReplicaManifestListPage],
    content_objects: &[ContentObjectRef],
    receipts: &[PublishedReplicaIndexObjectReceipt],
) -> Result<ReplicaIndexPublicationSummary, ContractError> {
    plan.plan.validate()?;
    let content_summary = summarize_replica_content_objects(content_objects)
        .map_err(|error| ContractError::Invalid(error.to_string()))?;
    validate_replica_index(
        &plan.plan,
        root,
        pages,
        &content_summary.remote_identity_root,
        content_summary.content_object_count,
        content_summary.total_stored_bytes,
    )?;
    validate_replica_index_receipts(&plan.plan, root, pages, receipts)?;
    let receipt_pages = compile_replica_index_receipt_pages(plan, receipts)?;
    let receipt_descriptors = receipt_pages
        .iter()
        .map(|page| page.descriptor.clone())
        .collect::<Vec<_>>();
    let receipt_summary = summarize_replica_index_receipt_pages(&receipt_descriptors)?;
    Ok(ReplicaIndexPublicationSummary {
        root_sha256: body_sha256(&canonical_bytes(root)?),
        receipt_manifest_root: receipt_summary.root,
        receipt_count: receipt_summary.receipt_count,
    })
}

/// Builds and validates one bounded canonical production publish result.
///
/// # Errors
///
/// Returns an error when any remote receipt, verification fact, portable index
/// artifact, derived root, count, byte total, destination binding, or ordering
/// disagrees with the exact accepted content plan.
pub fn compile_replica_publish_result(
    plan: &ReplicaContentPlanArtifact,
    replica_index_root: &ReplicaIndexRoot,
    replica_index_pages: &[ReplicaManifestListPage],
    content_receipts: &[PublishedContentObjectReceipt],
    replica_index_receipts: &[PublishedReplicaIndexObjectReceipt],
) -> Result<ReplicaPublishCompilation, ContractError> {
    compile_replica_publish_result_inner(
        plan,
        replica_index_root,
        replica_index_pages,
        content_receipts,
        &[],
        replica_index_receipts,
    )
}

/// Builds one incremental publication result from newly uploaded receipts and
/// the predecessor's complete verified remote-content authority.
///
/// The predecessor objects are not re-uploaded and therefore are deliberately
/// absent from the current plan's receipt pages. They must nevertheless
/// summarize exactly to the accepted predecessor remote-identity root before
/// they can contribute to the current complete replica root.
///
/// # Errors
///
/// Returns an error for incomplete current receipts, predecessor authority
/// drift, or any complete replica-index mismatch.
pub fn compile_incremental_replica_publish_result(
    plan: &ReplicaContentPlanArtifact,
    replica_index_root: &ReplicaIndexRoot,
    replica_index_pages: &[ReplicaManifestListPage],
    content_receipts: &[PublishedContentObjectReceipt],
    predecessor_content_objects: &[ContentObjectRef],
    replica_index_receipts: &[PublishedReplicaIndexObjectReceipt],
) -> Result<ReplicaPublishCompilation, ContractError> {
    compile_replica_publish_result_inner(
        plan,
        replica_index_root,
        replica_index_pages,
        content_receipts,
        predecessor_content_objects,
        replica_index_receipts,
    )
}

fn compile_replica_publish_result_inner(
    plan: &ReplicaContentPlanArtifact,
    replica_index_root: &ReplicaIndexRoot,
    replica_index_pages: &[ReplicaManifestListPage],
    content_receipts: &[PublishedContentObjectReceipt],
    predecessor_content_objects: &[ContentObjectRef],
    replica_index_receipts: &[PublishedReplicaIndexObjectReceipt],
) -> Result<ReplicaPublishCompilation, ContractError> {
    let mut content_objects =
        validate_predecessor_content_objects(&plan.plan, predecessor_content_objects)?;
    content_objects.extend(validate_content_receipts(&plan.plan, content_receipts)?);
    let content_receipt_pages = compile_content_receipt_pages(plan, content_receipts)?;
    let descriptors = content_receipt_pages
        .iter()
        .map(|page| page.descriptor.clone())
        .collect::<Vec<_>>();
    let receipt_summary = summarize_content_receipt_pages(plan, &descriptors)?;
    let index_summary = summarize_replica_index_publication(
        plan,
        replica_index_root,
        replica_index_pages,
        &content_objects,
        replica_index_receipts,
    )?;
    let replica_index_receipt_pages =
        compile_replica_index_receipt_pages(plan, replica_index_receipts)?;
    let result = ReplicaPublishResult {
        schema: REPLICA_PUBLISH_RESULT_SCHEMA.to_owned(),
        contract_digest: plan.sha256.clone(),
        content_receipt_manifest_root: receipt_summary.root,
        content_receipt_page_count: receipt_summary.page_count,
        content_receipt_count: receipt_summary.receipt_count,
        replica_index_root_sha256: index_summary.root_sha256,
        replica_index_receipt_manifest_root: index_summary.receipt_manifest_root,
        replica_index_receipt_count: index_summary.receipt_count,
    };
    Ok(ReplicaPublishCompilation {
        result: ReplicaPublishResultArtifact::new(plan, result)?,
        content_receipt_pages,
        replica_index_receipt_pages,
    })
}

fn validate_predecessor_content_objects(
    plan: &ReplicaContentPlan,
    objects: &[ContentObjectRef],
) -> Result<Vec<ContentObjectRef>, ContractError> {
    let Some(predecessor) = &plan.predecessor else {
        if !objects.is_empty() {
            return invalid("initial publication supplied predecessor content authority");
        }
        return Ok(Vec::new());
    };
    let summary = summarize_replica_content_objects(objects)
        .map_err(|error| ContractError::Invalid(error.to_string()))?;
    if summary.remote_identity_root != predecessor.remote_identity_root
        || summary.content_object_count != predecessor.content_object_count
        || summary.total_stored_bytes != predecessor.total_stored_bytes
    {
        return invalid("predecessor content authority disagrees with its accepted binding");
    }
    Ok(objects.to_vec())
}

/// Decodes a bounded canonical production result against one accepted plan.
///
/// This validates the terminal summary itself. Production admission must also
/// compare its receipt roots with the independently submitted content-receipt
/// pages and replica-index receipts.
///
/// # Errors
///
/// Returns an error for malformed or non-canonical JSON or for an authority
/// summary that cannot belong to the supplied plan.
pub fn decode_replica_publish_result(
    plan: &ReplicaContentPlanArtifact,
    body: &[u8],
) -> Result<ReplicaPublishResultArtifact, ContractError> {
    let artifact = parse_replica_publish_result(plan, body)?;
    if artifact.body != body {
        return invalid("production publish result is not canonical compact JSON");
    }
    Ok(artifact)
}

/// Parses a production result transported through a JSON value boundary and
/// returns its canonical artifact.
///
/// The returned digest covers the crate-owned canonical encoding. Callers must
/// compare it with the independently reported result receipt digest.
///
/// # Errors
///
/// Returns an error for malformed JSON or a result summary that cannot belong
/// to the supplied accepted plan.
pub fn parse_replica_publish_result(
    plan: &ReplicaContentPlanArtifact,
    body: &[u8],
) -> Result<ReplicaPublishResultArtifact, ContractError> {
    let result: ReplicaPublishResult =
        serde_json::from_slice(body).map_err(|error| ContractError::Decoding(error.to_string()))?;
    ReplicaPublishResultArtifact::new(plan, result)
}

impl ReplicaPublishResultArtifact {
    fn new(
        plan: &ReplicaContentPlanArtifact,
        result: ReplicaPublishResult,
    ) -> Result<Self, ContractError> {
        validate_result_summary(plan, &result)?;
        let body = canonical_bytes(&result)?;
        if body.len() > MAX_REPLICA_PUBLISH_RESULT_BYTES {
            return invalid("production publish result exceeds its constant byte bound");
        }
        let sha256 = body_sha256(&body);
        Ok(Self {
            result,
            body,
            sha256,
        })
    }
}

fn validate_result_summary(
    plan: &ReplicaContentPlanArtifact,
    result: &ReplicaPublishResult,
) -> Result<(), ContractError> {
    plan.plan.validate()?;
    if result.schema != REPLICA_PUBLISH_RESULT_SCHEMA || result.contract_digest != plan.sha256 {
        return invalid("publish result is not bound to the exact accepted content plan");
    }
    for (name, digest) in [
        (
            "content receipt manifest root",
            result.content_receipt_manifest_root.as_str(),
        ),
        (
            "replica index root digest",
            result.replica_index_root_sha256.as_str(),
        ),
        (
            "replica index receipt manifest root",
            result.replica_index_receipt_manifest_root.as_str(),
        ),
    ] {
        validate_sha256(name, digest)?;
    }
    if result.content_receipt_count != plan.plan.content_object_count
        || result.content_receipt_page_count == 0
        || result.content_receipt_page_count > result.content_receipt_count
        || result.replica_index_receipt_count == 0
    {
        return invalid("publish result receipt totals are invalid");
    }
    Ok(())
}

fn validate_content_receipts(
    plan: &ReplicaContentPlan,
    receipts: &[PublishedContentObjectReceipt],
) -> Result<Vec<ContentObjectRef>, ContractError> {
    if receipts.len() != plan.content_objects.len() {
        return invalid("publish evidence does not cover every planned content object");
    }
    validate_content_receipt_slice(plan, 0, receipts)?;
    Ok(plan
        .content_objects
        .iter()
        .zip(receipts)
        .filter(|(object, _)| {
            matches!(
                object.kind,
                ContentObjectKind::Standalone | ContentObjectKind::Extent | ContentObjectKind::Pack
            )
        })
        .map(|(object, receipt)| ContentObjectRef {
            stored_sha256: object.stored_sha256.clone(),
            stored_bytes: object.stored_bytes,
            remote_identity_digest: receipt.remote_identity_digest.clone(),
        })
        .collect())
}

fn validate_content_receipt_slice(
    plan: &ReplicaContentPlan,
    first_object_sequence: u64,
    receipts: &[PublishedContentObjectReceipt],
) -> Result<(), ContractError> {
    let start = usize::try_from(first_object_sequence)
        .map_err(|error| ContractError::Invalid(format!("receipt sequence conversion: {error}")))?;
    let end = start
        .checked_add(receipts.len())
        .ok_or_else(|| ContractError::Invalid("receipt sequence overflow".to_owned()))?;
    let Some(objects) = plan.content_objects.get(start..end) else {
        return invalid("content receipt page exceeds the accepted content plan");
    };
    for (offset, (object, receipt)) in objects.iter().zip(receipts).enumerate() {
        let sequence = first_object_sequence
            .checked_add(u64::try_from(offset).map_err(|error| {
                ContractError::Invalid(format!("receipt offset conversion: {error}"))
            })?)
            .ok_or_else(|| ContractError::Invalid("receipt sequence overflow".to_owned()))?;
        if receipt.object_sequence != sequence || receipt.object_bytes != object.stored_bytes {
            return invalid("content receipt sequence or byte length disagrees with the plan");
        }
        validate_remote_identity(
            &receipt.remote_object_id,
            &receipt.provider_version,
            &receipt.remote_identity_digest,
        )?;
        validate_transfer_receipt(
            receipt.object_bytes,
            receipt.part_size_bytes,
            receipt.parts_uploaded,
            receipt.ordered_part_receipts_digest.as_deref(),
        )?;
        validate_verification(
            &receipt.verification,
            object.stored_bytes,
            &object.stored_sha256,
            plan.verification.content_level,
        )?;
    }
    Ok(())
}

fn validate_replica_index(
    plan: &ReplicaContentPlan,
    root: &ReplicaIndexRoot,
    pages: &[ReplicaManifestListPage],
    remote_identity_root: &str,
    content_object_count: u64,
    total_stored_bytes: u64,
) -> Result<(), ContractError> {
    validate_replica_index_summary(plan, root, content_object_count, total_stored_bytes)?;
    if root.remote_identity_root != remote_identity_root {
        return invalid("replica-index root disagrees with exact remote content identities");
    }
    validate_replica_pages(plan, root, pages)
}

fn validate_replica_index_summary(
    plan: &ReplicaContentPlan,
    root: &ReplicaIndexRoot,
    content_object_count: u64,
    total_stored_bytes: u64,
) -> Result<(), ContractError> {
    validate_replica_index_binding(plan, root)?;
    if root.content_object_count != content_object_count
        || root.total_stored_bytes != total_stored_bytes
    {
        return invalid("replica-index root disagrees with exact remote content objects");
    }
    Ok(())
}

fn validate_replica_index_binding(
    plan: &ReplicaContentPlan,
    root: &ReplicaIndexRoot,
) -> Result<(), ContractError> {
    let expected_predecessor = plan
        .predecessor
        .as_ref()
        .map(|predecessor| predecessor.replica_root_sha256.as_str());
    if root.schema != REPLICA_INDEX_ROOT_SCHEMA
        || root.replica_id != plan.destination.destination_id
        || root.predecessor_root_sha256.as_deref() != expected_predecessor
        || root.logical_root_sha256 != plan.backup_set.logical_index_root_sha256
        || root.destination_kind != replica_destination_kind(plan)
        || root.destination_generation != plan.destination.destination_generation
        || root.physical_plan_revision != plan.physical_planner_revision
        || root.packer_revision != plan.packer_revision
        || root.policy_digest != plan.logical_index_policy_digest
        || root.member_count != plan.backup_set.member_count
        || root.total_logical_bytes != plan.backup_set.total_logical_bytes
    {
        return invalid("replica-index root disagrees with the content plan");
    }
    let (new_count, new_bytes) = planned_data_totals(plan)?;
    if let Some(predecessor) = &plan.predecessor {
        let maximum_count = predecessor
            .content_object_count
            .checked_add(new_count)
            .ok_or_else(|| ContractError::Invalid("replica content count overflow".to_owned()))?;
        let maximum_bytes = predecessor
            .total_stored_bytes
            .checked_add(new_bytes)
            .ok_or_else(|| ContractError::Invalid("replica content bytes overflow".to_owned()))?;
        if root.content_object_count < predecessor.content_object_count
            || root.content_object_count > maximum_count
            || root.total_stored_bytes < predecessor.total_stored_bytes
            || root.total_stored_bytes > maximum_bytes
        {
            return invalid("incremental replica content totals exceed accepted bounds");
        }
    } else if root.content_object_count != new_count || root.total_stored_bytes != new_bytes {
        return invalid("initial replica content totals disagree with the content plan");
    }
    for (name, digest) in [
        (
            "physical location root",
            root.physical_location_root.as_str(),
        ),
        ("remote identity root", root.remote_identity_root.as_str()),
        ("manifest list root", root.manifest_list_root.as_str()),
    ] {
        validate_sha256(name, digest)?;
    }
    Ok(())
}

fn validate_replica_pages(
    plan: &ReplicaContentPlan,
    root: &ReplicaIndexRoot,
    pages: &[ReplicaManifestListPage],
) -> Result<(), ContractError> {
    if usize::try_from(root.page_count).ok() != Some(pages.len()) || root.pages.len() != pages.len()
    {
        return invalid("replica-index page count disagrees with its root");
    }
    let mut shard_digests = BTreeSet::new();
    let mut member_count = 0_u64;
    let mut logical_bytes = 0_u64;
    let mut previous_page_range = None;
    for (sequence, (descriptor, page)) in root.pages.iter().zip(pages).enumerate() {
        let computed = replica_page_descriptor(plan, page)?;
        if usize::try_from(page.sequence).ok() != Some(sequence) || descriptor != &computed {
            return invalid("replica-index page sequence or root descriptor drifted");
        }
        if previous_page_range
            .as_ref()
            .is_some_and(|(first_partition, last_partition)| {
                first_partition > &computed.first_partition
                    || last_partition > &computed.last_partition
            })
        {
            return invalid("replica manifest-list page ranges are not append ordered");
        }
        for shard in &page.shards {
            if !shard_digests.insert(shard.stored_sha256.clone()) {
                return invalid("replica location shard is referenced more than once");
            }
        }
        previous_page_range = Some((
            computed.first_partition.clone(),
            computed.last_partition.clone(),
        ));
        member_count = member_count
            .checked_add(computed.member_count)
            .ok_or_else(|| ContractError::Invalid("replica member count overflow".to_owned()))?;
        logical_bytes = logical_bytes
            .checked_add(computed.total_logical_bytes)
            .ok_or_else(|| {
                ContractError::Invalid("replica logical-byte total overflow".to_owned())
            })?;
    }
    if u64::try_from(shard_digests.len()).ok() != Some(root.shard_count)
        || member_count != root.member_count
        || logical_bytes != root.total_logical_bytes
        || canonical_digest(b"carrack-backup-replica-manifest-list/v1", &root.pages)?
            != root.manifest_list_root
    {
        return invalid("replica-index complete page authority disagrees with its root");
    }
    Ok(())
}

fn replica_page_descriptor(
    plan: &ReplicaContentPlan,
    page: &ReplicaManifestListPage,
) -> Result<carrack_backup_index::ReplicaManifestListPageDescriptor, ContractError> {
    if page.schema != REPLICA_MANIFEST_LIST_PAGE_SCHEMA
        || page.shards.is_empty()
        || page.shards.len() > MAX_REPLICA_SHARDS_PER_PAGE
    {
        return invalid("replica-index page schema or shard count is invalid");
    }
    if page
        .shards
        .windows(2)
        .any(|pair| compare_replica_shards(&pair[0], &pair[1]).is_ge())
    {
        return invalid("replica location shards are not canonically ordered");
    }
    let mut member_count = 0_u64;
    let mut total_logical_bytes = 0_u64;
    for shard in &page.shards {
        if shard.schema != REPLICA_LOCATION_SHARD_SCHEMA
            || shard.policy_digest != plan.logical_index_policy_digest
            || shard.compression.algorithm != "zstd"
            || !(1..=9).contains(&shard.compression.level)
            || shard.compression.writer_revision != LOGICAL_INDEX_WRITER_REVISION
            || shard.member_count == 0
            || shard.member_count > MAX_REPLICA_SHARD_MEMBERS
            || shard.stored_bytes == 0
            || shard.stored_bytes > MAX_REPLICA_SHARD_STORED_BYTES
            || shard.uncompressed_bytes == 0
            || shard.uncompressed_bytes > MAX_REPLICA_SHARD_UNCOMPRESSED_BYTES
            || shard.first_partition > shard.last_partition
        {
            return invalid("replica location-shard descriptor is invalid");
        }
        for (name, digest) in [
            ("location shard stored digest", shard.stored_sha256.as_str()),
            (
                "location shard uncompressed digest",
                shard.uncompressed_sha256.as_str(),
            ),
            (
                "location shard logical digest",
                shard.logical_shard_stored_sha256.as_str(),
            ),
        ] {
            validate_sha256(name, digest)?;
        }
        validate_identifier("location shard first member", &shard.first_member_id)?;
        validate_identifier("location shard last member", &shard.last_member_id)?;
        if shard.first_partition == shard.last_partition
            && shard.first_member_id > shard.last_member_id
        {
            return invalid("replica location-shard member range is reversed");
        }
        member_count = member_count
            .checked_add(shard.member_count)
            .ok_or_else(|| ContractError::Invalid("replica member count overflow".to_owned()))?;
        total_logical_bytes = total_logical_bytes
            .checked_add(shard.total_logical_bytes)
            .ok_or_else(|| {
                ContractError::Invalid("replica logical-byte total overflow".to_owned())
            })?;
    }
    let Some((first, last)) = page.shards.first().zip(page.shards.last()) else {
        return invalid("replica-index page cannot be empty");
    };
    let body = canonical_bytes(page)?;
    if body.len() > MAX_MANIFEST_LIST_PAGE_BYTES {
        return invalid("replica-index page exceeds the signed evidence byte bound");
    }
    Ok(carrack_backup_index::ReplicaManifestListPageDescriptor {
        schema: REPLICA_MANIFEST_LIST_PAGE_DESCRIPTOR_SCHEMA.to_owned(),
        sequence: page.sequence,
        page_sha256: body_sha256(&body),
        page_bytes: u64::try_from(body.len()).map_err(|error| {
            ContractError::Invalid(format!("replica page byte conversion: {error}"))
        })?,
        shard_count: u64::try_from(page.shards.len()).map_err(|error| {
            ContractError::Invalid(format!("replica page shard count conversion: {error}"))
        })?,
        member_count,
        total_logical_bytes,
        first_partition: first.first_partition.clone(),
        last_partition: last.last_partition.clone(),
    })
}

fn compare_replica_shards(
    left: &carrack_backup_index::ReplicaLocationShardDescriptor,
    right: &carrack_backup_index::ReplicaLocationShardDescriptor,
) -> std::cmp::Ordering {
    left.first_partition
        .cmp(&right.first_partition)
        .then_with(|| {
            left.logical_shard_stored_sha256
                .cmp(&right.logical_shard_stored_sha256)
        })
        .then_with(|| left.first_member_id.cmp(&right.first_member_id))
}

fn planned_data_totals(plan: &ReplicaContentPlan) -> Result<(u64, u64), ContractError> {
    plan.content_objects
        .iter()
        .filter(|object| {
            matches!(
                object.kind,
                ContentObjectKind::Standalone | ContentObjectKind::Extent | ContentObjectKind::Pack
            )
        })
        .try_fold((0_u64, 0_u64), |(count, bytes), object| {
            Ok((
                count.checked_add(1).ok_or_else(|| {
                    ContractError::Invalid("replica data-object count overflow".to_owned())
                })?,
                bytes.checked_add(object.stored_bytes).ok_or_else(|| {
                    ContractError::Invalid("replica data-object byte total overflow".to_owned())
                })?,
            ))
        })
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ExpectedIndexObject {
    kind: ReplicaIndexObjectKind,
    plan_identity: String,
    stored_sha256: String,
    stored_bytes: u64,
}

fn expected_index_objects(
    root: &ReplicaIndexRoot,
    pages: &[ReplicaManifestListPage],
) -> Result<Vec<ExpectedIndexObject>, ContractError> {
    let mut expected = BTreeMap::new();
    for page in pages {
        for object in expected_index_page_objects(page)? {
            insert_expected_index_object(&mut expected, object)?;
        }
    }
    insert_expected_index_object(&mut expected, expected_index_root_object(root)?)?;
    Ok(expected.into_values().collect())
}

fn expected_index_page_objects(
    page: &ReplicaManifestListPage,
) -> Result<Vec<ExpectedIndexObject>, ContractError> {
    let mut expected = BTreeMap::new();
    for shard in &page.shards {
        let object = ExpectedIndexObject {
            kind: ReplicaIndexObjectKind::LocationManifest,
            plan_identity: shard.stored_sha256.clone(),
            stored_sha256: shard.stored_sha256.clone(),
            stored_bytes: shard.stored_bytes,
        };
        insert_expected_index_object(&mut expected, object)?;
    }
    let body = canonical_bytes(page)?;
    let page_object = ExpectedIndexObject {
        kind: ReplicaIndexObjectKind::LocationList,
        plan_identity: format!("page-{:010}", page.sequence),
        stored_sha256: body_sha256(&body),
        stored_bytes: u64::try_from(body.len()).map_err(|error| {
            ContractError::Invalid(format!("replica page byte conversion: {error}"))
        })?,
    };
    insert_expected_index_object(&mut expected, page_object)?;
    Ok(expected.into_values().collect())
}

fn expected_index_root_object(
    root: &ReplicaIndexRoot,
) -> Result<ExpectedIndexObject, ContractError> {
    let body = canonical_bytes(root)?;
    Ok(ExpectedIndexObject {
        kind: ReplicaIndexObjectKind::ReplicaRoot,
        plan_identity: "replica-root".to_owned(),
        stored_sha256: body_sha256(&body),
        stored_bytes: u64::try_from(body.len()).map_err(|error| {
            ContractError::Invalid(format!("replica root byte conversion: {error}"))
        })?,
    })
}

fn insert_expected_index_object(
    expected: &mut BTreeMap<(ReplicaIndexObjectKind, String), ExpectedIndexObject>,
    object: ExpectedIndexObject,
) -> Result<(), ContractError> {
    let key = (object.kind, object.plan_identity.clone());
    if expected.insert(key, object).is_some() {
        return invalid("replica index references one artifact identity more than once");
    }
    Ok(())
}

fn validate_replica_index_receipts(
    plan: &ReplicaContentPlan,
    root: &ReplicaIndexRoot,
    pages: &[ReplicaManifestListPage],
    receipts: &[PublishedReplicaIndexObjectReceipt],
) -> Result<(), ContractError> {
    let expected = expected_index_objects(root, pages)?;
    validate_expected_index_receipts(plan, &expected, receipts)
}

fn validate_expected_index_receipts(
    plan: &ReplicaContentPlan,
    expected: &[ExpectedIndexObject],
    receipts: &[PublishedReplicaIndexObjectReceipt],
) -> Result<(), ContractError> {
    if expected.len() != receipts.len() {
        return invalid("replica-index receipts do not cover every reachable artifact");
    }
    for (expected, receipt) in expected.iter().zip(receipts) {
        if receipt.kind != expected.kind
            || receipt.plan_identity != expected.plan_identity
            || receipt.stored_sha256 != expected.stored_sha256
            || receipt.stored_bytes != expected.stored_bytes
        {
            return invalid("replica-index receipt disagrees with a reachable artifact");
        }
        validate_replica_index_receipt(plan, receipt)?;
    }
    Ok(())
}

fn validate_replica_index_receipt(
    plan: &ReplicaContentPlan,
    receipt: &PublishedReplicaIndexObjectReceipt,
) -> Result<(), ContractError> {
    validate_identifier("replica-index plan identity", &receipt.plan_identity)?;
    validate_sha256("replica-index stored digest", &receipt.stored_sha256)?;
    if receipt.stored_bytes == 0 {
        return invalid("replica-index stored bytes must be positive");
    }
    validate_remote_identity(
        &receipt.remote_object_id,
        &receipt.provider_version,
        &receipt.remote_identity_digest,
    )?;
    validate_transfer_receipt(
        receipt.stored_bytes,
        receipt.part_size_bytes,
        receipt.parts_uploaded,
        receipt.ordered_part_receipts_digest.as_deref(),
    )?;
    validate_verification(
        &receipt.verification,
        receipt.stored_bytes,
        &receipt.stored_sha256,
        plan.verification.content_level,
    )
}

fn validate_remote_identity(
    remote_object_id: &str,
    provider_version: &str,
    remote_identity_digest: &str,
) -> Result<(), ContractError> {
    for (name, value) in [
        ("remote object id", remote_object_id),
        ("provider version", provider_version),
    ] {
        if value.is_empty()
            || value.len() > 512
            || value.contains("://")
            || value.chars().any(char::is_control)
        {
            return invalid(format!(
                "{name} is empty, unbounded, URL-shaped, or contains controls"
            ));
        }
    }
    validate_sha256("remote identity digest", remote_identity_digest)
}

fn validate_transfer_receipt(
    object_bytes: u64,
    part_size_bytes: Option<u64>,
    parts_uploaded: u64,
    ordered_part_receipts_digest: Option<&str>,
) -> Result<(), ContractError> {
    match (
        part_size_bytes,
        parts_uploaded,
        ordered_part_receipts_digest,
    ) {
        (None, 0, None) => Ok(()),
        (Some(part_bytes), count, Some(digest))
            if part_bytes > 0 && count == object_bytes.div_ceil(part_bytes) =>
        {
            validate_sha256("ordered part receipts digest", digest)
        }
        _ => invalid("multipart receipt is not canonical or complete"),
    }
}

fn validate_verification(
    receipt: &ObjectVerificationReceipt,
    object_bytes: u64,
    stored_sha256: &str,
    required: ObjectVerificationLevel,
) -> Result<(), ContractError> {
    validate_sha256("verification evidence root", &receipt.evidence_root)?;
    match (required, receipt.level) {
        (ObjectVerificationLevel::FullReadback, ObjectVerificationLevel::FullReadback)
            if receipt.verified_bytes == object_bytes
                && receipt.sample_count > 0
                && receipt.full_readback_sha256.as_deref() == Some(stored_sha256) =>
        {
            Ok(())
        }
        (
            ObjectVerificationLevel::DeterministicRanges,
            ObjectVerificationLevel::DeterministicRanges | ObjectVerificationLevel::FullReadback,
        ) if receipt.verified_bytes > 0
            && receipt.verified_bytes <= object_bytes
            && receipt.sample_count > 0
            && (receipt.level != ObjectVerificationLevel::FullReadback
                || (receipt.verified_bytes == object_bytes
                    && receipt.full_readback_sha256.as_deref() == Some(stored_sha256))) =>
        {
            if let Some(digest) = &receipt.full_readback_sha256 {
                validate_sha256("full readback digest", digest)?;
            }
            Ok(())
        }
        _ => invalid("remote object lacks the plan-required verification evidence"),
    }
}
