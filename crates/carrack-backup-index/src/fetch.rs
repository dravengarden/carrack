use crate::hash::{body_sha256, canonical_bytes, canonical_digest, validate_sha256};
use crate::{ContentObjectRef, IndexError, MemberStorageLocation, ReplicaLocationRecord};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

const MAX_FETCH_MEMBERS: usize = 1_000_000;
const MAX_FETCH_AMPLIFICATION_BPS: u32 = 1_000_000;

/// One selected logical member and its verified replica location.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchMember {
    /// Stable logical member identity.
    pub logical_member_id: String,
    /// Exact reconstructed logical byte length.
    pub logical_bytes: u64,
    /// Verified immutable replica location.
    pub storage: MemberStorageLocation,
}

impl From<&ReplicaLocationRecord> for FetchMember {
    fn from(record: &ReplicaLocationRecord) -> Self {
        Self {
            logical_member_id: record.logical_member_id.clone(),
            logical_bytes: record.logical_bytes,
            storage: record.storage.clone(),
        }
    }
}

#[cfg(feature = "sqlite")]
impl From<&crate::ProjectedMember> for FetchMember {
    fn from(member: &crate::ProjectedMember) -> Self {
        Self {
            logical_member_id: member.logical_member_id.clone(),
            logical_bytes: member.logical_bytes,
            storage: member.storage.clone(),
        }
    }
}

/// Destination-specific exact-range coalescing policy.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FetchPlanPolicy {
    /// Policy schema identity.
    pub schema: String,
    /// Immutable destination authorization and capability generation.
    pub destination_generation: String,
    /// Digest of the exact frozen destination capability artifact.
    pub destination_capability_digest: String,
    /// Hard maximum bytes in one exact Range request.
    pub maximum_range_bytes: u64,
    /// Largest unrequested gap that may be included in one coalesced read.
    pub maximum_coalescing_gap_bytes: u64,
    /// Hard fetched-to-unique-requested byte ratio in basis points.
    pub maximum_fetch_amplification_bps: u32,
}

impl FetchPlanPolicy {
    /// Returns conservative defaults for a destination with verified ranges.
    #[must_use]
    pub fn exact_range_v1(
        destination_generation: impl Into<String>,
        destination_capability_digest: impl Into<String>,
        maximum_range_bytes: u64,
    ) -> Self {
        Self {
            schema: crate::FETCH_PLAN_POLICY_SCHEMA.to_owned(),
            destination_generation: destination_generation.into(),
            destination_capability_digest: destination_capability_digest.into(),
            maximum_range_bytes,
            maximum_coalescing_gap_bytes: 64 * 1024,
            maximum_fetch_amplification_bps: 10_500,
        }
    }
}

/// One logical reconstruction slice inside a coalesced response body.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FetchSlice {
    /// Stable logical member identity receiving these bytes.
    pub logical_member_id: String,
    /// Zero-based ordered extent ordinal within the logical member.
    pub extent_ordinal: u32,
    /// Zero-based destination offset within the logical member.
    pub member_offset: u64,
    /// Zero-based source offset within the fetched response body.
    pub read_offset: u64,
    /// Exact slice length.
    pub length: u64,
}

/// One bounded exact Range request and all logical slices it serves.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FetchRangePlan {
    /// Zero-based offset in the immutable content object.
    pub offset: u64,
    /// Exact bytes fetched from the destination.
    pub length: u64,
    /// Unique selected bytes covered by this request.
    pub requested_bytes: u64,
    /// Logical reconstruction slices served by this request.
    pub slices: Vec<FetchSlice>,
}

/// All bounded reads against one immutable destination content object.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FetchObjectPlan {
    /// Exact immutable destination content object.
    pub object: ContentObjectRef,
    /// Sum of unique selected bytes in this object.
    pub requested_bytes: u64,
    /// Sum of exact Range response lengths.
    pub fetched_bytes: u64,
    /// Ordered non-overlapping bounded reads.
    pub reads: Vec<FetchRangePlan>,
}

/// Deterministic exact-range plan for one finite logical selection.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct FetchPlan {
    /// Plan schema identity.
    pub schema: String,
    /// Digest of the complete frozen fetch policy.
    pub policy_digest: String,
    /// Exact selected logical member count.
    pub selected_member_count: u64,
    /// Sum of selected logical output bytes, including deduplicated aliases.
    pub selected_logical_bytes: u64,
    /// Unique physical bytes required by the selection.
    pub unique_requested_bytes: u64,
    /// Exact destination bytes fetched after bounded coalescing.
    pub fetched_bytes: u64,
    /// Fetched-to-unique-requested byte ratio in basis points.
    pub fetch_amplification_bps: u32,
    /// Exact bounded destination request count.
    pub request_count: u64,
    /// Per-content-object read plans in content-address order.
    pub objects: Vec<FetchObjectPlan>,
}

/// Canonical fetch-plan bytes and content-addressed identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchPlanArtifact {
    /// Parsed deterministic plan.
    pub plan: FetchPlan,
    /// Exact canonical compact JSON bytes.
    pub body: Vec<u8>,
    /// SHA-256 of exact canonical plan bytes.
    pub sha256: String,
}

#[derive(Clone, Debug)]
struct AtomicSlice {
    object: ContentObjectRef,
    object_offset: u64,
    length: u64,
    logical_member_id: String,
    extent_ordinal: u32,
    member_offset: u64,
}

#[derive(Debug)]
struct RangeBuilder {
    offset: u64,
    end: u64,
    last_selected_end: u64,
    requested_bytes: u64,
    slices: Vec<FetchSlice>,
}

/// Plans bounded exact Range reads for a finite selected member set.
///
/// Exact or overlapping physical aliases are fetched once. Adjacent pack
/// members are coalesced up to the destination range limit; unrequested gaps
/// are admitted only when both the gap and amplification bounds permit it.
///
/// # Errors
///
/// Returns an error for malformed policy, duplicate logical identity, invalid
/// storage ranges, arithmetic overflow, or amplification outside policy.
pub fn plan_member_fetches(
    members: &[FetchMember],
    policy: &FetchPlanPolicy,
) -> Result<FetchPlanArtifact, IndexError> {
    validate_policy(policy)?;
    if members.is_empty() || members.len() > MAX_FETCH_MEMBERS {
        return Err(IndexError::InvalidInput(format!(
            "fetch member count must be between 1 and {MAX_FETCH_MEMBERS}"
        )));
    }
    let mut observed_members = HashSet::with_capacity(members.len());
    let mut selected_logical_bytes = 0_u64;
    let mut slices_by_object: BTreeMap<ContentObjectRef, Vec<AtomicSlice>> = BTreeMap::new();
    for member in members {
        if member.logical_member_id.is_empty()
            || member.logical_member_id.len() > 192
            || !observed_members.insert(member.logical_member_id.as_str())
        {
            return Err(IndexError::InvalidInput(format!(
                "fetch member {:?} has invalid or duplicate identity",
                member.logical_member_id
            )));
        }
        selected_logical_bytes = selected_logical_bytes
            .checked_add(member.logical_bytes)
            .ok_or_else(|| {
                IndexError::InvalidInput("selected logical bytes overflow".to_owned())
            })?;
        flatten_member(member, policy.maximum_range_bytes, &mut slices_by_object)?;
    }

    let mut objects = Vec::with_capacity(slices_by_object.len());
    for (object, mut slices) in slices_by_object {
        slices.sort_by(|left, right| {
            left.object_offset
                .cmp(&right.object_offset)
                .then_with(|| left.length.cmp(&right.length))
                .then_with(|| left.logical_member_id.cmp(&right.logical_member_id))
                .then_with(|| left.extent_ordinal.cmp(&right.extent_ordinal))
                .then_with(|| left.member_offset.cmp(&right.member_offset))
        });
        objects.push(plan_object(object, slices, policy)?);
    }

    let unique_requested_bytes = checked_sum(
        objects.iter().map(|object| object.requested_bytes),
        "fetch requested bytes",
    )?;
    let fetched_bytes = checked_sum(
        objects.iter().map(|object| object.fetched_bytes),
        "fetch response bytes",
    )?;
    let request_count = objects.iter().try_fold(0_u64, |total, object| {
        total
            .checked_add(u64::try_from(object.reads.len()).map_err(|error| {
                IndexError::InvalidInput(format!("fetch request count conversion: {error}"))
            })?)
            .ok_or_else(|| IndexError::InvalidInput("fetch request count overflow".to_owned()))
    })?;
    let fetch_amplification_bps = if unique_requested_bytes == 0 {
        if fetched_bytes != 0 {
            return Err(IndexError::InvalidInput(
                "zero-byte selection unexpectedly requires provider bytes".to_owned(),
            ));
        }
        0
    } else {
        ratio_bps(fetched_bytes, unique_requested_bytes)?
    };
    if fetch_amplification_bps > policy.maximum_fetch_amplification_bps {
        return Err(IndexError::InvalidInput(
            "planned fetch amplification exceeds frozen policy".to_owned(),
        ));
    }
    let policy_digest = canonical_digest(b"carrack-backup-fetch-policy/v1", policy)?;
    let plan = FetchPlan {
        schema: crate::FETCH_PLAN_SCHEMA.to_owned(),
        policy_digest,
        selected_member_count: u64::try_from(members.len()).map_err(|error| {
            IndexError::InvalidInput(format!("selected member count conversion: {error}"))
        })?,
        selected_logical_bytes,
        unique_requested_bytes,
        fetched_bytes,
        fetch_amplification_bps,
        request_count,
        objects,
    };
    let body = canonical_bytes(&plan)?;
    Ok(FetchPlanArtifact {
        sha256: body_sha256(&body),
        plan,
        body,
    })
}

fn validate_policy(policy: &FetchPlanPolicy) -> Result<(), IndexError> {
    if policy.schema != crate::FETCH_PLAN_POLICY_SCHEMA {
        return Err(IndexError::InvalidPolicy(format!(
            "unsupported fetch policy schema {:?}",
            policy.schema
        )));
    }
    crate::writer::validate_token("destination_generation", &policy.destination_generation)?;
    validate_sha256(
        "destination capability digest",
        &policy.destination_capability_digest,
    )?;
    if policy.maximum_range_bytes == 0
        || policy.maximum_coalescing_gap_bytes > policy.maximum_range_bytes
        || !(10_000..=MAX_FETCH_AMPLIFICATION_BPS).contains(&policy.maximum_fetch_amplification_bps)
    {
        return Err(IndexError::InvalidPolicy(
            "fetch range, gap, or amplification bounds are invalid".to_owned(),
        ));
    }
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "all closed member-location variants are validated beside their exact flattening"
)]
fn flatten_member(
    member: &FetchMember,
    maximum_range_bytes: u64,
    slices_by_object: &mut BTreeMap<ContentObjectRef, Vec<AtomicSlice>>,
) -> Result<(), IndexError> {
    match &member.storage {
        MemberStorageLocation::Empty => {
            if member.logical_bytes != 0 {
                return Err(IndexError::InvalidInput(format!(
                    "empty fetch member {:?} has non-zero logical bytes",
                    member.logical_member_id
                )));
            }
            Ok(())
        }
        MemberStorageLocation::Standalone { object } => {
            if member.logical_bytes == 0 {
                return Err(IndexError::InvalidInput(format!(
                    "standalone fetch member {:?} is unexpectedly empty",
                    member.logical_member_id
                )));
            }
            validate_object(object)?;
            if object.stored_bytes != member.logical_bytes {
                return Err(IndexError::InvalidInput(format!(
                    "standalone fetch member {:?} length does not match its object",
                    member.logical_member_id
                )));
            }
            split_extent(
                member,
                object,
                0,
                0,
                member.logical_bytes,
                0,
                maximum_range_bytes,
                slices_by_object,
            )
        }
        MemberStorageLocation::PackRange {
            object,
            offset,
            length,
        } => {
            if member.logical_bytes == 0 {
                return Err(IndexError::InvalidInput(format!(
                    "pack fetch member {:?} is unexpectedly empty",
                    member.logical_member_id
                )));
            }
            validate_object(object)?;
            validate_stored_range(object, *offset, *length)?;
            if *length != member.logical_bytes {
                return Err(IndexError::InvalidInput(format!(
                    "pack fetch member {:?} length does not match logical bytes",
                    member.logical_member_id
                )));
            }
            split_extent(
                member,
                object,
                *offset,
                0,
                *length,
                0,
                maximum_range_bytes,
                slices_by_object,
            )
        }
        MemberStorageLocation::OrderedExtents { extents } => {
            if member.logical_bytes == 0 || extents.is_empty() {
                return Err(IndexError::InvalidInput(format!(
                    "extent fetch member {:?} has no extents",
                    member.logical_member_id
                )));
            }
            let mut member_offset = 0_u64;
            for (ordinal, extent) in extents.iter().enumerate() {
                validate_object(&extent.object)?;
                validate_stored_range(&extent.object, extent.offset, extent.length)?;
                split_extent(
                    member,
                    &extent.object,
                    extent.offset,
                    member_offset,
                    extent.length,
                    u32::try_from(ordinal).map_err(|error| {
                        IndexError::InvalidInput(format!("fetch extent ordinal: {error}"))
                    })?,
                    maximum_range_bytes,
                    slices_by_object,
                )?;
                member_offset = member_offset.checked_add(extent.length).ok_or_else(|| {
                    IndexError::InvalidInput("fetch extent member offset overflow".to_owned())
                })?;
            }
            if member_offset != member.logical_bytes {
                return Err(IndexError::InvalidInput(format!(
                    "extent fetch member {:?} does not cover logical bytes",
                    member.logical_member_id
                )));
            }
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn split_extent(
    member: &FetchMember,
    object: &ContentObjectRef,
    object_offset: u64,
    member_offset: u64,
    length: u64,
    extent_ordinal: u32,
    maximum_range_bytes: u64,
    slices_by_object: &mut BTreeMap<ContentObjectRef, Vec<AtomicSlice>>,
) -> Result<(), IndexError> {
    let mut consumed = 0_u64;
    while consumed < length {
        let chunk = maximum_range_bytes.min(length - consumed);
        slices_by_object
            .entry(object.clone())
            .or_default()
            .push(AtomicSlice {
                object: object.clone(),
                object_offset: object_offset.checked_add(consumed).ok_or_else(|| {
                    IndexError::InvalidInput("fetch object offset overflow".to_owned())
                })?,
                length: chunk,
                logical_member_id: member.logical_member_id.clone(),
                extent_ordinal,
                member_offset: member_offset.checked_add(consumed).ok_or_else(|| {
                    IndexError::InvalidInput("fetch member offset overflow".to_owned())
                })?,
            });
        consumed = consumed
            .checked_add(chunk)
            .ok_or_else(|| IndexError::InvalidInput("fetch chunk offset overflow".to_owned()))?;
    }
    Ok(())
}

fn plan_object(
    object: ContentObjectRef,
    slices: Vec<AtomicSlice>,
    policy: &FetchPlanPolicy,
) -> Result<FetchObjectPlan, IndexError> {
    let mut reads = Vec::new();
    let mut builder: Option<RangeBuilder> = None;
    for mut slice in slices {
        if slice.object != object {
            return Err(IndexError::InvalidInput(
                "fetch slice changed content object during grouping".to_owned(),
            ));
        }
        if let Some(current) = &mut builder
            && try_merge_slice(current, &mut slice, policy)?
        {
            continue;
        }
        if builder.is_some() {
            reads.push(finish_range(builder.take().expect("builder is present"))?);
        }
        let slice_end = slice
            .object_offset
            .checked_add(slice.length)
            .ok_or_else(|| IndexError::InvalidInput("fetch slice end overflow".to_owned()))?;
        builder = Some(RangeBuilder {
            offset: slice.object_offset,
            end: slice_end,
            last_selected_end: slice_end,
            requested_bytes: slice.length,
            slices: vec![FetchSlice {
                logical_member_id: slice.logical_member_id,
                extent_ordinal: slice.extent_ordinal,
                member_offset: slice.member_offset,
                read_offset: 0,
                length: slice.length,
            }],
        });
    }
    if let Some(current) = builder {
        reads.push(finish_range(current)?);
    }
    let requested_bytes = checked_sum(
        reads.iter().map(|read| read.requested_bytes),
        "object requested bytes",
    )?;
    let fetched_bytes = checked_sum(reads.iter().map(|read| read.length), "object fetched bytes")?;
    Ok(FetchObjectPlan {
        object,
        requested_bytes,
        fetched_bytes,
        reads,
    })
}

/// Adds all or the largest admissible prefix of `slice` to one active read.
/// Returns true only when the complete slice was consumed.
fn try_merge_slice(
    current: &mut RangeBuilder,
    slice: &mut AtomicSlice,
    policy: &FetchPlanPolicy,
) -> Result<bool, IndexError> {
    let slice_end = slice
        .object_offset
        .checked_add(slice.length)
        .ok_or_else(|| IndexError::InvalidInput("fetch slice end overflow".to_owned()))?;
    let gap = slice.object_offset.saturating_sub(current.end);
    let candidate_end = current.end.max(slice_end);
    let candidate_length = candidate_end
        .checked_sub(current.offset)
        .ok_or_else(|| IndexError::InvalidInput("fetch candidate length underflow".to_owned()))?;
    let new_requested =
        slice_end.saturating_sub(current.last_selected_end.max(slice.object_offset));
    let candidate_requested = current
        .requested_bytes
        .checked_add(new_requested)
        .ok_or_else(|| IndexError::InvalidInput("fetch requested bytes overflow".to_owned()))?;
    if gap <= policy.maximum_coalescing_gap_bytes
        && candidate_length <= policy.maximum_range_bytes
        && ratio_bps(candidate_length, candidate_requested)?
            <= policy.maximum_fetch_amplification_bps
    {
        extend_range(current, slice, slice_end, candidate_requested)?;
        return Ok(true);
    }
    if gap > policy.maximum_coalescing_gap_bytes || candidate_length <= policy.maximum_range_bytes {
        return Ok(false);
    }
    let range_limit = current
        .offset
        .checked_add(policy.maximum_range_bytes)
        .ok_or_else(|| IndexError::InvalidInput("fetch range limit overflow".to_owned()))?;
    if slice.object_offset >= range_limit {
        return Ok(false);
    }
    let prefix_end = slice_end.min(range_limit);
    let prefix_length = prefix_end
        .checked_sub(slice.object_offset)
        .ok_or_else(|| IndexError::InvalidInput("fetch split prefix underflow".to_owned()))?;
    let prefix_candidate_end = current.end.max(prefix_end);
    let prefix_candidate_length = prefix_candidate_end
        .checked_sub(current.offset)
        .ok_or_else(|| {
            IndexError::InvalidInput("fetch split candidate length underflow".to_owned())
        })?;
    let prefix_new_requested =
        prefix_end.saturating_sub(current.last_selected_end.max(slice.object_offset));
    let prefix_candidate_requested = current
        .requested_bytes
        .checked_add(prefix_new_requested)
        .ok_or_else(|| {
            IndexError::InvalidInput("fetch split requested bytes overflow".to_owned())
        })?;
    if ratio_bps(prefix_candidate_length, prefix_candidate_requested)?
        > policy.maximum_fetch_amplification_bps
    {
        return Ok(false);
    }
    let mut prefix = slice.clone();
    prefix.length = prefix_length;
    extend_range(current, &prefix, prefix_end, prefix_candidate_requested)?;
    slice.object_offset = slice
        .object_offset
        .checked_add(prefix_length)
        .ok_or_else(|| IndexError::InvalidInput("fetch split object offset overflow".to_owned()))?;
    slice.member_offset = slice
        .member_offset
        .checked_add(prefix_length)
        .ok_or_else(|| IndexError::InvalidInput("fetch split member offset overflow".to_owned()))?;
    slice.length = slice
        .length
        .checked_sub(prefix_length)
        .ok_or_else(|| IndexError::InvalidInput("fetch split length underflow".to_owned()))?;
    Ok(slice.length == 0)
}

fn extend_range(
    current: &mut RangeBuilder,
    slice: &AtomicSlice,
    slice_end: u64,
    requested_bytes: u64,
) -> Result<(), IndexError> {
    current.slices.push(fetch_slice(slice, current.offset)?);
    current.end = current.end.max(slice_end);
    current.last_selected_end = current.last_selected_end.max(slice_end);
    current.requested_bytes = requested_bytes;
    Ok(())
}

fn fetch_slice(slice: &AtomicSlice, range_offset: u64) -> Result<FetchSlice, IndexError> {
    Ok(FetchSlice {
        logical_member_id: slice.logical_member_id.clone(),
        extent_ordinal: slice.extent_ordinal,
        member_offset: slice.member_offset,
        read_offset: slice
            .object_offset
            .checked_sub(range_offset)
            .ok_or_else(|| {
                IndexError::InvalidInput("fetch slice precedes its response".to_owned())
            })?,
        length: slice.length,
    })
}

fn finish_range(mut builder: RangeBuilder) -> Result<FetchRangePlan, IndexError> {
    builder.slices.sort_by(|left, right| {
        left.logical_member_id
            .cmp(&right.logical_member_id)
            .then_with(|| left.extent_ordinal.cmp(&right.extent_ordinal))
            .then_with(|| left.member_offset.cmp(&right.member_offset))
    });
    Ok(FetchRangePlan {
        offset: builder.offset,
        length: builder
            .end
            .checked_sub(builder.offset)
            .ok_or_else(|| IndexError::InvalidInput("fetch range length underflow".to_owned()))?,
        requested_bytes: builder.requested_bytes,
        slices: builder.slices,
    })
}

fn validate_object(object: &ContentObjectRef) -> Result<(), IndexError> {
    validate_sha256("fetch object sha256", &object.stored_sha256)?;
    validate_sha256(
        "fetch remote identity digest",
        &object.remote_identity_digest,
    )?;
    if object.stored_bytes == 0 {
        return Err(IndexError::InvalidInput(
            "fetch content object must be non-empty".to_owned(),
        ));
    }
    Ok(())
}

fn validate_stored_range(
    object: &ContentObjectRef,
    offset: u64,
    length: u64,
) -> Result<(), IndexError> {
    if length == 0
        || offset
            .checked_add(length)
            .is_none_or(|end| end > object.stored_bytes)
    {
        return Err(IndexError::InvalidInput(format!(
            "fetch range is outside content object {}",
            object.stored_sha256
        )));
    }
    Ok(())
}

fn ratio_bps(numerator: u64, denominator: u64) -> Result<u32, IndexError> {
    if denominator == 0 {
        return Err(IndexError::InvalidInput(
            "fetch amplification denominator is zero".to_owned(),
        ));
    }
    let scaled = u128::from(numerator)
        .checked_mul(10_000)
        .ok_or_else(|| IndexError::InvalidInput("fetch amplification overflow".to_owned()))?;
    let rounded = scaled
        .checked_add(u128::from(denominator) - 1)
        .ok_or_else(|| {
            IndexError::InvalidInput("fetch amplification rounding overflow".to_owned())
        })?
        / u128::from(denominator);
    u32::try_from(rounded)
        .map_err(|error| IndexError::InvalidInput(format!("fetch amplification: {error}")))
}

fn checked_sum(mut values: impl Iterator<Item = u64>, context: &str) -> Result<u64, IndexError> {
    values.try_fold(0_u64, |total, value| {
        total
            .checked_add(value)
            .ok_or_else(|| IndexError::InvalidInput(format!("{context} overflow")))
    })
}
