use crate::footer::{footer_length_for_members, footer_length_from_parts, footer_member_length};
use crate::hash::{body_sha256, canonical_bytes, canonical_digest, validate_sha256};
use crate::{
    EmptyMemberPlan, ExtentObjectPlan, LEGACY_PHYSICAL_PLAN_SCHEMA, PHYSICAL_PLAN_POLICY_SCHEMA,
    PHYSICAL_PLAN_SCHEMA, PHYSICAL_PLANNER_REVISION_V3, PHYSICAL_PLANNER_REVISION_V4,
    PHYSICAL_PLANNER_REVISION_V5, PackError, PackMemberPlan, PackPlan, PhysicalPlan,
    PhysicalPlanArtifact, PhysicalPlanPolicy, PhysicalPlanRequest, RAW_PACK_FORMAT_REVISION,
    RAW_PACK_HEADER_BYTES, RAW_PACK_TRAILER_BYTES, StandaloneObjectPlan,
};
use carrack_backup_index::{LOGICAL_MEMBER_SCHEMA, LogicalMemberRecord};
use carrack_backup_layout::ScalarValue;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashSet};

const MAX_PLANNED_MEMBERS: usize = 1_000_000;
const MAX_PACK_MEMBERS: u32 = 65_536;
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SegmentKey {
    pack_affinity_tuple: Vec<ScalarValue>,
    usage_batch_tuple: Vec<ScalarValue>,
    batch_segment_digest: String,
}

struct Segment {
    key: SegmentKey,
    records: Vec<LogicalMemberRecord>,
}

#[derive(Clone)]
struct PackBuilder {
    pack_affinity_tuple: Vec<ScalarValue>,
    members: Vec<PackMemberPlan>,
    member_payload_bytes: u64,
    footer_entry_bytes: u64,
    usage_batches: BTreeSet<Vec<ScalarValue>>,
    batch_segment_digests: Vec<String>,
    observed_batch_segments: BTreeSet<String>,
}

#[derive(Serialize)]
struct PackPlanIdentity<'a> {
    pack_affinity_tuple: &'a [ScalarValue],
    batch_segment_digests: &'a [String],
    members: &'a [PackMemberPlan],
    member_payload_bytes: u64,
    footer_bytes: u64,
    complete_pack_bytes: u64,
}

/// Deterministically plans standalone objects, ordered extents, and aggregate
/// raw packs for one exact finite set of newly introduced logical members.
///
/// The planner never reads member bodies or calls provider code. Existing
/// accepted locations are excluded by the control task before this function
/// and remain immutable.
///
/// # Errors
///
/// Returns an error for invalid identities, malformed or duplicate records,
/// member-root drift, unsafe policy/capability combinations, arithmetic
/// overflow, or a member that cannot satisfy destination object limits.
pub fn plan_physical_members(
    request: &PhysicalPlanRequest,
) -> Result<PhysicalPlanArtifact, PackError> {
    validate_request(request)?;
    let policy_digest = canonical_digest(b"carrack-backup-physical-policy/v1", &request.policy)?;
    let mut records = request.new_members.clone();
    records.sort_by(|left, right| left.logical_member_id.cmp(&right.logical_member_id));
    validate_records(&records)?;
    if request.policy.planner_revision != PHYSICAL_PLANNER_REVISION_V5
        && records.iter().any(|record| record.bytes == 0)
    {
        return Err(PackError::InvalidInput(
            "empty logical members require physical planner v5".to_owned(),
        ));
    }
    let new_member_root = canonical_digest(b"carrack-backup-physical-new-members/v1", &records)?;
    if new_member_root != request.expected_new_member_root {
        return Err(PackError::InvalidInput(
            "exact new-member root does not match planner input".to_owned(),
        ));
    }

    let mut empty_members = Vec::new();
    let mut standalone_objects = Vec::new();
    let mut extent_objects = Vec::new();
    let mut pack_candidates = Vec::new();
    for record in records.iter().cloned() {
        if record.bytes == 0 {
            empty_members.push(EmptyMemberPlan {
                logical_member_id: record.logical_member_id,
                sha256: record.sha256,
            });
        } else if record.bytes > request.policy.destination.maximum_object_bytes {
            extent_objects.extend(plan_extents(
                &record,
                request.policy.destination.maximum_object_bytes,
            )?);
        } else if mandatory_standalone(&record, &request.policy) {
            standalone_objects.push(standalone_plan(&record));
        } else {
            pack_candidates.push(record);
        }
    }
    let segments = build_segments(pack_candidates);
    let mut packs = Vec::new();
    plan_segments(
        segments,
        &request.policy,
        &mut standalone_objects,
        &mut packs,
    )?;
    standalone_objects.sort_by(|left, right| left.logical_member_id.cmp(&right.logical_member_id));
    extent_objects.sort_by(|left, right| {
        left.logical_member_id
            .cmp(&right.logical_member_id)
            .then_with(|| left.ordinal.cmp(&right.ordinal))
    });

    let standalone_content_object_count = standalone_objects
        .iter()
        .map(|object| (object.sha256.as_str(), object.bytes))
        .collect::<BTreeSet<_>>()
        .len();
    let content_object_count = standalone_content_object_count
        .checked_add(extent_objects.len())
        .and_then(|count| count.checked_add(packs.len()))
        .ok_or_else(|| PackError::InvalidInput("content object count overflow".to_owned()))?;
    empty_members.sort_by(|left, right| left.logical_member_id.cmp(&right.logical_member_id));
    let plan = PhysicalPlan {
        schema: if request.policy.planner_revision == PHYSICAL_PLANNER_REVISION_V5 {
            PHYSICAL_PLAN_SCHEMA
        } else {
            LEGACY_PHYSICAL_PLAN_SCHEMA
        }
        .to_owned(),
        logical_root_sha256: request.logical_root_sha256.clone(),
        predecessor_replica_root_sha256: request.predecessor_replica_root_sha256.clone(),
        new_member_root,
        policy_digest,
        new_member_count: u64::try_from(records.len()).map_err(|error| {
            PackError::InvalidInput(format!("new member count conversion: {error}"))
        })?,
        new_logical_bytes: sum_logical_bytes(&records)?,
        content_object_count: u64::try_from(content_object_count).map_err(|error| {
            PackError::InvalidInput(format!("content object count conversion: {error}"))
        })?,
        empty_members,
        standalone_objects,
        extent_objects,
        packs,
    };
    let body = canonical_bytes(&plan)?;
    Ok(PhysicalPlanArtifact {
        sha256: body_sha256(&body),
        plan,
        body,
    })
}

/// Computes the canonical root expected by [`PhysicalPlanRequest`].
///
/// Input order does not affect the result. The exact validated logical records
/// remain part of the root, so metadata drift cannot silently reuse a plan.
///
/// # Errors
///
/// Returns an error when a record is malformed, duplicated, or carries an
/// inconsistent semantic segment identity.
pub fn physical_new_member_root(records: &[LogicalMemberRecord]) -> Result<String, PackError> {
    let mut ordered = records.to_vec();
    ordered.sort_by(|left, right| left.logical_member_id.cmp(&right.logical_member_id));
    validate_records(&ordered)?;
    canonical_digest(b"carrack-backup-physical-new-members/v1", &ordered)
}

fn validate_request(request: &PhysicalPlanRequest) -> Result<(), PackError> {
    validate_sha256("logical root sha256", &request.logical_root_sha256)?;
    validate_sha256(
        "expected new member root",
        &request.expected_new_member_root,
    )?;
    if let Some(predecessor) = &request.predecessor_replica_root_sha256 {
        validate_sha256("predecessor replica root sha256", predecessor)?;
    }
    if request.new_members.is_empty() || request.new_members.len() > MAX_PLANNED_MEMBERS {
        return Err(PackError::InvalidInput(format!(
            "new member count must be between 1 and {MAX_PLANNED_MEMBERS}"
        )));
    }
    validate_policy(&request.policy)
}

fn validate_policy(policy: &PhysicalPlanPolicy) -> Result<(), PackError> {
    if policy.schema != PHYSICAL_PLAN_POLICY_SCHEMA {
        return Err(PackError::InvalidInput(format!(
            "unsupported physical-plan policy schema {:?}",
            policy.schema
        )));
    }
    for (name, value) in [
        ("planner_revision", policy.planner_revision.as_str()),
        ("packer_revision", policy.packer_revision.as_str()),
        (
            "destination_generation",
            policy.destination.generation.as_str(),
        ),
    ] {
        validate_token(name, value)?;
    }
    validate_sha256(
        "destination capability digest",
        &policy.destination.capability_digest,
    )?;
    if policy.packer_revision != RAW_PACK_FORMAT_REVISION {
        return Err(PackError::InvalidInput(
            "physical policy must pin the supported raw-pack revision".to_owned(),
        ));
    }
    if !matches!(
        policy.planner_revision.as_str(),
        PHYSICAL_PLANNER_REVISION_V3 | PHYSICAL_PLANNER_REVISION_V4 | PHYSICAL_PLANNER_REVISION_V5
    ) {
        return Err(PackError::InvalidInput(
            "physical policy pins an unsupported planner revision".to_owned(),
        ));
    }
    if policy.target_pack_bytes == 0
        || policy.target_pack_bytes > policy.maximum_pack_bytes
        || policy.maximum_pack_bytes > policy.destination.maximum_object_bytes
        || policy.maximum_pack_members == 0
        || policy.maximum_pack_members > MAX_PACK_MEMBERS
        || policy.standalone_threshold_bytes == 0
        || policy.standalone_threshold_bytes > policy.destination.maximum_object_bytes
    {
        return Err(PackError::InvalidInput(
            "physical pack size, member, threshold, or range bounds are invalid".to_owned(),
        ));
    }
    let minimum_pack_bytes = RAW_PACK_HEADER_BYTES
        .checked_add(RAW_PACK_TRAILER_BYTES)
        .and_then(|bytes| bytes.checked_add(256))
        .ok_or_else(|| PackError::InvalidInput("minimum pack size overflow".to_owned()))?;
    if policy.maximum_pack_bytes < minimum_pack_bytes {
        return Err(PackError::InvalidInput(
            "maximum pack bytes cannot contain bounded format metadata".to_owned(),
        ));
    }
    if policy.allow_cross_usage_batch_packs && !policy.destination.exact_range_reads {
        return Err(PackError::InvalidInput(
            "cross-usage-batch packs require verified exact range reads".to_owned(),
        ));
    }
    match (
        policy.destination.exact_range_reads,
        policy.destination.maximum_range_bytes,
    ) {
        (true, Some(maximum_range_bytes))
            if maximum_range_bytes > 0
                && maximum_range_bytes <= policy.destination.maximum_object_bytes => {}
        (false, None) => {}
        _ => {
            return Err(PackError::InvalidInput(
                "destination Range support and maximum bytes are inconsistent".to_owned(),
            ));
        }
    }
    Ok(())
}

fn validate_token(name: &str, value: &str) -> Result<(), PackError> {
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
        return Err(PackError::InvalidInput(format!(
            "{name} must be a bounded lowercase stable identifier"
        )));
    }
    Ok(())
}

fn validate_records(records: &[LogicalMemberRecord]) -> Result<(), PackError> {
    let mut observed = HashSet::new();
    let mut segments = BTreeMap::new();
    let mut usage_affinities = BTreeMap::new();
    for record in records {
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
            return Err(PackError::InvalidInput(format!(
                "logical member {:?} violates the physical-planner contract",
                record.logical_member_id
            )));
        }
        let mut access_names = BTreeSet::new();
        if record.access_keys.iter().any(|key| {
            key.name.is_empty()
                || key.exact_match_tuple.is_empty()
                || !access_names.insert(key.name.as_str())
        }) {
            return Err(PackError::InvalidInput(format!(
                "logical member {:?} has malformed access keys",
                record.logical_member_id
            )));
        }
        for (name, digest) in [
            ("logical member sha256", record.sha256.as_str()),
            (
                "logical member batch segment digest",
                record.batch_segment_digest.as_str(),
            ),
            (
                "logical member layout spec digest",
                record.layout_spec_digest.as_str(),
            ),
        ] {
            validate_sha256(name, digest)?;
        }
        if record.bytes == 0 && record.sha256 != EMPTY_SHA256 {
            return Err(PackError::InvalidInput(format!(
                "empty logical member {:?} does not carry SHA-256(empty)",
                record.logical_member_id
            )));
        }
        if !observed.insert(record.logical_member_id.as_str()) {
            return Err(PackError::InvalidInput(format!(
                "duplicate logical member {:?}",
                record.logical_member_id
            )));
        }
        let segment_identity = (
            record.usage_batch_tuple.clone(),
            record.pack_affinity_tuple.clone(),
        );
        if segments
            .insert(
                record.batch_segment_digest.clone(),
                segment_identity.clone(),
            )
            .is_some_and(|previous| previous != segment_identity)
        {
            return Err(PackError::InvalidInput(format!(
                "batch segment {:?} has inconsistent usage or affinity",
                record.batch_segment_digest
            )));
        }
        if usage_affinities
            .insert(
                record.usage_batch_tuple.clone(),
                record.pack_affinity_tuple.clone(),
            )
            .is_some_and(|previous| previous != record.pack_affinity_tuple)
        {
            return Err(PackError::InvalidInput(format!(
                "usage batch for member {:?} crosses pack affinities",
                record.logical_member_id
            )));
        }
    }
    Ok(())
}

fn mandatory_standalone(record: &LogicalMemberRecord, policy: &PhysicalPlanPolicy) -> bool {
    record.bytes >= policy.standalone_threshold_bytes
        || (policy.honor_standalone_hints && record.standalone_hint)
}

fn standalone_plan(record: &LogicalMemberRecord) -> StandaloneObjectPlan {
    StandaloneObjectPlan {
        logical_member_id: record.logical_member_id.clone(),
        bytes: record.bytes,
        sha256: record.sha256.clone(),
    }
}

fn plan_extents(
    record: &LogicalMemberRecord,
    maximum_object_bytes: u64,
) -> Result<Vec<ExtentObjectPlan>, PackError> {
    if maximum_object_bytes == 0 {
        return Err(PackError::InvalidInput(
            "destination maximum object bytes must be positive".to_owned(),
        ));
    }
    let mut extents = Vec::new();
    let mut offset = 0_u64;
    while offset < record.bytes {
        let length = maximum_object_bytes.min(record.bytes - offset);
        let ordinal = u32::try_from(extents.len()).map_err(|error| {
            PackError::InvalidInput(format!("extent ordinal conversion: {error}"))
        })?;
        let extent_plan_digest = canonical_digest(
            b"carrack-backup-member-extent-plan/v1",
            &(
                record.logical_member_id.as_str(),
                record.sha256.as_str(),
                ordinal,
                offset,
                length,
            ),
        )?;
        extents.push(ExtentObjectPlan {
            logical_member_id: record.logical_member_id.clone(),
            ordinal,
            source_offset: offset,
            length,
            extent_plan_digest,
        });
        offset = offset
            .checked_add(length)
            .ok_or_else(|| PackError::InvalidInput("extent offset overflow".to_owned()))?;
    }
    Ok(extents)
}

#[cfg(feature = "writer")]
pub(crate) fn validate_extent_plan(
    plan: &ExtentObjectPlan,
    source: &LogicalMemberRecord,
) -> Result<(), PackError> {
    validate_records(std::slice::from_ref(source))?;
    validate_sha256("extent plan digest", &plan.extent_plan_digest)?;
    let end = plan
        .source_offset
        .checked_add(plan.length)
        .ok_or_else(|| PackError::InvalidInput("extent range overflow".to_owned()))?;
    if plan.logical_member_id != source.logical_member_id || plan.length == 0 || end > source.bytes
    {
        return Err(PackError::InvalidInput(
            "extent plan is outside its exact logical source".to_owned(),
        ));
    }
    let expected_digest = canonical_digest(
        b"carrack-backup-member-extent-plan/v1",
        &(
            source.logical_member_id.as_str(),
            source.sha256.as_str(),
            plan.ordinal,
            plan.source_offset,
            plan.length,
        ),
    )?;
    if plan.extent_plan_digest != expected_digest {
        return Err(PackError::InvalidInput(
            "extent plan digest does not match exact source range".to_owned(),
        ));
    }
    Ok(())
}

fn build_segments(records: Vec<LogicalMemberRecord>) -> Vec<Segment> {
    let mut grouped: BTreeMap<SegmentKey, Vec<LogicalMemberRecord>> = BTreeMap::new();
    for record in records {
        grouped
            .entry(SegmentKey {
                pack_affinity_tuple: record.pack_affinity_tuple.clone(),
                usage_batch_tuple: record.usage_batch_tuple.clone(),
                batch_segment_digest: record.batch_segment_digest.clone(),
            })
            .or_default()
            .push(record);
    }
    grouped
        .into_iter()
        .map(|(key, mut records)| {
            records.sort_by(|left, right| {
                left.batch_sort_tuple
                    .cmp(&right.batch_sort_tuple)
                    .then_with(|| left.logical_member_id.cmp(&right.logical_member_id))
            });
            Segment { key, records }
        })
        .collect()
}

fn plan_segments(
    segments: Vec<Segment>,
    policy: &PhysicalPlanPolicy,
    standalone_objects: &mut Vec<StandaloneObjectPlan>,
    packs: &mut Vec<PackPlan>,
) -> Result<(), PackError> {
    let mut builder: Option<PackBuilder> = None;
    for segment in segments {
        if builder
            .as_ref()
            .is_some_and(|current| current.pack_affinity_tuple != segment.key.pack_affinity_tuple)
        {
            seal_builder(&mut builder, standalone_objects, packs)?;
        }

        for record in segment.records {
            if builder.is_none() {
                builder = Some(PackBuilder::new(segment.key.pack_affinity_tuple.clone()));
            }
            let added = builder
                .as_mut()
                .ok_or_else(|| PackError::InvalidInput("missing pack builder".to_owned()))?
                .try_add(&record, policy)?;
            if added {
                continue;
            }

            seal_builder(&mut builder, standalone_objects, packs)?;
            let mut next = PackBuilder::new(segment.key.pack_affinity_tuple.clone());
            if next.try_add(&record, policy)? {
                builder = Some(next);
            } else {
                standalone_objects.push(standalone_plan(&record));
            }
        }
    }
    seal_builder(&mut builder, standalone_objects, packs)
}

fn seal_builder(
    builder: &mut Option<PackBuilder>,
    standalone_objects: &mut Vec<StandaloneObjectPlan>,
    packs: &mut Vec<PackPlan>,
) -> Result<(), PackError> {
    if let Some(current) = builder.take()
        && !current.members.is_empty()
    {
        if current.members.len() == 1 {
            let member = &current.members[0];
            standalone_objects.push(StandaloneObjectPlan {
                logical_member_id: member.logical_member_id.clone(),
                bytes: member.length,
                sha256: member.sha256.clone(),
            });
        } else {
            packs.push(current.finish()?);
        }
    }
    Ok(())
}

impl PackBuilder {
    fn new(pack_affinity_tuple: Vec<ScalarValue>) -> Self {
        Self {
            pack_affinity_tuple,
            members: Vec::new(),
            member_payload_bytes: 0,
            footer_entry_bytes: 0,
            usage_batches: BTreeSet::new(),
            batch_segment_digests: Vec::new(),
            observed_batch_segments: BTreeSet::new(),
        }
    }

    fn try_add(
        &mut self,
        record: &LogicalMemberRecord,
        policy: &PhysicalPlanPolicy,
    ) -> Result<bool, PackError> {
        if self.pack_affinity_tuple != record.pack_affinity_tuple
            || self.members.len()
                >= usize::try_from(policy.maximum_pack_members).map_err(|error| {
                    PackError::InvalidInput(format!("pack member bound conversion: {error}"))
                })?
        {
            return Ok(false);
        }

        let introduces_usage_batch = !self.usage_batches.is_empty()
            && !self.usage_batches.contains(&record.usage_batch_tuple);
        if introduces_usage_batch
            && (!policy.allow_cross_usage_batch_packs || !policy.destination.exact_range_reads)
        {
            return Ok(false);
        }

        let offset = RAW_PACK_HEADER_BYTES
            .checked_add(self.member_payload_bytes)
            .ok_or_else(|| PackError::InvalidInput("pack member offset overflow".to_owned()))?;
        let logical_path_digest = canonical_digest(
            b"carrack-backup-logical-path/v1",
            record.logical_path.as_str(),
        )?;
        let member = PackMemberPlan {
            logical_member_id: record.logical_member_id.clone(),
            logical_path_digest,
            offset,
            length: record.bytes,
            sha256: record.sha256.clone(),
            batch_segment_digest: record.batch_segment_digest.clone(),
            usage_batch_tuple: record.usage_batch_tuple.clone(),
        };
        let member_payload_bytes = self
            .member_payload_bytes
            .checked_add(record.bytes)
            .ok_or_else(|| PackError::InvalidInput("pack payload length overflow".to_owned()))?;
        let footer_entry_bytes = self
            .footer_entry_bytes
            .checked_add(footer_member_length(&member)?)
            .ok_or_else(|| PackError::InvalidInput("footer entry length overflow".to_owned()))?;
        let member_count = self
            .members
            .len()
            .checked_add(1)
            .ok_or_else(|| PackError::InvalidInput("pack member count overflow".to_owned()))?;
        let footer_bytes =
            footer_length_from_parts(member_payload_bytes, footer_entry_bytes, member_count)?;
        let complete_pack_bytes = complete_pack_bytes(member_payload_bytes, footer_bytes)?;
        let exceeds_soft_target = match policy.planner_revision.as_str() {
            PHYSICAL_PLANNER_REVISION_V3 => {
                (introduces_usage_batch || self.usage_batches.len() > 1)
                    && complete_pack_bytes > policy.target_pack_bytes
            }
            PHYSICAL_PLANNER_REVISION_V4 | PHYSICAL_PLANNER_REVISION_V5 => {
                introduces_usage_batch && complete_pack_bytes > policy.target_pack_bytes
            }
            _ => {
                return Err(PackError::InvalidInput(
                    "physical policy pins an unsupported planner revision".to_owned(),
                ));
            }
        };
        if complete_pack_bytes > policy.maximum_pack_bytes
            || complete_pack_bytes > policy.destination.maximum_object_bytes
            || exceeds_soft_target
        {
            return Ok(false);
        }

        self.members.push(member);
        self.member_payload_bytes = member_payload_bytes;
        self.footer_entry_bytes = footer_entry_bytes;
        self.usage_batches.insert(record.usage_batch_tuple.clone());
        if self
            .observed_batch_segments
            .insert(record.batch_segment_digest.clone())
        {
            self.batch_segment_digests
                .push(record.batch_segment_digest.clone());
        }
        Ok(true)
    }

    fn finish(self) -> Result<PackPlan, PackError> {
        let footer_bytes = footer_length_for_members(&self.members, self.member_payload_bytes)?;
        let complete_pack_bytes = complete_pack_bytes(self.member_payload_bytes, footer_bytes)?;
        let mut plan = PackPlan {
            pack_plan_digest: String::new(),
            pack_affinity_tuple: self.pack_affinity_tuple,
            batch_segment_digests: self.batch_segment_digests,
            members: self.members,
            member_payload_bytes: self.member_payload_bytes,
            footer_bytes,
            complete_pack_bytes,
        };
        plan.pack_plan_digest = canonical_digest(
            b"carrack-backup-pack-plan/v1",
            &PackPlanIdentity {
                pack_affinity_tuple: &plan.pack_affinity_tuple,
                batch_segment_digests: &plan.batch_segment_digests,
                members: &plan.members,
                member_payload_bytes: plan.member_payload_bytes,
                footer_bytes: plan.footer_bytes,
                complete_pack_bytes: plan.complete_pack_bytes,
            },
        )?;
        Ok(plan)
    }
}

#[cfg(feature = "writer")]
pub(crate) fn validate_pack_plan(plan: &PackPlan) -> Result<(), PackError> {
    validate_sha256("pack plan digest", &plan.pack_plan_digest)?;
    if plan.pack_affinity_tuple.is_empty() || plan.members.is_empty() {
        return Err(PackError::InvalidInput(
            "pack plan must contain affinity and at least one member".to_owned(),
        ));
    }
    if plan.members.len() > usize::try_from(MAX_PACK_MEMBERS).unwrap_or(usize::MAX) {
        return Err(PackError::InvalidInput(
            "pack plan exceeds the format member limit".to_owned(),
        ));
    }

    let mut offset = RAW_PACK_HEADER_BYTES;
    let mut member_payload_bytes = 0_u64;
    let mut observed_ids = HashSet::new();
    let mut observed_segments = BTreeSet::new();
    let mut batch_segment_digests = Vec::new();
    for member in &plan.members {
        validate_sha256("logical path digest", &member.logical_path_digest)?;
        validate_sha256("pack member sha256", &member.sha256)?;
        validate_sha256("batch segment digest", &member.batch_segment_digest)?;
        if member.logical_member_id.is_empty()
            || member.logical_member_id.len() > 192
            || member.length == 0
            || member.offset != offset
            || member.usage_batch_tuple.is_empty()
            || !observed_ids.insert(member.logical_member_id.as_str())
        {
            return Err(PackError::InvalidInput(format!(
                "pack member {:?} violates ordered range invariants",
                member.logical_member_id
            )));
        }
        if observed_segments.insert(member.batch_segment_digest.clone()) {
            batch_segment_digests.push(member.batch_segment_digest.clone());
        }
        offset = offset
            .checked_add(member.length)
            .ok_or_else(|| PackError::InvalidInput("pack member offset overflow".to_owned()))?;
        member_payload_bytes = member_payload_bytes
            .checked_add(member.length)
            .ok_or_else(|| PackError::InvalidInput("pack member bytes overflow".to_owned()))?;
    }
    let footer_bytes = footer_length_for_members(&plan.members, member_payload_bytes)?;
    let complete_pack_bytes = complete_pack_bytes(member_payload_bytes, footer_bytes)?;
    if plan.member_payload_bytes != member_payload_bytes
        || plan.footer_bytes != footer_bytes
        || plan.complete_pack_bytes != complete_pack_bytes
        || plan.batch_segment_digests != batch_segment_digests
    {
        return Err(PackError::InvalidInput(
            "pack plan totals or ordered segment identities drifted".to_owned(),
        ));
    }
    let expected_digest = canonical_digest(
        b"carrack-backup-pack-plan/v1",
        &PackPlanIdentity {
            pack_affinity_tuple: &plan.pack_affinity_tuple,
            batch_segment_digests: &plan.batch_segment_digests,
            members: &plan.members,
            member_payload_bytes: plan.member_payload_bytes,
            footer_bytes: plan.footer_bytes,
            complete_pack_bytes: plan.complete_pack_bytes,
        },
    )?;
    if plan.pack_plan_digest != expected_digest {
        return Err(PackError::InvalidInput(
            "pack plan digest does not match exact plan fields".to_owned(),
        ));
    }
    Ok(())
}

pub(crate) fn complete_pack_bytes(
    member_payload_bytes: u64,
    footer_bytes: u64,
) -> Result<u64, PackError> {
    RAW_PACK_HEADER_BYTES
        .checked_add(member_payload_bytes)
        .and_then(|bytes| bytes.checked_add(footer_bytes))
        .and_then(|bytes| bytes.checked_add(RAW_PACK_TRAILER_BYTES))
        .ok_or_else(|| PackError::InvalidInput("complete pack length overflow".to_owned()))
}

fn sum_logical_bytes(records: &[LogicalMemberRecord]) -> Result<u64, PackError> {
    records.iter().try_fold(0_u64, |total, record| {
        total
            .checked_add(record.bytes)
            .ok_or_else(|| PackError::InvalidInput("logical byte total overflow".to_owned()))
    })
}
