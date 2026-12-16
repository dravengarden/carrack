use crate::model::{
    AccessKey, FieldRef, KeyTerm, LayoutError, LayoutPlan, LayoutRecord, LayoutSpec,
    MAX_ANNOTATIONS_PER_MEMBER, MAX_MEMBERS_PER_PLAN, MemberDescriptor, ScalarType, ScalarValue,
    StandaloneHint, Transform,
};
use crate::{LAYOUT_PLAN_SCHEMA, LAYOUT_RECORD_SCHEMA, LAYOUT_SCHEMA};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};

const NANOS_PER_HOUR: i64 = 3_600_000_000_000;
const NANOS_PER_DAY: i64 = 86_400_000_000_000;

/// Derives a source-neutral logical member ID from immutable identity fields.
///
/// # Errors
///
/// Returns an error only if canonical serialization unexpectedly fails.
pub fn logical_member_id(
    provider_id: &str,
    dataset_id: &str,
    logical_path: &str,
    sha256: &str,
) -> Result<String, LayoutError> {
    canonical_digest(
        b"carrack-logical-member/v1",
        &(provider_id, dataset_id, logical_path, sha256),
    )
}

/// Evaluates one exact member set under a validated declarative layout.
///
/// # Errors
///
/// Returns an error when the specification is invalid, a member is malformed
/// or outside its exact scope, annotations are incomplete, membership is
/// duplicated, totals overflow, or canonical encoding fails.
pub fn evaluate_layout(
    spec: &LayoutSpec,
    members: &[MemberDescriptor],
) -> Result<LayoutPlan, LayoutError> {
    validate_spec(spec)?;
    if members.is_empty() || members.len() > MAX_MEMBERS_PER_PLAN {
        return Err(LayoutError::InvalidMember(format!(
            "member count must be between 1 and {MAX_MEMBERS_PER_PLAN}"
        )));
    }

    let declared_annotations = annotation_types(spec);
    let mut normalized_members = Vec::with_capacity(members.len());
    let mut member_ids = HashSet::with_capacity(members.len());
    let mut total_logical_bytes = 0_u64;
    for member in members {
        let normalized = validate_and_normalize_member(spec, member, &declared_annotations)?;
        if !member_ids.insert(normalized.logical_member_id.clone()) {
            return Err(LayoutError::InvalidMember(format!(
                "duplicate logical_member_id {:?}",
                normalized.logical_member_id
            )));
        }
        total_logical_bytes = total_logical_bytes
            .checked_add(normalized.bytes)
            .ok_or_else(|| LayoutError::InvalidMember("total member bytes overflow".to_owned()))?;
        normalized_members.push(normalized);
    }
    normalized_members.sort_by(|left, right| left.logical_member_id.cmp(&right.logical_member_id));

    let layout_spec_digest = canonical_digest(b"carrack-backup-layout-spec/v1", spec)?;
    let member_root = canonical_digest(b"carrack-backup-layout-members/v1", &normalized_members)?;
    let mut records = Vec::with_capacity(normalized_members.len());
    for member in &normalized_members {
        records.push(evaluate_member(spec, member)?);
    }
    let record_root = canonical_digest(b"carrack-backup-layout-records/v1", &records)?;

    Ok(LayoutPlan {
        schema: LAYOUT_PLAN_SCHEMA.to_owned(),
        layout_spec_digest,
        member_root,
        record_root,
        late_members: spec.late_members,
        member_count: u64::try_from(records.len()).map_err(|error| {
            LayoutError::InvalidMember(format!("member count conversion failed: {error}"))
        })?,
        total_logical_bytes,
        records,
    })
}

/// Validates the self-contained canonical record portion of a frozen plan.
///
/// This check is suitable after deserialization. The accepted control-plane
/// record root remains the authority; successfully recomputing a caller-supplied
/// root does not grant lifecycle authority.
///
/// # Errors
///
/// Returns an error for unsupported schemas, inconsistent record scope,
/// malformed or duplicate ordering, count drift, or a record-root mismatch.
pub fn validate_layout_plan(layout: &LayoutPlan) -> Result<(), LayoutError> {
    if layout.schema != LAYOUT_PLAN_SCHEMA {
        return Err(LayoutError::InvalidMember(format!(
            "unsupported layout plan schema {:?}",
            layout.schema
        )));
    }
    let expected_count = u64::try_from(layout.records.len()).map_err(|error| {
        LayoutError::InvalidMember(format!("layout record count conversion: {error}"))
    })?;
    if layout.records.is_empty() || layout.member_count != expected_count {
        return Err(LayoutError::InvalidMember(
            "layout member count does not match non-empty records".to_owned(),
        ));
    }
    validate_layout_records(&layout.records)?;
    let record_root = canonical_digest(b"carrack-backup-layout-records/v1", &layout.records)?;
    if record_root != layout.record_root {
        return Err(LayoutError::InvalidMember(
            "layout record root does not match canonical records".to_owned(),
        ));
    }
    Ok(())
}

/// Validates that exact member descriptors are the membership frozen by a plan.
///
/// Annotation order is normalized before hashing because the evaluator freezes
/// annotations by stable numeric field ID.
///
/// # Errors
///
/// Returns an error for plan failure, duplicate or mismatched member identity,
/// byte-total overflow or drift, or a member-root mismatch.
pub fn validate_layout_members(
    layout: &LayoutPlan,
    members: &[MemberDescriptor],
) -> Result<(), LayoutError> {
    validate_layout_plan(layout)?;
    if members.len() != layout.records.len() {
        return Err(LayoutError::InvalidMember(
            "layout descriptor count does not match records".to_owned(),
        ));
    }
    let mut normalized = members.to_vec();
    for member in &mut normalized {
        member
            .annotations
            .sort_by_key(|annotation| annotation.field_id);
    }
    normalized.sort_by(|left, right| left.logical_member_id.cmp(&right.logical_member_id));
    if normalized
        .windows(2)
        .any(|pair| pair[0].logical_member_id == pair[1].logical_member_id)
    {
        return Err(LayoutError::InvalidMember(
            "layout descriptors contain duplicate member identity".to_owned(),
        ));
    }
    let total_bytes = normalized.iter().try_fold(0_u64, |total, member| {
        total.checked_add(member.bytes).ok_or_else(|| {
            LayoutError::InvalidMember("layout descriptor byte total overflow".to_owned())
        })
    })?;
    if total_bytes != layout.total_logical_bytes {
        return Err(LayoutError::InvalidMember(
            "layout descriptor byte total does not match plan".to_owned(),
        ));
    }
    if normalized
        .iter()
        .zip(&layout.records)
        .any(|(member, record)| member.logical_member_id != record.logical_member_id)
    {
        return Err(LayoutError::InvalidMember(
            "layout descriptor membership does not match records".to_owned(),
        ));
    }
    let member_root = canonical_digest(b"carrack-backup-layout-members/v1", &normalized)?;
    if member_root != layout.member_root {
        return Err(LayoutError::InvalidMember(
            "layout member root does not match exact descriptors".to_owned(),
        ));
    }
    Ok(())
}

fn validate_layout_records(records: &[LayoutRecord]) -> Result<(), LayoutError> {
    let first = &records[0];
    let mut previous_id: Option<&str> = None;
    for record in records {
        if record.schema != LAYOUT_RECORD_SCHEMA
            || record.provider_id != first.provider_id
            || record.source_dataset_id != first.source_dataset_id
            || record.provider_schema_id != first.provider_schema_id
            || record.layout_revision != first.layout_revision
        {
            return Err(LayoutError::InvalidMember(
                "layout records do not share one exact schema and revision scope".to_owned(),
            ));
        }
        if record.index_partition_tuple.is_empty()
            || record.usage_batch_tuple.is_empty()
            || record.pack_affinity_tuple.is_empty()
            || record.batch_sort_tuple.is_empty()
            || record.access_keys.is_empty()
        {
            return Err(LayoutError::InvalidMember(format!(
                "layout record {:?} has an empty canonical tuple",
                record.logical_member_id
            )));
        }
        if record.batch_sort_tuple.last()
            != Some(&ScalarValue::Utf8(record.logical_member_id.clone()))
        {
            return Err(LayoutError::InvalidMember(format!(
                "layout record {:?} does not end its sort key with member identity",
                record.logical_member_id
            )));
        }
        let mut access_names = HashSet::new();
        if record.access_keys.iter().any(|key| {
            key.name.is_empty()
                || key.exact_match_tuple.is_empty()
                || !access_names.insert(key.name.as_str())
        }) {
            return Err(LayoutError::InvalidMember(format!(
                "layout record {:?} has malformed access keys",
                record.logical_member_id
            )));
        }
        if previous_id.is_some_and(|previous| previous >= record.logical_member_id.as_str()) {
            return Err(LayoutError::InvalidMember(
                "layout records must be strictly ordered by unique member identity".to_owned(),
            ));
        }
        previous_id = Some(&record.logical_member_id);
    }
    Ok(())
}

pub(crate) fn validate_spec(spec: &LayoutSpec) -> Result<(), LayoutError> {
    if spec.schema != LAYOUT_SCHEMA {
        return Err(LayoutError::InvalidSpec(format!(
            "unsupported schema {:?}; expected {LAYOUT_SCHEMA:?}",
            spec.schema
        )));
    }
    for (name, value) in [
        ("provider_id", spec.provider_id.as_str()),
        ("dataset_id", spec.dataset_id.as_str()),
        ("source_schema_id", spec.source_schema_id.as_str()),
        ("layout_revision", spec.layout_revision.as_str()),
    ] {
        validate_identifier(name, value)?;
    }
    validate_annotation_fields(spec)?;
    validate_key_terms(spec)?;
    validate_boundaries(spec)?;
    validate_access_shapes(spec)?;
    validate_standalone_hint(spec)?;
    Ok(())
}

fn validate_annotation_fields(spec: &LayoutSpec) -> Result<(), LayoutError> {
    if spec.annotation_fields.len() > MAX_ANNOTATIONS_PER_MEMBER {
        return Err(LayoutError::InvalidSpec(format!(
            "at most {MAX_ANNOTATIONS_PER_MEMBER} annotation fields are allowed"
        )));
    }

    let mut annotation_ids = HashSet::new();
    let mut annotation_names = HashSet::new();
    for field in &spec.annotation_fields {
        validate_identifier("annotation field name", &field.name)?;
        if !annotation_ids.insert(field.field_id) {
            return Err(LayoutError::InvalidSpec(format!(
                "duplicate annotation field ID {}",
                field.field_id
            )));
        }
        if !annotation_names.insert(field.name.as_str()) {
            return Err(LayoutError::InvalidSpec(format!(
                "duplicate annotation field name {:?}",
                field.name
            )));
        }
    }
    Ok(())
}

fn validate_key_terms(spec: &LayoutSpec) -> Result<(), LayoutError> {
    for (name, terms) in [
        ("index_partition", spec.index_partition.as_slice()),
        ("usage_batch", spec.usage_batch.as_slice()),
        ("pack_affinity", spec.pack_affinity.as_slice()),
        ("batch_sort", spec.batch_sort.as_slice()),
    ] {
        if terms.is_empty() || terms.len() > 16 {
            return Err(LayoutError::InvalidSpec(format!(
                "{name} must contain between 1 and 16 terms"
            )));
        }
        for term in terms {
            validate_term(spec, term)?;
        }
    }

    let last_sort = spec.batch_sort.last().expect("non-empty checked above");
    if last_sort.field != FieldRef::LogicalMemberId || last_sort.transform != Transform::Identity {
        return Err(LayoutError::InvalidSpec(
            "batch_sort must end with identity(logical_member_id)".to_owned(),
        ));
    }
    Ok(())
}

fn validate_boundaries(spec: &LayoutSpec) -> Result<(), LayoutError> {
    if spec.forbidden_co_location.is_empty() {
        return Err(LayoutError::InvalidSpec(
            "forbidden_co_location must not be empty".to_owned(),
        ));
    }
    let mut forbidden = BTreeSet::new();
    for field in &spec.forbidden_co_location {
        validate_field_ref(spec, field)?;
        if !forbidden.insert(field) {
            return Err(LayoutError::InvalidSpec(format!(
                "duplicate forbidden co-location field {field:?}"
            )));
        }
        if !spec
            .pack_affinity
            .iter()
            .any(|term| term.field == *field && term.transform == Transform::Identity)
        {
            return Err(LayoutError::InvalidSpec(format!(
                "forbidden co-location field {field:?} must appear with identity transform in pack_affinity"
            )));
        }
    }
    Ok(())
}

fn validate_access_shapes(spec: &LayoutSpec) -> Result<(), LayoutError> {
    if spec.access_shapes.is_empty() || spec.access_shapes.len() > 16 {
        return Err(LayoutError::InvalidSpec(
            "access_shapes must contain between 1 and 16 entries".to_owned(),
        ));
    }
    let mut access_names = HashSet::new();
    for shape in &spec.access_shapes {
        validate_identifier("access shape name", &shape.name)?;
        if !access_names.insert(shape.name.as_str()) {
            return Err(LayoutError::InvalidSpec(format!(
                "duplicate access shape {:?}",
                shape.name
            )));
        }
        if shape.exact_match.is_empty() || shape.exact_match.len() > 16 {
            return Err(LayoutError::InvalidSpec(format!(
                "access shape {:?} must contain between 1 and 16 exact-match terms",
                shape.name
            )));
        }
        for term in &shape.exact_match {
            validate_term(spec, term)?;
        }
    }
    Ok(())
}

fn validate_standalone_hint(spec: &LayoutSpec) -> Result<(), LayoutError> {
    if let StandaloneHint::AnnotationBoolean { field_id } = spec.standalone_hint {
        let field = spec
            .annotation_fields
            .iter()
            .find(|field| field.field_id == field_id)
            .ok_or_else(|| {
                LayoutError::InvalidSpec(format!(
                    "standalone annotation field {field_id} is not declared"
                ))
            })?;
        if field.scalar_type != ScalarType::Boolean || !field.required {
            return Err(LayoutError::InvalidSpec(format!(
                "standalone annotation field {field_id} must be a required Boolean"
            )));
        }
    }
    Ok(())
}

fn validate_identifier(name: &str, value: &str) -> Result<(), LayoutError> {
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
        return Err(LayoutError::InvalidSpec(format!(
            "{name} must be a bounded lowercase stable identifier"
        )));
    }
    Ok(())
}

fn validate_term(spec: &LayoutSpec, term: &KeyTerm) -> Result<(), LayoutError> {
    let scalar_type = field_type(spec, &term.field)?;
    match term.transform {
        Transform::Identity => {}
        Transform::UtcYear | Transform::UtcMonth | Transform::UtcDay | Transform::UtcHour => {
            if scalar_type != ScalarType::UtcNanoseconds {
                return Err(LayoutError::InvalidSpec(format!(
                    "UTC transform requires utc_nanoseconds, got {scalar_type:?}"
                )));
            }
        }
        Transform::Truncate { quantum } => {
            if quantum == 0
                || !matches!(
                    scalar_type,
                    ScalarType::SignedInteger
                        | ScalarType::UnsignedInteger
                        | ScalarType::UtcNanoseconds
                )
            {
                return Err(LayoutError::InvalidSpec(
                    "truncate requires a positive quantum and an integer field".to_owned(),
                ));
            }
        }
        Transform::DeterministicBucket { buckets } => {
            if buckets == 0 {
                return Err(LayoutError::InvalidSpec(
                    "deterministic bucket count must be positive".to_owned(),
                ));
            }
        }
    }
    Ok(())
}

fn validate_field_ref(spec: &LayoutSpec, field: &FieldRef) -> Result<(), LayoutError> {
    field_type(spec, field).map(|_| ())
}

fn field_type(spec: &LayoutSpec, field: &FieldRef) -> Result<ScalarType, LayoutError> {
    let scalar_type = match field {
        FieldRef::ProviderId
        | FieldRef::SourceDatasetId
        | FieldRef::PhysicalFormat
        | FieldRef::ProviderSchemaId
        | FieldRef::LogicalPath
        | FieldRef::LogicalMemberId
        | FieldRef::SourceIdentity => ScalarType::Utf8,
        FieldRef::EventStartUtcNs | FieldRef::EventEndUtcNs => ScalarType::UtcNanoseconds,
        FieldRef::Bytes => ScalarType::UnsignedInteger,
        FieldRef::Annotation { field_id } => {
            let field = spec
                .annotation_fields
                .iter()
                .find(|field| field.field_id == *field_id)
                .ok_or_else(|| {
                    LayoutError::InvalidSpec(format!("annotation field {field_id} is not declared"))
                })?;
            if !field.required {
                return Err(LayoutError::InvalidSpec(format!(
                    "annotation field {field_id} must be required before use in a key"
                )));
            }
            field.scalar_type
        }
    };
    Ok(scalar_type)
}

fn annotation_types(spec: &LayoutSpec) -> HashMap<u16, (ScalarType, bool)> {
    spec.annotation_fields
        .iter()
        .map(|field| (field.field_id, (field.scalar_type, field.required)))
        .collect()
}

fn validate_and_normalize_member(
    spec: &LayoutSpec,
    member: &MemberDescriptor,
    declared_annotations: &HashMap<u16, (ScalarType, bool)>,
) -> Result<MemberDescriptor, LayoutError> {
    if member.provider_id != spec.provider_id
        || member.source_dataset_id != spec.dataset_id
        || member.provider_schema_id != spec.source_schema_id
    {
        return Err(LayoutError::InvalidMember(format!(
            "member {:?} is outside exact layout scope {}/{}/{}",
            member.logical_member_id, spec.provider_id, spec.dataset_id, spec.source_schema_id
        )));
    }
    if member.logical_member_id.is_empty() || member.logical_member_id.len() > 192 {
        return Err(LayoutError::InvalidMember(
            "logical_member_id must be non-empty and at most 192 bytes".to_owned(),
        ));
    }
    validate_logical_path(&member.logical_path)?;
    if member.physical_format.is_empty() || member.physical_format.len() > 64 {
        return Err(LayoutError::InvalidMember(format!(
            "member {:?} has invalid physical_format",
            member.logical_member_id
        )));
    }
    if member.event_start_utc_ns >= member.event_end_utc_ns {
        return Err(LayoutError::InvalidMember(format!(
            "member {:?} has an empty or reversed event interval",
            member.logical_member_id
        )));
    }
    if member.sha256.len() != 64
        || !member
            .sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(LayoutError::InvalidMember(format!(
            "member {:?} must have lowercase SHA-256",
            member.logical_member_id
        )));
    }
    if member.source_identity.is_empty() || member.source_identity.len() > 4_096 {
        return Err(LayoutError::InvalidMember(format!(
            "member {:?} has invalid source_identity",
            member.logical_member_id
        )));
    }
    if member.annotations.len() > MAX_ANNOTATIONS_PER_MEMBER {
        return Err(LayoutError::InvalidMember(format!(
            "member {:?} has too many annotations",
            member.logical_member_id
        )));
    }

    let mut normalized = member.clone();
    normalized
        .annotations
        .sort_by_key(|annotation| annotation.field_id);
    let mut observed = HashSet::new();
    for annotation in &normalized.annotations {
        let Some((expected_type, _)) = declared_annotations.get(&annotation.field_id) else {
            return Err(LayoutError::InvalidMember(format!(
                "member {:?} has unknown annotation field {}",
                member.logical_member_id, annotation.field_id
            )));
        };
        if !observed.insert(annotation.field_id) {
            return Err(LayoutError::InvalidMember(format!(
                "member {:?} repeats annotation field {}",
                member.logical_member_id, annotation.field_id
            )));
        }
        if annotation.value.scalar_type() != *expected_type {
            return Err(LayoutError::InvalidMember(format!(
                "member {:?} annotation {} has type {:?}, expected {:?}",
                member.logical_member_id,
                annotation.field_id,
                annotation.value.scalar_type(),
                expected_type
            )));
        }
    }
    for (field_id, (_, required)) in declared_annotations {
        if *required && !observed.contains(field_id) {
            return Err(LayoutError::InvalidMember(format!(
                "member {:?} is missing required annotation field {field_id}",
                member.logical_member_id
            )));
        }
    }
    Ok(normalized)
}

fn validate_logical_path(path: &str) -> Result<(), LayoutError> {
    if path.is_empty()
        || path.len() > 4_096
        || path.starts_with('/')
        || path.contains('\\')
        || path.contains('\0')
        || path
            .split('/')
            .any(|component| component.is_empty() || matches!(component, "." | ".."))
    {
        return Err(LayoutError::InvalidMember(format!(
            "logical path {path:?} is not portable and normalized"
        )));
    }
    Ok(())
}

fn evaluate_member(
    spec: &LayoutSpec,
    member: &MemberDescriptor,
) -> Result<LayoutRecord, LayoutError> {
    Ok(LayoutRecord {
        schema: LAYOUT_RECORD_SCHEMA.to_owned(),
        provider_id: spec.provider_id.clone(),
        source_dataset_id: spec.dataset_id.clone(),
        provider_schema_id: spec.source_schema_id.clone(),
        logical_member_id: member.logical_member_id.clone(),
        layout_revision: spec.layout_revision.clone(),
        index_partition_tuple: evaluate_terms(spec, member, &spec.index_partition)?,
        usage_batch_tuple: evaluate_terms(spec, member, &spec.usage_batch)?,
        pack_affinity_tuple: evaluate_terms(spec, member, &spec.pack_affinity)?,
        batch_sort_tuple: evaluate_terms(spec, member, &spec.batch_sort)?,
        access_keys: spec
            .access_shapes
            .iter()
            .map(|shape| {
                Ok(AccessKey {
                    name: shape.name.clone(),
                    exact_match_tuple: evaluate_terms(spec, member, &shape.exact_match)?,
                    time_mode: shape.time_mode,
                })
            })
            .collect::<Result<Vec<_>, LayoutError>>()?,
        standalone_hint: match spec.standalone_hint {
            StandaloneHint::None => false,
            StandaloneHint::PreferNative => true,
            StandaloneHint::AnnotationBoolean { field_id } => {
                let ScalarValue::Boolean(value) = annotation_value(member, field_id)? else {
                    return Err(LayoutError::InvalidMember(format!(
                        "standalone annotation field {field_id} is not Boolean"
                    )));
                };
                *value
            }
        },
    })
}

fn evaluate_terms(
    spec: &LayoutSpec,
    member: &MemberDescriptor,
    terms: &[KeyTerm],
) -> Result<Vec<ScalarValue>, LayoutError> {
    terms
        .iter()
        .map(|term| {
            let source = resolve_field(spec, member, &term.field)?;
            apply_transform(source, &term.transform)
        })
        .collect()
}

fn resolve_field<'a>(
    spec: &'a LayoutSpec,
    member: &'a MemberDescriptor,
    field: &FieldRef,
) -> Result<ScalarValue, LayoutError> {
    let value = match field {
        FieldRef::ProviderId => ScalarValue::Utf8(spec.provider_id.clone()),
        FieldRef::SourceDatasetId => ScalarValue::Utf8(member.source_dataset_id.clone()),
        FieldRef::PhysicalFormat => ScalarValue::Utf8(member.physical_format.clone()),
        FieldRef::ProviderSchemaId => ScalarValue::Utf8(member.provider_schema_id.clone()),
        FieldRef::EventStartUtcNs => ScalarValue::UtcNanoseconds(member.event_start_utc_ns),
        FieldRef::EventEndUtcNs => ScalarValue::UtcNanoseconds(member.event_end_utc_ns),
        FieldRef::Bytes => ScalarValue::UnsignedInteger(member.bytes),
        FieldRef::LogicalPath => ScalarValue::Utf8(member.logical_path.clone()),
        FieldRef::LogicalMemberId => ScalarValue::Utf8(member.logical_member_id.clone()),
        FieldRef::SourceIdentity => ScalarValue::Utf8(member.source_identity.clone()),
        FieldRef::Annotation { field_id } => annotation_value(member, *field_id)?.clone(),
    };
    Ok(value)
}

fn annotation_value(member: &MemberDescriptor, field_id: u16) -> Result<&ScalarValue, LayoutError> {
    member
        .annotations
        .iter()
        .find(|annotation| annotation.field_id == field_id)
        .map(|annotation| &annotation.value)
        .ok_or_else(|| {
            LayoutError::InvalidMember(format!(
                "member {:?} is missing annotation field {field_id}",
                member.logical_member_id
            ))
        })
}

fn apply_transform(value: ScalarValue, transform: &Transform) -> Result<ScalarValue, LayoutError> {
    match transform {
        Transform::Identity => Ok(value),
        Transform::UtcYear => {
            let days = utc_days(&value)?;
            let (year, _, _) = civil_from_days(days);
            Ok(ScalarValue::SignedInteger(year))
        }
        Transform::UtcMonth => {
            let days = utc_days(&value)?;
            let (year, month, _) = civil_from_days(days);
            let ordered_month = year
                .checked_mul(12)
                .and_then(|value| value.checked_add(i64::from(month) - 1))
                .ok_or_else(|| LayoutError::InvalidMember("UTC month overflow".to_owned()))?;
            Ok(ScalarValue::SignedInteger(ordered_month))
        }
        Transform::UtcDay => Ok(ScalarValue::SignedInteger(utc_days(&value)?)),
        Transform::UtcHour => {
            let ScalarValue::UtcNanoseconds(nanoseconds) = value else {
                return Err(LayoutError::InvalidMember(
                    "UTC hour transform received a non-UTC value".to_owned(),
                ));
            };
            Ok(ScalarValue::SignedInteger(
                nanoseconds.div_euclid(NANOS_PER_HOUR),
            ))
        }
        Transform::Truncate { quantum } => truncate(&value, *quantum),
        Transform::DeterministicBucket { buckets } => {
            let digest = canonical_digest_bytes(b"carrack-layout-bucket/v1", &value)?;
            let prefix: [u8; 8] = digest[..8].try_into().map_err(|error| {
                LayoutError::CanonicalEncoding(format!("bucket digest prefix: {error}"))
            })?;
            Ok(ScalarValue::UnsignedInteger(
                u64::from_be_bytes(prefix) % u64::from(*buckets),
            ))
        }
    }
}

fn utc_days(value: &ScalarValue) -> Result<i64, LayoutError> {
    let ScalarValue::UtcNanoseconds(nanoseconds) = value else {
        return Err(LayoutError::InvalidMember(
            "UTC calendar transform received a non-UTC value".to_owned(),
        ));
    };
    Ok(nanoseconds.div_euclid(NANOS_PER_DAY))
}

fn truncate(value: &ScalarValue, quantum: u64) -> Result<ScalarValue, LayoutError> {
    match value {
        ScalarValue::SignedInteger(value) => {
            let quantum = i64::try_from(quantum).map_err(|error| {
                LayoutError::InvalidMember(format!("signed truncate quantum is too large: {error}"))
            })?;
            let truncated = value
                .div_euclid(quantum)
                .checked_mul(quantum)
                .ok_or_else(|| {
                    LayoutError::InvalidMember("signed truncate result overflow".to_owned())
                })?;
            Ok(ScalarValue::SignedInteger(truncated))
        }
        ScalarValue::UnsignedInteger(value) => {
            Ok(ScalarValue::UnsignedInteger(value / quantum * quantum))
        }
        ScalarValue::UtcNanoseconds(value) => {
            let quantum = i64::try_from(quantum).map_err(|error| {
                LayoutError::InvalidMember(format!("UTC truncate quantum is too large: {error}"))
            })?;
            let truncated = value
                .div_euclid(quantum)
                .checked_mul(quantum)
                .ok_or_else(|| {
                    LayoutError::InvalidMember("UTC truncate result overflow".to_owned())
                })?;
            Ok(ScalarValue::UtcNanoseconds(truncated))
        }
        _ => Err(LayoutError::InvalidMember(
            "truncate transform received a non-integer value".to_owned(),
        )),
    }
}

fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let shifted = days_since_epoch + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    if month <= 2 {
        year += 1;
    }
    (
        year,
        u32::try_from(month).expect("civil month is in range"),
        u32::try_from(day).expect("civil day is in range"),
    )
}

pub(crate) fn canonical_digest<T: Serialize + ?Sized>(
    domain: &[u8],
    value: &T,
) -> Result<String, LayoutError> {
    canonical_digest_bytes(domain, value).map(hex::encode)
}

fn canonical_digest_bytes<T: Serialize + ?Sized>(
    domain: &[u8],
    value: &T,
) -> Result<Vec<u8>, LayoutError> {
    let bytes = serde_json::to_vec(value)
        .map_err(|error| LayoutError::CanonicalEncoding(error.to_string()))?;
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update([0]);
    hasher.update(bytes);
    Ok(hasher.finalize().to_vec())
}

#[cfg(test)]
mod tests {
    use super::{apply_transform, civil_from_days};
    use crate::{ScalarValue, Transform};

    #[test]
    fn civil_calendar_matches_epoch_and_leap_boundaries() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19_782), (2024, 2, 29));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
    }

    #[test]
    fn utc_buckets_use_euclidean_boundaries() {
        let before_epoch = ScalarValue::UtcNanoseconds(-1);
        assert_eq!(
            apply_transform(before_epoch.clone(), &Transform::UtcDay).expect("UTC day"),
            ScalarValue::SignedInteger(-1)
        );
        assert_eq!(
            apply_transform(before_epoch, &Transform::UtcHour).expect("UTC hour"),
            ScalarValue::SignedInteger(-1)
        );
    }

    #[test]
    fn utc_year_and_month_are_gregorian_and_ordered() {
        let leap_day = ScalarValue::UtcNanoseconds(1_709_164_800_000_000_000);
        assert_eq!(
            apply_transform(leap_day.clone(), &Transform::UtcYear).expect("UTC year"),
            ScalarValue::SignedInteger(2024)
        );
        assert_eq!(
            apply_transform(leap_day, &Transform::UtcMonth).expect("UTC month"),
            ScalarValue::SignedInteger(2024 * 12 + 1)
        );
    }

    #[test]
    fn signed_truncation_fails_instead_of_overflowing() {
        let error = apply_transform(
            ScalarValue::SignedInteger(i64::MIN),
            &Transform::Truncate { quantum: 3 },
        )
        .expect_err("overflowing Euclidean truncation must fail");
        assert!(error.to_string().contains("overflow"));
    }
}
