//! Cross-runtime-safe conformance vectors for the closed layout contract.

use carrack_backup_layout::{
    AccessShape, AccessTimeMode, AnnotationField, AnnotationValue, FieldRef, KeyTerm,
    LAYOUT_SCHEMA, LateMemberPolicy, LayoutRegistry, LayoutSpec, MemberDescriptor, ScalarType,
    ScalarValue, StandaloneHint, Transform, evaluate_layout, plan_incremental_segments,
};

const ENTITY_FIELD_ID: u16 = 7;

fn identity(field: FieldRef) -> KeyTerm {
    KeyTerm {
        field,
        transform: Transform::Identity,
    }
}

fn spec(revision: &str) -> LayoutSpec {
    let entity = FieldRef::Annotation {
        field_id: ENTITY_FIELD_ID,
    };
    LayoutSpec {
        schema: LAYOUT_SCHEMA.to_owned(),
        provider_id: "fixture".to_owned(),
        dataset_id: "fixture_events".to_owned(),
        source_schema_id: "fixture-events/v1".to_owned(),
        layout_revision: revision.to_owned(),
        annotation_fields: vec![AnnotationField {
            field_id: ENTITY_FIELD_ID,
            name: "entity".to_owned(),
            scalar_type: ScalarType::Utf8,
            required: true,
        }],
        index_partition: vec![
            identity(FieldRef::SourceDatasetId),
            identity(entity.clone()),
            KeyTerm {
                field: FieldRef::EventStartUtcNs,
                transform: Transform::UtcDay,
            },
        ],
        usage_batch: vec![
            identity(FieldRef::SourceDatasetId),
            identity(entity.clone()),
            KeyTerm {
                field: FieldRef::EventStartUtcNs,
                transform: Transform::UtcDay,
            },
        ],
        pack_affinity: vec![
            identity(FieldRef::ProviderId),
            identity(FieldRef::SourceDatasetId),
            identity(FieldRef::ProviderSchemaId),
            KeyTerm {
                field: FieldRef::EventStartUtcNs,
                transform: Transform::UtcDay,
            },
        ],
        batch_sort: vec![
            identity(entity),
            identity(FieldRef::EventStartUtcNs),
            identity(FieldRef::LogicalPath),
            identity(FieldRef::LogicalMemberId),
        ],
        forbidden_co_location: vec![
            FieldRef::ProviderId,
            FieldRef::SourceDatasetId,
            FieldRef::ProviderSchemaId,
        ],
        access_shapes: vec![AccessShape {
            name: "entity_major".to_owned(),
            exact_match: vec![identity(FieldRef::Annotation {
                field_id: ENTITY_FIELD_ID,
            })],
            time_mode: AccessTimeMode::EventIntervalOverlap,
        }],
        standalone_hint: StandaloneHint::None,
        late_members: LateMemberPolicy::NewImmutableSegment,
    }
}

fn member(id: &str, entity: &str, hour: i64) -> MemberDescriptor {
    let start = 1_722_470_400_000_000_000 + hour * 3_600_000_000_000;
    MemberDescriptor {
        provider_id: "fixture".to_owned(),
        logical_member_id: id.to_owned(),
        logical_path: format!("date=2024-08-01/{id}.bin"),
        source_dataset_id: "fixture_events".to_owned(),
        physical_format: "opaque".to_owned(),
        provider_schema_id: "fixture-events/v1".to_owned(),
        event_start_utc_ns: start,
        event_end_utc_ns: start + 3_600_000_000_000,
        bytes: 10,
        sha256: "a".repeat(64),
        source_identity: format!("fixture/{id}@sha256:{}", "a".repeat(64)),
        annotations: vec![AnnotationValue {
            field_id: ENTITY_FIELD_ID,
            value: ScalarValue::Utf8(entity.to_owned()),
        }],
    }
}

#[test]
fn canonical_plan_covers_exact_members_once_independent_of_input_order() {
    let first = member("member-a", "ETH", 0);
    let second = member("member-b", "BTC", 1);
    let forward = evaluate_layout(&spec("fixture/layout-v1"), &[first.clone(), second.clone()])
        .expect("forward plan");
    let reverse =
        evaluate_layout(&spec("fixture/layout-v1"), &[second, first]).expect("reverse plan");

    assert_eq!(forward, reverse);
    assert_eq!(forward.member_count, 2);
    assert_eq!(forward.total_logical_bytes, 20);
    assert_eq!(
        forward.records[0].access_keys[0].exact_match_tuple,
        vec![ScalarValue::Utf8("ETH".to_owned())]
    );
    assert_eq!(
        forward
            .records
            .iter()
            .map(|record| record.logical_member_id.as_str())
            .collect::<Vec<_>>(),
        ["member-a", "member-b"]
    );
}

#[test]
fn canonical_vector_freezes_native_and_wasm_portable_output() {
    let plan = evaluate_layout(&spec("fixture/layout-v1"), &[member("member-a", "ETH", 0)])
        .expect("golden plan");

    assert_eq!(
        (
            plan.layout_spec_digest.as_str(),
            plan.member_root.as_str(),
            plan.record_root.as_str(),
        ),
        (
            "20c2e6bc3040b518f075b6c4f859334905e0d42a0167758e725333c4c499c8ae",
            "271ac09f0744d14941e5eaff10a0a2024fbdc4f6e2e0f790af229af0b5ef02e2",
            "4e5c0b385840b89778aab1808244a7047a9848385390aae72d218384b3b67f32",
        )
    );
}

#[test]
fn forbidden_boundary_must_be_exact_in_pack_affinity() {
    let mut invalid = spec("fixture/layout-v1");
    invalid
        .pack_affinity
        .retain(|term| term.field != FieldRef::ProviderSchemaId);
    let error = evaluate_layout(&invalid, &[member("member-a", "ETH", 0)])
        .expect_err("missing forbidden boundary must fail");
    assert!(error.to_string().contains("ProviderSchemaId"));
}

#[test]
fn unknown_missing_and_duplicate_annotations_fail_closed() {
    let mut unknown = member("member-a", "ETH", 0);
    unknown.annotations.push(AnnotationValue {
        field_id: 99,
        value: ScalarValue::Utf8("unknown".to_owned()),
    });
    assert!(evaluate_layout(&spec("fixture/layout-v1"), &[unknown]).is_err());

    let mut missing = member("member-a", "ETH", 0);
    missing.annotations.clear();
    assert!(evaluate_layout(&spec("fixture/layout-v1"), &[missing]).is_err());

    let mut duplicate = member("member-a", "ETH", 0);
    duplicate.annotations.push(duplicate.annotations[0].clone());
    assert!(evaluate_layout(&spec("fixture/layout-v1"), &[duplicate]).is_err());
}

#[test]
fn late_member_forms_a_new_segment_without_reclassifying_predecessor() {
    let initial = member("member-a", "ETH", 0);
    let late = member("member-b", "ETH", 1);
    let plan = evaluate_layout(&spec("fixture/layout-v1"), &[initial, late]).expect("current plan");
    let predecessor = vec!["member-a".to_owned()];
    let segment_plan =
        plan_incremental_segments(&plan, &predecessor).expect("incremental segment plan");

    assert_eq!(segment_plan.new_member_count, 1);
    assert_eq!(segment_plan.segments.len(), 1);
    assert_eq!(segment_plan.segments[0].ordered_member_ids, ["member-b"]);
}

#[test]
fn sealed_usage_batch_rejects_a_late_member() {
    let mut sealed = spec("fixture/layout-v1");
    sealed.late_members = LateMemberPolicy::RejectAfterSeal;
    let plan = evaluate_layout(
        &sealed,
        &[member("member-a", "ETH", 0), member("member-b", "ETH", 1)],
    )
    .expect("sealed plan");
    let error = plan_incremental_segments(&plan, &["member-a".to_owned()])
        .expect_err("late member must fail");
    assert!(error.to_string().contains("sealed usage batch"));
}

#[test]
fn old_records_remain_decodable_after_registering_a_new_revision() {
    let old_plan = evaluate_layout(&spec("fixture/layout-v1"), &[member("member-a", "ETH", 0)])
        .expect("old plan");
    let old_bytes = serde_json::to_vec(&old_plan.records[0]).expect("old record bytes");

    let mut next = spec("fixture/layout-v2");
    next.source_schema_id = "fixture-events/v2".to_owned();
    let registry = LayoutRegistry::new(vec![spec("fixture/layout-v1"), next])
        .expect("multi-revision registry");
    assert_eq!(registry.specs().len(), 2);
    let decoded = serde_json::from_slice(&old_bytes).expect("old record remains readable");
    assert_eq!(old_plan.records[0], decoded);
}

#[test]
fn unknown_document_fields_fail_closed() {
    let mut value = serde_json::to_value(spec("fixture/layout-v1")).expect("layout JSON");
    value
        .as_object_mut()
        .expect("layout object")
        .insert("unexpected".to_owned(), serde_json::Value::Bool(true));
    assert!(serde_json::from_value::<LayoutSpec>(value).is_err());
}

#[test]
fn segment_planning_rejects_tampered_frozen_records() {
    let mut plan = evaluate_layout(&spec("fixture/layout-v1"), &[member("member-a", "ETH", 0)])
        .expect("layout plan");
    plan.records[0].logical_member_id = "tampered".to_owned();
    let error = plan_incremental_segments(&plan, &[]).expect_err("tampered plan must fail");
    assert!(error.to_string().contains("sort key") || error.to_string().contains("root"));
}
