//! End-to-end conformance for immutable logical-index roots and artifacts.

#![cfg(feature = "writer")]

use carrack_backup_index::{
    ContentObjectRef, FetchMember, FetchPlanPolicy, IndexError, LayoutGroup, LogicalIndex,
    LogicalIndexPolicy, LogicalIndexRequest, LogicalIndexRoot, MemberStorageLocation, ReplicaIndex,
    ReplicaIndexRequest, ReplicaIndexRoot, ReplicaLocationInput, StoredExtent, build_logical_index,
    build_replica_index, decode_logical_index, decode_logical_index_root, decode_replica_index,
    decode_replica_index_root, decode_replica_location_shard, decode_replica_manifest_list_page,
    plan_member_fetches, read_logical_members, replica_pages_for_partition,
    replica_shards_for_partition, select_exact_partition, select_replica_partition,
    validate_logical_index, validate_replica_index,
};
#[cfg(feature = "sqlite")]
use carrack_backup_index::{
    ProjectedAccessQuery, projected_identity, query_projected_access, query_projected_partition,
    rebuild_sqlite_projection,
};
use carrack_backup_layout::{
    AccessShape, AccessTimeMode, AnnotationField, AnnotationValue, FieldRef, KeyTerm,
    LAYOUT_SCHEMA, LateMemberPolicy, LayoutRegistry, LayoutSpec, MemberDescriptor, ScalarType,
    ScalarValue, StandaloneHint, Transform, evaluate_layout,
};
#[cfg(feature = "sqlite")]
use rusqlite::Connection;

const ENTITY_FIELD_ID: u16 = 7;
const FIRST_HOUR_UTC_NS: i64 = 1_722_470_400_000_000_000;

fn identity(field: FieldRef) -> KeyTerm {
    KeyTerm {
        field,
        transform: Transform::Identity,
    }
}

fn spec() -> LayoutSpec {
    let entity = FieldRef::Annotation {
        field_id: ENTITY_FIELD_ID,
    };
    LayoutSpec {
        schema: LAYOUT_SCHEMA.to_owned(),
        provider_id: "fixture".to_owned(),
        dataset_id: "fixture_events".to_owned(),
        source_schema_id: "fixture-events/v1".to_owned(),
        layout_revision: "fixture/layout-v1".to_owned(),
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

fn member(id: &str, entity: &str, hour: i64, digest_byte: char) -> MemberDescriptor {
    let event_start_utc_ns = FIRST_HOUR_UTC_NS + hour * 3_600_000_000_000;
    let sha256 = digest_byte.to_string().repeat(64);
    MemberDescriptor {
        provider_id: "fixture".to_owned(),
        logical_member_id: id.to_owned(),
        logical_path: format!("date=2024-08-01/{id}.bin"),
        source_dataset_id: "fixture_events".to_owned(),
        physical_format: "opaque".to_owned(),
        provider_schema_id: "fixture-events/v1".to_owned(),
        event_start_utc_ns,
        event_end_utc_ns: event_start_utc_ns + 3_600_000_000_000,
        bytes: 10,
        sha256: sha256.clone(),
        source_identity: format!("fixture/{id}@sha256:{sha256}"),
        annotations: vec![AnnotationValue {
            field_id: ENTITY_FIELD_ID,
            value: ScalarValue::Utf8(entity.to_owned()),
        }],
    }
}

fn policy() -> LogicalIndexPolicy {
    LogicalIndexPolicy {
        maximum_compressed_shard_bytes: 4_096,
        maximum_uncompressed_shard_bytes: 8_192,
        maximum_members_per_shard: 1,
        maximum_shards_per_page: 1,
        ..LogicalIndexPolicy::production_v1()
    }
}

fn request(members: Vec<MemberDescriptor>) -> LogicalIndexRequest {
    let spec = spec();
    let plan = evaluate_layout(&spec, &members).expect("fixture layout");
    LogicalIndexRequest {
        backup_set_id: "fixture-backup".to_owned(),
        layout_registry: LayoutRegistry::new(vec![spec]).expect("fixture layout registry"),
        layout_groups: vec![LayoutGroup { plan, members }],
        policy: policy(),
    }
}

fn build(members: Vec<MemberDescriptor>, predecessor: Option<&LogicalIndex>) -> LogicalIndex {
    build_logical_index(&request(members), predecessor).expect("logical index")
}

fn content_object(digest_byte: char, bytes: u64, identity_byte: char) -> ContentObjectRef {
    ContentObjectRef {
        stored_sha256: digest_byte.to_string().repeat(64),
        stored_bytes: bytes,
        remote_identity_digest: identity_byte.to_string().repeat(64),
    }
}

fn standalone_location(member: &MemberDescriptor, identity_byte: char) -> ReplicaLocationInput {
    ReplicaLocationInput {
        logical_member_id: member.logical_member_id.clone(),
        storage: MemberStorageLocation::Standalone {
            object: ContentObjectRef {
                stored_sha256: member.sha256.clone(),
                stored_bytes: member.bytes,
                remote_identity_digest: identity_byte.to_string().repeat(64),
            },
        },
    }
}

fn empty_member(id: &str) -> MemberDescriptor {
    let mut member = member(id, "EMPTY", 0, 'e');
    member.bytes = 0;
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        .clone_into(&mut member.sha256);
    member.source_identity = format!("fixture/{id}@sha256:{}", member.sha256);
    member
}

fn pack_location(
    member_id: &str,
    object: &ContentObjectRef,
    offset: u64,
    length: u64,
) -> ReplicaLocationInput {
    ReplicaLocationInput {
        logical_member_id: member_id.to_owned(),
        storage: MemberStorageLocation::PackRange {
            object: object.clone(),
            offset,
            length,
        },
    }
}

fn replica_request(new_locations: Vec<ReplicaLocationInput>) -> ReplicaIndexRequest {
    ReplicaIndexRequest {
        replica_id: "fixture-replica".to_owned(),
        destination_kind: "fixture-drive/v1".to_owned(),
        destination_generation: "fixture-generation-v1".to_owned(),
        physical_plan_revision: "fixture-plan/v1".to_owned(),
        packer_revision: "fixture-packer/v1".to_owned(),
        new_locations,
        policy: policy(),
    }
}

fn build_replica(
    logical: &LogicalIndex,
    locations: Vec<ReplicaLocationInput>,
    predecessor: Option<(&ReplicaIndex, &LogicalIndex)>,
) -> ReplicaIndex {
    build_replica_index(logical, &replica_request(locations), predecessor).expect("replica index")
}

#[test]
fn build_is_deterministic_independent_of_descriptor_order() {
    let first = member("member-a", "ETH", 0, 'a');
    let second = member("member-b", "BTC", 1, 'b');
    let forward = build(vec![first.clone(), second.clone()], None);
    let reverse = build(vec![second, first], None);

    assert_eq!(forward, reverse);
    assert_eq!(forward.root.member_count, 2);
    assert_eq!(forward.root.page_count, 2);
    assert_eq!(forward.root.shard_count, 2);
    assert_eq!(
        forward.root_sha256,
        "8e380f6c795e4b06ccd71c36fefda2bf2bb87d7a38bf624f8f6679ede3d0c4a2"
    );
    validate_logical_index(&forward).expect("complete deterministic index");
    assert_eq!(
        read_logical_members(&forward)
            .expect("validated complete members")
            .len(),
        2
    );
}

#[test]
fn portable_bodies_decode_only_with_exact_complete_reachability() {
    let logical = build(
        vec![
            member("member-a", "ETH", 0, 'a'),
            member("member-b", "BTC", 1, 'b'),
        ],
        None,
    );
    let decoded = decode_logical_index(
        logical.root_body.clone(),
        logical
            .pages
            .iter()
            .rev()
            .map(|page| page.body.clone())
            .collect(),
        logical
            .shards
            .iter()
            .rev()
            .map(|shard| shard.stored_body.clone())
            .collect(),
    )
    .expect("decode portable bodies");
    assert_eq!(decoded, logical);

    let mut aggregate_drift = logical.root.clone();
    aggregate_drift.total_logical_bytes += 1;
    assert!(
        decode_logical_index_root(
            serde_json::to_vec(&aggregate_drift).expect("canonical drifted logical root")
        )
        .is_err()
    );

    let mut missing_pages = logical
        .pages
        .iter()
        .map(|page| page.body.clone())
        .collect::<Vec<_>>();
    missing_pages.pop();
    assert!(
        decode_logical_index(
            logical.root_body,
            missing_pages,
            logical
                .shards
                .iter()
                .map(|shard| shard.stored_body.clone())
                .collect(),
        )
        .is_err()
    );
}

#[test]
fn portable_replica_supports_complete_and_partition_pruned_decoding() {
    let members = vec![
        member("member-a", "ETH", 0, 'a'),
        member("member-b", "BTC", 1, 'b'),
    ];
    let logical = build(members.clone(), None);
    let replica = build_replica(
        &logical,
        vec![
            standalone_location(&members[0], 'c'),
            standalone_location(&members[1], 'd'),
        ],
        None,
    );
    let decoded = decode_replica_index(
        replica.root_body.clone(),
        replica
            .pages
            .iter()
            .rev()
            .map(|page| page.body.clone())
            .collect(),
        replica
            .shards
            .iter()
            .rev()
            .map(|shard| shard.stored_body.clone())
            .collect(),
    )
    .expect("decode complete portable replica");
    assert_eq!(decoded, replica);

    let root = decode_replica_index_root(replica.root_body.clone()).expect("decode root");
    assert_eq!(root.sha256, replica.root_sha256);
    let partition = replica.shards[0].descriptor.first_partition.clone();
    let selected_pages = replica_pages_for_partition(&root, &partition);
    assert_eq!(selected_pages.len(), 1);
    let page_body = replica
        .pages
        .iter()
        .find(|page| page.descriptor == selected_pages[0])
        .expect("selected page body")
        .body
        .clone();
    let page = decode_replica_manifest_list_page(&root, page_body).expect("decode selected page");
    let selected_shards = replica_shards_for_partition(&page, &partition);
    assert_eq!(selected_shards.len(), 1);
    let shard_body = replica
        .shards
        .iter()
        .find(|shard| shard.descriptor == selected_shards[0])
        .expect("selected shard body")
        .stored_body
        .clone();
    let records =
        decode_replica_location_shard(&selected_shards[0], &root.root.policy_digest, shard_body)
            .expect("decode selected shard");
    assert_eq!(
        records
            .iter()
            .filter(|record| record.partition == partition)
            .count(),
        1
    );

    let mut aggregate_drift = replica.root.clone();
    aggregate_drift.member_count += 1;
    assert!(
        decode_replica_index_root(
            serde_json::to_vec(&aggregate_drift).expect("canonical drifted replica root")
        )
        .is_err()
    );

    let mut noncanonical_root = replica.root_body;
    noncanonical_root.push(b'\n');
    assert!(decode_replica_index_root(noncanonical_root).is_err());
}

#[test]
fn build_rejects_a_plan_from_outside_the_supplied_provider_registry() {
    let members = vec![member("member-a", "ETH", 0, 'a')];
    let original_spec = spec();
    let plan = evaluate_layout(&original_spec, &members).expect("original provider plan");
    let mut replacement_spec = original_spec;
    replacement_spec.layout_revision = "fixture/layout-v2".to_owned();
    let request = LogicalIndexRequest {
        backup_set_id: "fixture-backup".to_owned(),
        layout_registry: LayoutRegistry::new(vec![replacement_spec])
            .expect("replacement layout registry"),
        layout_groups: vec![LayoutGroup { plan, members }],
        policy: policy(),
    };

    assert!(build_logical_index(&request, None).is_err());
}

#[test]
fn unrelated_registered_provider_extension_does_not_perturb_the_backup_set_root() {
    let members = vec![member("member-a", "ETH", 0, 'a')];
    let baseline = build(members.clone(), None);
    let used_spec = spec();
    let plan = evaluate_layout(&used_spec, &members).expect("used provider plan");
    let mut unrelated_spec = spec();
    unrelated_spec.dataset_id = "unrelated_events".to_owned();
    unrelated_spec.source_schema_id = "unrelated-events/v1".to_owned();
    unrelated_spec.layout_revision = "fixture/unrelated-layout-v1".to_owned();
    let with_unrelated = build_logical_index(
        &LogicalIndexRequest {
            backup_set_id: "fixture-backup".to_owned(),
            layout_registry: LayoutRegistry::new(vec![used_spec, unrelated_spec])
                .expect("expanded provider registry"),
            layout_groups: vec![LayoutGroup { plan, members }],
            policy: policy(),
        },
        None,
    )
    .expect("logical index from selected provider layout");

    assert_eq!(with_unrelated, baseline);
}

#[test]
fn bounded_shards_roll_across_partitions_but_exact_reads_remain_exact() {
    let first = member("member-a", "BTC", 0, 'a');
    let second = member("member-b", "ETH", 0, 'b');
    let mut logical_request = request(vec![first.clone(), second.clone()]);
    logical_request.policy.maximum_compressed_shard_bytes = 1024 * 1024;
    logical_request.policy.maximum_uncompressed_shard_bytes = 2 * 1024 * 1024;
    logical_request.policy.maximum_members_per_shard = 100;
    logical_request.policy.maximum_shards_per_page = 100;
    let logical =
        build_logical_index(&logical_request, None).expect("rolling multi-partition index");

    assert_eq!(logical.shards.len(), 1);
    assert_ne!(
        logical.shards[0].descriptor.first_partition,
        logical.shards[0].descriptor.last_partition
    );
    let selected = select_exact_partition(&logical, &logical.shards[0].descriptor.first_partition)
        .expect("exact read within a multi-partition shard");
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].logical_member_id, first.logical_member_id);

    let mut replica_request = replica_request(vec![
        standalone_location(&first, 'c'),
        standalone_location(&second, 'd'),
    ]);
    replica_request.policy = logical_request.policy;
    let replica = build_replica_index(&logical, &replica_request, None)
        .expect("rolling multi-partition replica index");
    assert_eq!(replica.shards.len(), 1);
    let selected =
        select_replica_partition(&replica, &replica.shards[0].descriptor.first_partition)
            .expect("exact replica read within a multi-partition shard");
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].logical_member_id, first.logical_member_id);
}

#[test]
fn append_only_generation_reuses_old_artifacts_and_adds_a_late_segment() {
    let first = member("member-a", "ETH", 0, 'a');
    let late = member("member-b", "ETH", 1, 'b');
    let initial = build(vec![first.clone()], None);
    let current = build(vec![first, late], Some(&initial));

    assert_eq!(
        current.root.predecessor_root_sha256,
        Some(initial.root_sha256.clone())
    );
    assert_eq!(current.reused_page_count, 1);
    assert_eq!(current.reused_shard_count, 1);
    assert_eq!(current.pages[0], initial.pages[0]);
    assert_eq!(current.shards[0], initial.shards[0]);
    assert_eq!(current.root.member_count, 2);
    assert_eq!(current.root.pages.len(), 2);

    let partition = current.shards[0].descriptor.first_partition.clone();
    let selected = select_exact_partition(&current, &partition).expect("partition selection");
    assert_eq!(
        selected
            .iter()
            .map(|record| record.logical_member_id.as_str())
            .collect::<Vec<_>>(),
        ["member-a", "member-b"]
    );
    assert_ne!(
        selected[0].batch_segment_digest,
        selected[1].batch_segment_digest
    );
}

#[test]
fn predecessor_deletion_and_reclassification_fail_closed() {
    let first = member("member-a", "ETH", 0, 'a');
    let initial = build(vec![first.clone()], None);

    let deletion = build_logical_index(
        &request(vec![member("member-b", "ETH", 1, 'b')]),
        Some(&initial),
    )
    .expect_err("predecessor deletion must fail");
    assert!(matches!(deletion, IndexError::InvalidPredecessor(_)));

    let reclassification = build_logical_index(
        &request(vec![member("member-a", "BTC", 0, 'a')]),
        Some(&initial),
    )
    .expect_err("predecessor reclassification must fail");
    assert!(matches!(
        reclassification,
        IndexError::InvalidPredecessor(_)
    ));
}

#[test]
fn exact_partition_read_skips_an_unrelated_corrupt_shard() {
    let mut index = build(
        vec![
            member("member-a", "BTC", 0, 'a'),
            member("member-b", "ETH", 0, 'b'),
        ],
        None,
    );
    let selected_partition = index.shards[0].descriptor.first_partition.clone();
    let corrupt = index.shards.last_mut().expect("second shard");
    corrupt.stored_body[0] ^= 0xff;

    let selected =
        select_exact_partition(&index, &selected_partition).expect("pruned healthy partition");
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].logical_member_id, "member-a");
    assert!(validate_logical_index(&index).is_err());
}

#[test]
fn canonical_root_rejects_unknown_fields_and_body_corruption() {
    let mut index = build(vec![member("member-a", "ETH", 0, 'a')], None);
    let mut value = serde_json::to_value(&index.root).expect("root JSON");
    value
        .as_object_mut()
        .expect("root object")
        .insert("unexpected".to_owned(), serde_json::Value::Bool(true));
    assert!(serde_json::from_value::<LogicalIndexRoot>(value).is_err());

    index.root_body[0] ^= 0xff;
    assert!(validate_logical_index(&index).is_err());
}

#[test]
fn bounded_policy_rejects_a_member_that_cannot_fit_one_shard() {
    let oversized_id = format!("member-{}", "a".repeat(180));
    let mut bounded = request(vec![member(&oversized_id, "ETH", 0, 'a')]);
    bounded.policy.maximum_compressed_shard_bytes = 256;
    bounded.policy.maximum_uncompressed_shard_bytes = 256;

    let error = build_logical_index(&bounded, None).expect_err("oversized record must fail");
    assert!(matches!(error, IndexError::InvalidPolicy(_)));
}

#[test]
fn replica_index_deduplicates_content_objects_and_is_deterministic() {
    let first = member("member-a", "BTC", 0, 'a');
    let second = member("member-b", "ETH", 0, 'b');
    let logical = build(vec![first.clone(), second.clone()], None);
    let pack = content_object('c', 100, 'd');
    let forward = build_replica(
        &logical,
        vec![
            pack_location(&first.logical_member_id, &pack, 10, first.bytes),
            pack_location(&second.logical_member_id, &pack, 30, second.bytes),
        ],
        None,
    );
    let reverse = build_replica(
        &logical,
        vec![
            pack_location(&second.logical_member_id, &pack, 30, second.bytes),
            pack_location(&first.logical_member_id, &pack, 10, first.bytes),
        ],
        None,
    );

    assert_eq!(forward, reverse);
    assert_eq!(forward.root.member_count, 2);
    assert_eq!(forward.root.content_object_count, 1);
    assert_eq!(forward.root.total_stored_bytes, 100);
    assert_eq!(forward.root.page_count, 2);
    assert_eq!(
        forward.root_sha256,
        "e946028e397a02b772a0c7a51798214a9b17f624c5396e20474a02b09871e4ee"
    );
    validate_replica_index(&forward, &logical).expect("complete replica index");

    let mut root_value = serde_json::to_value(&forward.root).expect("replica root JSON");
    root_value
        .as_object_mut()
        .expect("replica root object")
        .insert("unexpected".to_owned(), serde_json::Value::Bool(true));
    assert!(serde_json::from_value::<ReplicaIndexRoot>(root_value).is_err());
}

#[test]
fn replica_increment_reuses_locations_and_rejects_generation_drift() {
    let first = member("member-a", "ETH", 0, 'a');
    let late = member("member-b", "ETH", 1, 'b');
    let initial_logical = build(vec![first.clone()], None);
    let initial_replica = build_replica(
        &initial_logical,
        vec![standalone_location(&first, 'c')],
        None,
    );
    let current_logical = build(vec![first.clone(), late.clone()], Some(&initial_logical));
    let current_replica = build_replica(
        &current_logical,
        vec![standalone_location(&late, 'd')],
        Some((&initial_replica, &initial_logical)),
    );

    assert_eq!(
        current_replica.root.predecessor_root_sha256,
        Some(initial_replica.root_sha256.clone())
    );
    assert_eq!(current_replica.reused_page_count, 1);
    assert_eq!(current_replica.reused_shard_count, 1);
    assert_eq!(current_replica.pages[0], initial_replica.pages[0]);
    assert_eq!(current_replica.shards[0], initial_replica.shards[0]);
    assert_eq!(current_replica.root.content_object_count, 2);

    let replacement = build_replica_index(
        &current_logical,
        &replica_request(vec![
            standalone_location(&first, 'c'),
            standalone_location(&late, 'd'),
        ]),
        Some((&initial_replica, &initial_logical)),
    )
    .expect_err("old location replacement must fail");
    assert!(matches!(replacement, IndexError::InvalidPredecessor(_)));

    let mut drifted = replica_request(vec![standalone_location(&late, 'd')]);
    drifted.destination_generation = "fixture-generation-v2".to_owned();
    let drift = build_replica_index(
        &current_logical,
        &drifted,
        Some((&initial_replica, &initial_logical)),
    )
    .expect_err("destination generation drift must fail");
    assert!(matches!(drift, IndexError::InvalidPredecessor(_)));
}

#[test]
fn replica_ranges_and_extent_coverage_fail_closed() {
    let first = member("member-a", "ETH", 0, 'a');
    let logical = build(vec![first.clone()], None);
    let object = content_object('c', 100, 'd');

    let short = build_replica_index(
        &logical,
        &replica_request(vec![pack_location(
            &first.logical_member_id,
            &object,
            10,
            first.bytes - 1,
        )]),
        None,
    )
    .expect_err("short pack range must fail");
    assert!(matches!(short, IndexError::InvalidInput(_)));

    let out_of_bounds = build_replica_index(
        &logical,
        &replica_request(vec![pack_location(
            &first.logical_member_id,
            &object,
            95,
            first.bytes,
        )]),
        None,
    )
    .expect_err("out-of-bounds pack range must fail");
    assert!(matches!(out_of_bounds, IndexError::InvalidInput(_)));

    let incomplete_extents = ReplicaLocationInput {
        logical_member_id: first.logical_member_id.clone(),
        storage: MemberStorageLocation::OrderedExtents {
            extents: vec![StoredExtent {
                object,
                offset: 0,
                length: first.bytes - 1,
            }],
        },
    };
    assert!(
        build_replica_index(&logical, &replica_request(vec![incomplete_extents]), None).is_err()
    );
}

#[test]
fn replica_partition_read_skips_unrelated_corrupt_location_shard() {
    let first = member("member-a", "BTC", 0, 'a');
    let second = member("member-b", "ETH", 0, 'b');
    let logical = build(vec![first.clone(), second.clone()], None);
    let mut replica = build_replica(
        &logical,
        vec![
            standalone_location(&first, 'c'),
            standalone_location(&second, 'd'),
        ],
        None,
    );
    let partition = replica.shards[0].descriptor.first_partition.clone();
    replica
        .shards
        .last_mut()
        .expect("second location shard")
        .stored_body[0] ^= 0xff;

    let selected =
        select_replica_partition(&replica, &partition).expect("pruned replica partition");
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].logical_member_id, first.logical_member_id);
    assert!(validate_replica_index(&replica, &logical).is_err());
}

#[test]
fn replica_keeps_equal_extent_bytes_with_distinct_remote_identities() {
    let first = member("member-a", "BTC", 0, 'a');
    let second = member("member-b", "ETH", 0, 'a');
    let logical = build(vec![first.clone(), second.clone()], None);
    let first_object = content_object('a', first.bytes, 'c');
    let second_object = content_object('a', second.bytes, 'd');
    let replica = build_replica(
        &logical,
        vec![
            ReplicaLocationInput {
                logical_member_id: first.logical_member_id,
                storage: MemberStorageLocation::OrderedExtents {
                    extents: vec![StoredExtent {
                        object: first_object,
                        offset: 0,
                        length: first.bytes,
                    }],
                },
            },
            ReplicaLocationInput {
                logical_member_id: second.logical_member_id,
                storage: MemberStorageLocation::OrderedExtents {
                    extents: vec![StoredExtent {
                        object: second_object,
                        offset: 0,
                        length: second.bytes,
                    }],
                },
            },
        ],
        None,
    );

    assert_eq!(replica.root.content_object_count, 2);
    assert_eq!(replica.root.total_stored_bytes, first.bytes + second.bytes);
    validate_replica_index(&replica, &logical).expect("distinct equal-byte extents remain valid");
}

#[test]
fn replica_requires_exact_new_membership_and_matching_logical_root() {
    let first = member("member-a", "ETH", 0, 'a');
    let logical = build(vec![first.clone()], None);
    let missing = build_replica_index(&logical, &replica_request(Vec::new()), None)
        .expect_err("missing location must fail");
    assert!(matches!(missing, IndexError::InvalidInput(_)));

    let replica = build_replica(&logical, vec![standalone_location(&first, 'c')], None);
    let other = member("member-b", "ETH", 1, 'b');
    let other_logical = build(vec![other], None);
    assert!(validate_replica_index(&replica, &other_logical).is_err());
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_projection_queries_exact_partition_and_normalizes_extents() {
    let first = member("member-a", "BTC", 0, 'a');
    let second = member("member-b", "ETH", 0, 'b');
    let logical = build(vec![first.clone(), second.clone()], None);
    let pack = content_object('c', 100, 'd');
    let replica = build_replica(
        &logical,
        vec![
            pack_location(&first.logical_member_id, &pack, 10, first.bytes),
            pack_location(&second.logical_member_id, &pack, 30, second.bytes),
        ],
        None,
    );
    let mut connection = Connection::open_in_memory().expect("in-memory SQLite");
    let stats =
        rebuild_sqlite_projection(&mut connection, &logical, &replica).expect("atomic projection");

    assert_eq!(stats.identity.logical_root_sha256, logical.root_sha256);
    assert_eq!(stats.identity.replica_root_sha256, replica.root_sha256);
    assert_eq!(stats.identity.member_count, 2);
    assert_eq!(stats.identity.content_object_count, 1);
    assert_eq!(stats.extent_count, 2);
    assert_eq!(stats.access_key_count, 2);
    assert_eq!(
        connection
            .query_row("SELECT COUNT(*) FROM member_extents", [], |row| {
                row.get::<_, i64>(0)
            })
            .expect("extent count"),
        2
    );

    let partition = logical.shards[0].descriptor.first_partition.clone();
    let selected =
        query_projected_partition(&connection, &partition).expect("partition projection query");
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].logical_member_id, first.logical_member_id);
    assert!(matches!(
        selected[0].storage,
        MemberStorageLocation::PackRange { offset: 10, .. }
    ));

    let access = query_projected_access(
        &connection,
        &ProjectedAccessQuery {
            provider_id: "fixture".to_owned(),
            source_dataset_id: "fixture_events".to_owned(),
            provider_schema_id: "fixture-events/v1".to_owned(),
            layout_revision: "fixture/layout-v1".to_owned(),
            access_shape_name: "entity_major".to_owned(),
            exact_match_tuple: vec![ScalarValue::Utf8("BTC".to_owned())],
            event_start_utc_ns: FIRST_HOUR_UTC_NS,
            event_end_utc_ns: FIRST_HOUR_UTC_NS + 3_600_000_000_000,
        },
    )
    .expect("provider-declared access query");
    assert_eq!(access.len(), 1);
    assert_eq!(access[0].logical_member_id, first.logical_member_id);
    assert_eq!(
        connection
            .query_row(
                "SELECT COUNT(*) FROM sqlite_schema \
                 WHERE type = 'index' AND name = 'access_keys_event_window'",
                [],
                |row| row.get::<_, i64>(0)
            )
            .expect("event-window access index"),
        1
    );
    assert_eq!(
        connection
            .query_row("SELECT COUNT(*) FROM access_keys", [], |row| {
                row.get::<_, i64>(0)
            })
            .expect("access key count"),
        2
    );
    let mut unknown = ProjectedAccessQuery {
        provider_id: "fixture".to_owned(),
        source_dataset_id: "fixture_events".to_owned(),
        provider_schema_id: "fixture-events/v1".to_owned(),
        layout_revision: "fixture/layout-v1".to_owned(),
        access_shape_name: "missing_shape".to_owned(),
        exact_match_tuple: vec![ScalarValue::Utf8("BTC".to_owned())],
        event_start_utc_ns: FIRST_HOUR_UTC_NS,
        event_end_utc_ns: FIRST_HOUR_UTC_NS + 3_600_000_000_000,
    };
    assert!(query_projected_access(&connection, &unknown).is_err());
    unknown.access_shape_name = "entity_major".to_owned();
    unknown.exact_match_tuple = vec![ScalarValue::Utf8("UNKNOWN".to_owned())];
    assert!(
        query_projected_access(&connection, &unknown)
            .expect("known shape with absent key")
            .is_empty()
    );
    unknown.exact_match_tuple = vec![ScalarValue::Utf8("BTC".to_owned())];
    unknown.event_start_utc_ns = FIRST_HOUR_UTC_NS + 3_600_000_000_000;
    unknown.event_end_utc_ns = FIRST_HOUR_UTC_NS + 7_200_000_000_000;
    assert!(
        query_projected_access(&connection, &unknown)
            .expect("indexed non-overlapping event window")
            .is_empty()
    );
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_projection_rebuild_is_atomic_and_replaces_roots_only_after_success() {
    let first = member("member-a", "ETH", 0, 'a');
    let late = member("member-b", "ETH", 1, 'b');
    let initial_logical = build(vec![first.clone()], None);
    let initial_replica = build_replica(
        &initial_logical,
        vec![standalone_location(&first, 'c')],
        None,
    );
    let current_logical = build(vec![first.clone(), late.clone()], Some(&initial_logical));
    let current_replica = build_replica(
        &current_logical,
        vec![standalone_location(&late, 'd')],
        Some((&initial_replica, &initial_logical)),
    );
    let mut connection = Connection::open_in_memory().expect("in-memory SQLite");
    rebuild_sqlite_projection(&mut connection, &initial_logical, &initial_replica)
        .expect("initial projection");
    let initial_identity = projected_identity(&connection)
        .expect("initial identity query")
        .expect("initial identity");

    connection
        .execute_batch(
            "CREATE TRIGGER inject_projection_failure
             BEFORE INSERT ON logical_members
             WHEN NEW.logical_member_id = 'member-b'
             BEGIN
               SELECT RAISE(ABORT, 'injected projection failure');
             END;",
        )
        .expect("failure trigger");
    assert!(
        rebuild_sqlite_projection(&mut connection, &current_logical, &current_replica).is_err()
    );
    assert_eq!(
        projected_identity(&connection).expect("identity after rollback"),
        Some(initial_identity)
    );
    assert_eq!(
        connection
            .query_row("SELECT COUNT(*) FROM logical_members", [], |row| {
                row.get::<_, i64>(0)
            })
            .expect("member count after rollback"),
        1
    );

    connection
        .execute_batch("DROP TRIGGER inject_projection_failure")
        .expect("remove failure trigger");
    let current = rebuild_sqlite_projection(&mut connection, &current_logical, &current_replica)
        .expect("successful replacement");
    assert_eq!(current.identity.member_count, 2);
    assert_eq!(
        projected_identity(&connection).expect("current identity"),
        Some(current.identity)
    );
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_projection_rejects_unknown_schema_and_uninitialized_queries() {
    let first = member("member-a", "ETH", 0, 'a');
    let logical = build(vec![first.clone()], None);
    let replica = build_replica(&logical, vec![standalone_location(&first, 'c')], None);
    let mut connection = Connection::open_in_memory().expect("in-memory SQLite");
    let partition = logical.shards[0].descriptor.first_partition.clone();
    assert!(query_projected_partition(&connection, &partition).is_err());

    connection
        .pragma_update(None, "user_version", 99)
        .expect("future schema marker");
    let error = rebuild_sqlite_projection(&mut connection, &logical, &replica)
        .expect_err("unknown projection schema must fail");
    assert!(matches!(error, IndexError::InvalidInput(_)));
}

#[test]
fn empty_members_need_no_remote_object_or_fetch_request() {
    let empty = empty_member("empty");
    let logical = build(vec![empty.clone()], None);
    let replica = build_replica(
        &logical,
        vec![ReplicaLocationInput {
            logical_member_id: empty.logical_member_id.clone(),
            storage: MemberStorageLocation::Empty,
        }],
        None,
    );
    validate_replica_index(&replica, &logical).expect("empty replica index");
    assert_eq!(logical.root.total_logical_bytes, 0);
    assert_eq!(replica.root.content_object_count, 0);
    assert_eq!(replica.root.total_stored_bytes, 0);

    let fetch = plan_member_fetches(
        &[FetchMember {
            logical_member_id: empty.logical_member_id,
            logical_bytes: 0,
            storage: MemberStorageLocation::Empty,
        }],
        &FetchPlanPolicy::exact_range_v1("fixture-generation-v1", "c".repeat(64), 1024 * 1024),
    )
    .expect("empty fetch plan");
    assert_eq!(fetch.plan.selected_member_count, 1);
    assert_eq!(fetch.plan.selected_logical_bytes, 0);
    assert_eq!(fetch.plan.unique_requested_bytes, 0);
    assert_eq!(fetch.plan.fetched_bytes, 0);
    assert_eq!(fetch.plan.fetch_amplification_bps, 0);
    assert_eq!(fetch.plan.request_count, 0);
    assert!(fetch.plan.objects.is_empty());

    #[cfg(feature = "sqlite")]
    {
        let mut connection = Connection::open_in_memory().expect("in-memory SQLite");
        let stats = rebuild_sqlite_projection(&mut connection, &logical, &replica)
            .expect("empty projection");
        assert_eq!(stats.extent_count, 0);
        assert_eq!(stats.identity.logical_bytes, 0);
    }
}

#[test]
fn fetch_planner_coalesces_a_realistic_orderbook_day_without_entity_overfetch() {
    const MEMBER_BYTES: u64 = 266_441;
    const MEMBER_COUNT: u64 = 186;
    const RANGE_BYTES: u64 = 4 * 1024 * 1024;
    let payload_bytes = MEMBER_BYTES * MEMBER_COUNT;
    let object = content_object('a', 32 + payload_bytes + 4_096, 'b');
    let members = (0..MEMBER_COUNT)
        .map(|index| FetchMember {
            logical_member_id: format!("market-{index:03}"),
            logical_bytes: MEMBER_BYTES,
            storage: MemberStorageLocation::PackRange {
                object: object.clone(),
                offset: 32 + index * MEMBER_BYTES,
                length: MEMBER_BYTES,
            },
        })
        .collect::<Vec<_>>();
    let policy =
        FetchPlanPolicy::exact_range_v1("aliyun-generation-v1", "c".repeat(64), RANGE_BYTES);

    let whole_day = plan_member_fetches(&members, &policy).expect("whole-day fetch plan");
    assert_eq!(whole_day.plan.objects.len(), 1);
    assert_eq!(whole_day.plan.request_count, 12);
    assert_eq!(whole_day.plan.unique_requested_bytes, payload_bytes);
    assert_eq!(whole_day.plan.fetched_bytes, payload_bytes);
    assert_eq!(whole_day.plan.fetch_amplification_bps, 10_000);

    let one_entity = plan_member_fetches(&members[73..74], &policy).expect("one-entity fetch plan");
    assert_eq!(one_entity.plan.request_count, 1);
    assert_eq!(one_entity.plan.fetched_bytes, MEMBER_BYTES);
    assert_eq!(
        one_entity.plan.objects[0].reads[0].offset,
        32 + 73 * MEMBER_BYTES
    );
}

#[test]
fn fetch_planner_enforces_both_range_and_amplification_bounds() {
    const RANGE_BYTES: u64 = 16 * 1024 * 1024;
    let object = content_object('a', 64 * 1024 * 1024, 'b');
    let first = FetchMember {
        logical_member_id: "first".to_owned(),
        logical_bytes: 100_000,
        storage: MemberStorageLocation::PackRange {
            object: object.clone(),
            offset: 1_000_000,
            length: 100_000,
        },
    };
    let second = FetchMember {
        logical_member_id: "second".to_owned(),
        logical_bytes: 100_000,
        storage: MemberStorageLocation::PackRange {
            object,
            offset: 1_150_000,
            length: 100_000,
        },
    };
    let policy =
        FetchPlanPolicy::exact_range_v1("aliyun-generation-v1", "c".repeat(64), RANGE_BYTES);
    let sparse = plan_member_fetches(&[first, second], &policy).expect("sparse fetch plan");
    assert_eq!(sparse.plan.request_count, 2);
    assert_eq!(sparse.plan.fetch_amplification_bps, 10_000);

    let large = FetchMember {
        logical_member_id: "large".to_owned(),
        logical_bytes: 40 * 1024 * 1024,
        storage: MemberStorageLocation::Standalone {
            object: content_object('d', 40 * 1024 * 1024, 'e'),
        },
    };
    let chunked = plan_member_fetches(&[large], &policy).expect("large object fetch plan");
    assert_eq!(chunked.plan.request_count, 3);
    assert!(
        chunked.plan.objects[0]
            .reads
            .iter()
            .all(|read| read.length <= RANGE_BYTES)
    );
}
