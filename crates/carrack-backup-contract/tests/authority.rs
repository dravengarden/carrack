//! Cross-crate authority-chain conformance tests.

#![cfg(feature = "compiler")]

use carrack_backup_contract::{
    ACCEPTED_PREDECESSOR_REPLICA_SCHEMA, AcceptedPredecessorReplica, BACKUP_SET_BINDING_SCHEMA,
    BackupSetBinding, BundleObjectSource, CANARY_TASK_SCHEMA, CanaryObjectShape, CanaryTaskSpec,
    ContentObjectKind, DESTINATION_BINDING_SCHEMA, DestinationBinding,
    INCREMENTAL_REPLICA_CONTENT_PLAN_SCHEMA, MAXIMUM_CANARY_OBJECT_BYTES, ObjectVerificationLevel,
    ObjectVerificationReceipt, PreparedDataObject, PublishedContentObjectReceipt,
    PublishedReplicaIndexObjectReceipt, RemoteContentObjectAuthority, ReplicaIndexObjectKind,
    ReplicaPlanPredecessor, ReplicaPlanRequest, VerificationPolicy, assemble_replica_index_root,
    compile_incremental_production_bundle_manifest,
    compile_incremental_production_restore_authority, compile_incremental_replica_publish_result,
    compile_production_bundle_manifest, compile_production_restore_authority,
    compile_replica_content_authority, compile_replica_content_plan,
    compile_replica_publish_result, decode_incremental_production_restore_authority,
    decode_production_bundle_manifest, decode_production_restore_authority,
    decode_replica_content_plan, decode_replica_publish_result, parse_replica_content_plan,
    parse_replica_publish_result, replica_destination_kind, replica_index_root_shell,
    summarize_content_receipt_pages, summarize_replica_index_publication,
    validate_replica_index_page_receipts, validate_replica_index_root_receipt,
    validate_replica_index_root_shell,
};
use carrack_backup_index::{
    ContentObjectRef, LayoutGroup, LogicalIndex, LogicalIndexPolicy, LogicalIndexRequest,
    MemberStorageLocation, ReplicaIndex, ReplicaIndexRequest, ReplicaLocationInput,
    build_logical_index, build_replica_index, read_logical_members,
};
use carrack_backup_layout::{
    AccessShape, AccessTimeMode, FieldRef, KeyTerm, LAYOUT_SCHEMA, LateMemberPolicy,
    LayoutRegistry, LayoutSpec, MemberDescriptor, ScalarValue, StandaloneHint, Transform,
    evaluate_layout,
};
use carrack_backup_pack::{
    DestinationCapabilities, PhysicalPlanArtifact, PhysicalPlanPolicy, PhysicalPlanRequest,
    physical_new_member_root, plan_physical_members, write_extent_set, write_pack,
};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::io::Cursor;

struct Fixture {
    backup_set: BackupSetBinding,
    destination: DestinationBinding,
    logical_index: LogicalIndex,
    physical_plan: PhysicalPlanArtifact,
    physical_policy: PhysicalPlanPolicy,
    prepared: Vec<PreparedDataObject>,
}

fn destination_capabilities(maximum_object_bytes: u64) -> DestinationCapabilities {
    DestinationCapabilities {
        generation: "aliyun-generation-v1".to_owned(),
        capability_digest: "d".repeat(64),
        maximum_object_bytes,
        exact_range_reads: true,
        maximum_range_bytes: Some(maximum_object_bytes),
    }
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn identity(field: FieldRef) -> KeyTerm {
    KeyTerm {
        field,
        transform: Transform::Identity,
    }
}

fn layout_spec() -> LayoutSpec {
    LayoutSpec {
        schema: LAYOUT_SCHEMA.to_owned(),
        provider_id: "fixture".to_owned(),
        dataset_id: "events".to_owned(),
        source_schema_id: "events/v1".to_owned(),
        layout_revision: "fixture/events-layout/v1".to_owned(),
        annotation_fields: Vec::new(),
        index_partition: vec![identity(FieldRef::SourceDatasetId)],
        usage_batch: vec![identity(FieldRef::SourceDatasetId)],
        pack_affinity: vec![
            identity(FieldRef::ProviderId),
            identity(FieldRef::SourceDatasetId),
            identity(FieldRef::ProviderSchemaId),
        ],
        batch_sort: vec![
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
            name: "time_major".to_owned(),
            exact_match: vec![identity(FieldRef::SourceDatasetId)],
            time_mode: AccessTimeMode::EventIntervalOverlap,
        }],
        standalone_hint: StandaloneHint::None,
        late_members: LateMemberPolicy::NewImmutableSegment,
    }
}

fn member(id: &str, body: &[u8], event_start_utc_ns: i64) -> MemberDescriptor {
    MemberDescriptor {
        provider_id: "fixture".to_owned(),
        logical_member_id: id.to_owned(),
        logical_path: format!("day=2026-08-09/{id}.bin"),
        source_dataset_id: "events".to_owned(),
        physical_format: "opaque".to_owned(),
        provider_schema_id: "events/v1".to_owned(),
        event_start_utc_ns,
        event_end_utc_ns: event_start_utc_ns + 1_000,
        bytes: u64::try_from(body.len()).expect("fixture length"),
        sha256: sha256(body),
        source_identity: format!("fixture/{id}@sha256:{}", sha256(body)),
        annotations: Vec::new(),
    }
}

fn fixture() -> Fixture {
    let bodies = BTreeMap::from([
        ("member-a".to_owned(), vec![b'a'; 10_000]),
        ("member-b".to_owned(), vec![b'b'; 11_000]),
    ]);
    let members = vec![
        member("member-a", &bodies["member-a"], 1_000),
        member("member-b", &bodies["member-b"], 2_000),
    ];
    let spec = layout_spec();
    let registry = LayoutRegistry::new(vec![spec.clone()]).expect("layout registry");
    let layout = evaluate_layout(&spec, &members).expect("provider layout evaluation");
    let logical_index = build_logical_index(
        &LogicalIndexRequest {
            backup_set_id: "set-fixture".to_owned(),
            layout_registry: registry,
            layout_groups: vec![LayoutGroup {
                plan: layout,
                members,
            }],
            policy: LogicalIndexPolicy::production_v1(),
        },
        None,
    )
    .expect("logical index");
    let logical_members = read_logical_members(&logical_index).expect("logical members");
    let mut physical_policy =
        PhysicalPlanPolicy::range_aware_v3(destination_capabilities(1024 * 1024));
    physical_policy.target_pack_bytes = 1024 * 1024;
    physical_policy.maximum_pack_bytes = 1024 * 1024;
    physical_policy.standalone_threshold_bytes = 1024 * 1024;
    let new_member_root = physical_new_member_root(&logical_members).expect("member root");
    let physical_plan = plan_physical_members(&PhysicalPlanRequest {
        logical_root_sha256: logical_index.root_sha256.clone(),
        predecessor_replica_root_sha256: None,
        expected_new_member_root: new_member_root,
        new_members: logical_members.clone(),
        policy: physical_policy.clone(),
    })
    .expect("physical plan");
    let pack = physical_plan
        .plan
        .packs
        .first()
        .expect("one provider-batched pack");
    let mut stored = Vec::new();
    let receipt = write_pack(&mut stored, pack, |planned| {
        bodies
            .get(&planned.logical_member_id)
            .cloned()
            .map(Cursor::new)
            .ok_or_else(|| {
                carrack_backup_pack::PackError::Source("missing fixture body".to_owned())
            })
    })
    .expect("sealed pack");
    let backup_set = BackupSetBinding {
        schema: BACKUP_SET_BINDING_SCHEMA.to_owned(),
        backup_set_id: logical_index.root.backup_set_id.clone(),
        materialization_receipt_id: "materialization-fixture".to_owned(),
        zfs_snapshot_guid: "123456789".to_owned(),
        accepted_member_manifest_sha256: "a".repeat(64),
        source_membership_root: logical_index.root.source_membership_root.clone(),
        layout_registry_root: logical_index.root.layout_registry_root.clone(),
        logical_index_root_sha256: logical_index.root_sha256.clone(),
        member_count: logical_index.root.member_count,
        total_logical_bytes: logical_index.root.total_logical_bytes,
    };
    let destination = DestinationBinding {
        schema: DESTINATION_BINDING_SCHEMA.to_owned(),
        destination_id: "aliyun-primary".to_owned(),
        destination_generation: "aliyun-generation-v1".to_owned(),
        adapter_kind: "aliyun-drive-open".to_owned(),
        adapter_version: "aliyun-open/v1".to_owned(),
        account_identity_digest: "b".repeat(64),
        root_identity_digest: "c".repeat(64),
        capability_digest: "d".repeat(64),
        transfer_endpoint: None,
    };
    Fixture {
        backup_set,
        destination,
        logical_index,
        physical_plan,
        physical_policy,
        prepared: vec![PreparedDataObject::Pack(receipt)],
    }
}

fn compile(fixture: &Fixture) -> carrack_backup_contract::ReplicaContentPlanArtifact {
    compile_replica_content_plan(ReplicaPlanRequest {
        backup_set: fixture.backup_set.clone(),
        destination: fixture.destination.clone(),
        logical_index: &fixture.logical_index,
        physical_plan: &fixture.physical_plan,
        physical_policy: &fixture.physical_policy,
        predecessor: None,
        prepared_data_objects: fixture.prepared.clone(),
        verification: VerificationPolicy {
            content_level: ObjectVerificationLevel::FullReadback,
            restore_drill_required: true,
            policy_revision: "aliyun-initial-full-readback/v1".to_owned(),
        },
    })
    .expect("production replica content plan")
}

fn full_readback(stored_sha256: &str, bytes: u64, identity: &str) -> ObjectVerificationReceipt {
    ObjectVerificationReceipt {
        level: ObjectVerificationLevel::FullReadback,
        verified_bytes: bytes,
        sample_count: 1,
        full_readback_sha256: Some(stored_sha256.to_owned()),
        evidence_root: sha256(
            format!("full-readback\0{identity}\0{stored_sha256}\0{bytes}").as_bytes(),
        ),
    }
}

fn content_receipts(
    plan: &carrack_backup_contract::ReplicaContentPlanArtifact,
) -> Vec<PublishedContentObjectReceipt> {
    plan.plan
        .content_objects
        .iter()
        .enumerate()
        .map(|(sequence, object)| {
            let remote_key = object.remote_key(
                &plan.plan.destination.destination_id,
                &plan.plan.backup_set.backup_set_id,
            );
            let remote_object_id = format!("remote-object-{sequence:010}");
            let provider_version = format!("provider-version-{sequence:010}");
            let remote_identity_digest =
                sha256(format!("{remote_key}\0{remote_object_id}\0{provider_version}").as_bytes());
            PublishedContentObjectReceipt {
                object_sequence: u64::try_from(sequence).expect("fixture sequence"),
                remote_object_id,
                provider_version,
                remote_identity_digest,
                object_bytes: object.stored_bytes,
                part_size_bytes: Some(object.stored_bytes),
                parts_uploaded: 1,
                ordered_part_receipts_digest: Some(sha256(
                    format!("part\0{sequence}\0{}", object.stored_sha256).as_bytes(),
                )),
                verification: full_readback(
                    &object.stored_sha256,
                    object.stored_bytes,
                    &format!("content-{sequence}"),
                ),
            }
        })
        .collect()
}

fn replica_content_objects(
    plan: &carrack_backup_contract::ReplicaContentPlanArtifact,
    receipts: &[PublishedContentObjectReceipt],
) -> Vec<ContentObjectRef> {
    plan.plan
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
        .collect()
}

fn build_published_replica(
    fixture: &Fixture,
    plan: &carrack_backup_contract::ReplicaContentPlanArtifact,
    receipts: &[PublishedContentObjectReceipt],
) -> ReplicaIndex {
    let (pack_sequence, pack_object) = plan
        .plan
        .content_objects
        .iter()
        .enumerate()
        .find(|(_, object)| object.kind == ContentObjectKind::Pack)
        .expect("one planned pack");
    let pack = fixture
        .physical_plan
        .plan
        .packs
        .first()
        .expect("one physical pack");
    let remote_pack = ContentObjectRef {
        stored_sha256: pack_object.stored_sha256.clone(),
        stored_bytes: pack_object.stored_bytes,
        remote_identity_digest: receipts[pack_sequence].remote_identity_digest.clone(),
    };
    let new_locations = pack
        .members
        .iter()
        .map(|member| ReplicaLocationInput {
            logical_member_id: member.logical_member_id.clone(),
            storage: MemberStorageLocation::PackRange {
                object: remote_pack.clone(),
                offset: member.offset,
                length: member.length,
            },
        })
        .collect();
    build_replica_index(
        &fixture.logical_index,
        &ReplicaIndexRequest {
            replica_id: plan.plan.destination.destination_id.clone(),
            destination_kind: replica_destination_kind(&plan.plan),
            destination_generation: plan.plan.destination.destination_generation.clone(),
            physical_plan_revision: plan.plan.physical_planner_revision.clone(),
            packer_revision: plan.plan.packer_revision.clone(),
            new_locations,
            policy: LogicalIndexPolicy::production_v1(),
        },
        None,
    )
    .expect("published replica index")
}

fn index_receipt(
    kind: ReplicaIndexObjectKind,
    plan_identity: &str,
    stored_sha256: &str,
    stored_bytes: u64,
) -> PublishedReplicaIndexObjectReceipt {
    let remote_object_id = format!("index-object-{plan_identity}");
    let provider_version = format!("index-version-{plan_identity}");
    PublishedReplicaIndexObjectReceipt {
        kind,
        plan_identity: plan_identity.to_owned(),
        stored_sha256: stored_sha256.to_owned(),
        stored_bytes,
        remote_identity_digest: sha256(
            format!("{remote_object_id}\0{provider_version}\0{stored_sha256}").as_bytes(),
        ),
        remote_object_id,
        provider_version,
        part_size_bytes: Some(stored_bytes),
        parts_uploaded: 1,
        ordered_part_receipts_digest: Some(sha256(
            format!("index-part\0{plan_identity}\0{stored_sha256}").as_bytes(),
        )),
        verification: full_readback(
            stored_sha256,
            stored_bytes,
            &format!("index-{plan_identity}"),
        ),
    }
}

fn index_receipts(replica: &ReplicaIndex) -> Vec<PublishedReplicaIndexObjectReceipt> {
    let mut receipts = replica
        .shards
        .iter()
        .map(|shard| {
            index_receipt(
                ReplicaIndexObjectKind::LocationManifest,
                &shard.descriptor.stored_sha256,
                &shard.descriptor.stored_sha256,
                shard.descriptor.stored_bytes,
            )
        })
        .chain(replica.pages.iter().map(|page| {
            index_receipt(
                ReplicaIndexObjectKind::LocationList,
                &format!("page-{:010}", page.page.sequence),
                &page.descriptor.page_sha256,
                page.descriptor.page_bytes,
            )
        }))
        .chain(std::iter::once(index_receipt(
            ReplicaIndexObjectKind::ReplicaRoot,
            "replica-root",
            &replica.root_sha256,
            u64::try_from(replica.root_body.len()).expect("fixture root bytes"),
        )))
        .collect::<Vec<_>>();
    receipts.sort_by(|left, right| {
        (left.kind, left.plan_identity.as_str()).cmp(&(right.kind, right.plan_identity.as_str()))
    });
    receipts
}

fn planned_data_shape(spec: &LayoutSpec) -> (usize, usize) {
    let members = vec![
        member("member-a", &[b'a'; 10_000], 1_000),
        member("member-b", &[b'b'; 11_000], 2_000),
    ];
    let registry = LayoutRegistry::new(vec![spec.clone()]).expect("layout registry");
    let layout = evaluate_layout(spec, &members).expect("provider layout evaluation");
    let logical_index = build_logical_index(
        &LogicalIndexRequest {
            backup_set_id: "set-provider-batches".to_owned(),
            layout_registry: registry,
            layout_groups: vec![LayoutGroup {
                plan: layout,
                members,
            }],
            policy: LogicalIndexPolicy::production_v1(),
        },
        None,
    )
    .expect("logical index");
    let logical_members = read_logical_members(&logical_index).expect("logical members");
    let mut policy = PhysicalPlanPolicy::range_aware_v3(destination_capabilities(1024 * 1024));
    policy.target_pack_bytes = 1024 * 1024;
    policy.maximum_pack_bytes = 1024 * 1024;
    policy.standalone_threshold_bytes = 1024 * 1024;
    policy.allow_cross_usage_batch_packs = false;
    let new_member_root = physical_new_member_root(&logical_members).expect("member root");
    let plan = plan_physical_members(&PhysicalPlanRequest {
        logical_root_sha256: logical_index.root_sha256,
        predecessor_replica_root_sha256: None,
        expected_new_member_root: new_member_root,
        new_members: logical_members.clone(),
        policy,
    })
    .expect("physical plan")
    .plan;
    (plan.packs.len(), plan.standalone_objects.len())
}

#[test]
fn provider_layout_index_and_physical_plan_form_one_authority_chain() {
    let fixture = fixture();
    let artifact = compile(&fixture);

    assert_eq!(
        artifact.plan.backup_set.layout_registry_root,
        fixture.logical_index.root.layout_registry_root
    );
    assert_eq!(
        artifact.plan.physical_policy_digest,
        fixture.physical_plan.plan.policy_digest
    );
    assert!(
        artifact
            .plan
            .content_objects
            .iter()
            .any(|object| object.kind == carrack_backup_contract::ContentObjectKind::Pack)
    );
    assert_eq!(
        decode_replica_content_plan(&artifact.body).expect("round trip"),
        artifact
    );

    let reordered =
        serde_json::to_vec(&serde_json::from_slice::<Value>(&artifact.body).expect("plan value"))
            .expect("reordered plan");
    assert_ne!(reordered, artifact.body);
    assert!(decode_replica_content_plan(&reordered).is_err());
    assert_eq!(
        parse_replica_content_plan(&reordered).expect("transport-normalized plan"),
        artifact
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the empty generation keeps its full cross-crate authority chain visible"
)]
fn empty_member_generation_has_complete_authority_without_a_fake_remote_object() {
    let members = vec![member("empty", &[], 1_000)];
    let spec = layout_spec();
    let registry = LayoutRegistry::new(vec![spec.clone()]).expect("empty layout registry");
    let layout = evaluate_layout(&spec, &members).expect("empty provider layout");
    let logical_index = build_logical_index(
        &LogicalIndexRequest {
            backup_set_id: "set-empty".to_owned(),
            layout_registry: registry,
            layout_groups: vec![LayoutGroup {
                plan: layout,
                members,
            }],
            policy: LogicalIndexPolicy::production_v1(),
        },
        None,
    )
    .expect("empty logical index");
    let logical_members = read_logical_members(&logical_index).expect("empty logical members");
    let mut physical_policy =
        PhysicalPlanPolicy::range_aware_v5(destination_capabilities(1024 * 1024));
    physical_policy.target_pack_bytes = 1024 * 1024;
    physical_policy.maximum_pack_bytes = 1024 * 1024;
    physical_policy.standalone_threshold_bytes = 1024 * 1024;
    let physical_plan = plan_physical_members(&PhysicalPlanRequest {
        logical_root_sha256: logical_index.root_sha256.clone(),
        predecessor_replica_root_sha256: None,
        expected_new_member_root: physical_new_member_root(&logical_members)
            .expect("empty member root"),
        new_members: logical_members,
        policy: physical_policy.clone(),
    })
    .expect("empty physical plan");
    let fixture = Fixture {
        backup_set: BackupSetBinding {
            schema: BACKUP_SET_BINDING_SCHEMA.to_owned(),
            backup_set_id: logical_index.root.backup_set_id.clone(),
            materialization_receipt_id: "materialization-empty".to_owned(),
            zfs_snapshot_guid: "123456700".to_owned(),
            accepted_member_manifest_sha256: "a".repeat(64),
            source_membership_root: logical_index.root.source_membership_root.clone(),
            layout_registry_root: logical_index.root.layout_registry_root.clone(),
            logical_index_root_sha256: logical_index.root_sha256.clone(),
            member_count: logical_index.root.member_count,
            total_logical_bytes: logical_index.root.total_logical_bytes,
        },
        destination: DestinationBinding {
            schema: DESTINATION_BINDING_SCHEMA.to_owned(),
            destination_id: "aliyun-primary".to_owned(),
            destination_generation: "aliyun-generation-v1".to_owned(),
            adapter_kind: "aliyun-drive-open".to_owned(),
            adapter_version: "aliyun-open/v1".to_owned(),
            account_identity_digest: "b".repeat(64),
            root_identity_digest: "c".repeat(64),
            capability_digest: "d".repeat(64),
            transfer_endpoint: None,
        },
        logical_index,
        physical_plan,
        physical_policy,
        prepared: Vec::new(),
    };
    let plan = compile(&fixture);
    assert_eq!(fixture.backup_set.total_logical_bytes, 0);
    assert_eq!(fixture.physical_plan.plan.content_object_count, 0);
    assert!(plan.plan.content_objects.iter().all(|object| !matches!(
        object.kind,
        ContentObjectKind::Standalone | ContentObjectKind::Extent | ContentObjectKind::Pack
    )));

    let receipts = content_receipts(&plan);
    let replica = build_replica_index(
        &fixture.logical_index,
        &ReplicaIndexRequest {
            replica_id: plan.plan.destination.destination_id.clone(),
            destination_kind: replica_destination_kind(&plan.plan),
            destination_generation: plan.plan.destination.destination_generation.clone(),
            physical_plan_revision: plan.plan.physical_planner_revision.clone(),
            packer_revision: plan.plan.packer_revision.clone(),
            new_locations: vec![ReplicaLocationInput {
                logical_member_id: "empty".to_owned(),
                storage: MemberStorageLocation::Empty,
            }],
            policy: LogicalIndexPolicy::production_v1(),
        },
        None,
    )
    .expect("empty replica index");
    assert_eq!(replica.root.content_object_count, 0);
    assert_eq!(replica.root.total_stored_bytes, 0);
    let compilation = compile_replica_publish_result(
        &plan,
        &replica.root,
        &replica
            .pages
            .iter()
            .map(|page| page.page.clone())
            .collect::<Vec<_>>(),
        &receipts,
        &index_receipts(&replica),
    )
    .expect("empty publish result");
    let predecessor = AcceptedPredecessorReplica {
        schema: ACCEPTED_PREDECESSOR_REPLICA_SCHEMA.to_owned(),
        backup_replica_plan_id: "brplan_empty".to_owned(),
        backup_set_id: plan.plan.backup_set.backup_set_id.clone(),
        contract_digest: plan.sha256,
        publish_result_digest: compilation.result.sha256,
        logical_root_sha256: fixture.logical_index.root_sha256,
        replica_root_sha256: replica.root_sha256,
        destination_generation: plan.plan.destination.destination_generation,
        remote_identity_root: replica.root.remote_identity_root,
        member_count: replica.root.member_count,
        total_logical_bytes: replica.root.total_logical_bytes,
        content_object_count: 0,
        total_stored_bytes: 0,
    };
    let content = compile_replica_content_authority(&predecessor, Vec::new())
        .expect("empty flattened content authority");
    assert!(content.authority.objects.is_empty());

    let mut impossible_content = predecessor;
    impossible_content.content_object_count = 1;
    impossible_content.total_stored_bytes = 1;
    assert!(compile_replica_content_authority(&impossible_content, Vec::new()).is_err());
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "the two-generation authority chain remains visible as one end-to-end regression"
)]
fn incremental_plan_uploads_only_new_data_and_roots_the_complete_replica() {
    let predecessor_fixture = fixture();
    let predecessor_plan = compile(&predecessor_fixture);
    let predecessor_receipts = content_receipts(&predecessor_plan);
    let predecessor_replica = build_published_replica(
        &predecessor_fixture,
        &predecessor_plan,
        &predecessor_receipts,
    );
    let predecessor_pages = predecessor_replica
        .pages
        .iter()
        .map(|page| page.page.clone())
        .collect::<Vec<_>>();
    let predecessor_result = compile_replica_publish_result(
        &predecessor_plan,
        &predecessor_replica.root,
        &predecessor_pages,
        &predecessor_receipts,
        &index_receipts(&predecessor_replica),
    )
    .expect("verified predecessor result");
    let predecessor_content = replica_content_objects(&predecessor_plan, &predecessor_receipts);

    let bodies = BTreeMap::from([
        ("member-a".to_owned(), vec![b'a'; 10_000]),
        ("member-b".to_owned(), vec![b'b'; 11_000]),
        ("member-c".to_owned(), vec![b'c'; 12_000]),
        ("member-d".to_owned(), vec![b'd'; 13_000]),
    ]);
    let members = vec![
        member("member-a", &bodies["member-a"], 1_000),
        member("member-b", &bodies["member-b"], 2_000),
        member("member-c", &bodies["member-c"], 3_000),
        member("member-d", &bodies["member-d"], 4_000),
    ];
    let spec = layout_spec();
    let registry = LayoutRegistry::new(vec![spec.clone()]).expect("successor layout registry");
    let layout = evaluate_layout(&spec, &members).expect("successor provider layout");
    let logical_index = build_logical_index(
        &LogicalIndexRequest {
            backup_set_id: "set-fixture-next".to_owned(),
            layout_registry: registry,
            layout_groups: vec![LayoutGroup {
                plan: layout,
                members,
            }],
            policy: LogicalIndexPolicy::production_v1(),
        },
        Some(&predecessor_fixture.logical_index),
    )
    .expect("append-only successor logical index");
    let new_members = read_logical_members(&logical_index)
        .expect("successor logical members")
        .into_iter()
        .filter(|member| matches!(member.logical_member_id.as_str(), "member-c" | "member-d"))
        .collect::<Vec<_>>();
    let new_member_root = physical_new_member_root(&new_members).expect("new-member root");
    let physical_plan = plan_physical_members(&PhysicalPlanRequest {
        logical_root_sha256: logical_index.root_sha256.clone(),
        predecessor_replica_root_sha256: Some(predecessor_replica.root_sha256.clone()),
        expected_new_member_root: new_member_root,
        new_members,
        policy: predecessor_fixture.physical_policy.clone(),
    })
    .expect("incremental physical plan");
    let new_pack = physical_plan
        .plan
        .packs
        .first()
        .expect("one newly sealed pack");
    let mut stored = Vec::new();
    let new_pack_receipt = write_pack(&mut stored, new_pack, |planned| {
        bodies
            .get(&planned.logical_member_id)
            .cloned()
            .map(Cursor::new)
            .ok_or_else(|| {
                carrack_backup_pack::PackError::Source("missing successor body".to_owned())
            })
    })
    .expect("seal incremental pack");
    let backup_set = BackupSetBinding {
        schema: BACKUP_SET_BINDING_SCHEMA.to_owned(),
        backup_set_id: logical_index.root.backup_set_id.clone(),
        materialization_receipt_id: "materialization-fixture-next".to_owned(),
        zfs_snapshot_guid: "123456790".to_owned(),
        accepted_member_manifest_sha256: "e".repeat(64),
        source_membership_root: logical_index.root.source_membership_root.clone(),
        layout_registry_root: logical_index.root.layout_registry_root.clone(),
        logical_index_root_sha256: logical_index.root_sha256.clone(),
        member_count: logical_index.root.member_count,
        total_logical_bytes: logical_index.root.total_logical_bytes,
    };
    let predecessor_binding = AcceptedPredecessorReplica {
        schema: ACCEPTED_PREDECESSOR_REPLICA_SCHEMA.to_owned(),
        backup_replica_plan_id: "brplan_predecessor".to_owned(),
        backup_set_id: predecessor_plan.plan.backup_set.backup_set_id.clone(),
        contract_digest: predecessor_plan.sha256.clone(),
        publish_result_digest: predecessor_result.result.sha256.clone(),
        logical_root_sha256: predecessor_fixture.logical_index.root_sha256.clone(),
        replica_root_sha256: predecessor_replica.root_sha256.clone(),
        destination_generation: predecessor_plan
            .plan
            .destination
            .destination_generation
            .clone(),
        remote_identity_root: predecessor_replica.root.remote_identity_root.clone(),
        member_count: predecessor_replica.root.member_count,
        total_logical_bytes: predecessor_replica.root.total_logical_bytes,
        content_object_count: predecessor_replica.root.content_object_count,
        total_stored_bytes: predecessor_replica.root.total_stored_bytes,
    };
    let plan = compile_replica_content_plan(ReplicaPlanRequest {
        backup_set,
        destination: predecessor_fixture.destination.clone(),
        logical_index: &logical_index,
        physical_plan: &physical_plan,
        physical_policy: &predecessor_fixture.physical_policy,
        predecessor: Some(ReplicaPlanPredecessor {
            binding: predecessor_binding,
            logical_index: &predecessor_fixture.logical_index,
            replica_index: &predecessor_replica,
        }),
        prepared_data_objects: vec![PreparedDataObject::Pack(new_pack_receipt)],
        verification: VerificationPolicy {
            content_level: ObjectVerificationLevel::FullReadback,
            restore_drill_required: true,
            policy_revision: "aliyun-incremental-full-readback/v1".to_owned(),
        },
    })
    .expect("incremental production plan");
    assert_eq!(plan.plan.schema, INCREMENTAL_REPLICA_CONTENT_PLAN_SCHEMA);
    assert_eq!(
        plan.plan
            .content_objects
            .iter()
            .filter(|object| matches!(object.kind, ContentObjectKind::Pack))
            .count(),
        1
    );
    let mut inherited_authority = predecessor_plan
        .plan
        .content_objects
        .iter()
        .zip(&predecessor_receipts)
        .filter(|(object, _)| {
            matches!(
                object.kind,
                ContentObjectKind::Standalone | ContentObjectKind::Extent | ContentObjectKind::Pack
            )
        })
        .map(|(object, receipt)| RemoteContentObjectAuthority {
            stored_sha256: object.stored_sha256.clone(),
            stored_bytes: object.stored_bytes,
            remote_object_id: receipt.remote_object_id.clone(),
            provider_version: receipt.provider_version.clone(),
            remote_identity_digest: receipt.remote_identity_digest.clone(),
        })
        .collect::<Vec<_>>();
    inherited_authority.sort_by_key(RemoteContentObjectAuthority::content_object_ref);
    let predecessor_authority = compile_replica_content_authority(
        plan.plan.predecessor.as_ref().expect("predecessor binding"),
        inherited_authority,
    )
    .expect("flattened predecessor content authority");
    let sources = plan
        .plan
        .content_objects
        .iter()
        .enumerate()
        .map(|(sequence, _)| BundleObjectSource::BundleFile {
            relative_path: format!("objects/{sequence:010}.blob"),
        })
        .collect();
    let bundle =
        compile_incremental_production_bundle_manifest(&plan, sources, &predecessor_authority)
            .expect("incremental bundle manifest");
    assert_eq!(
        bundle
            .manifest
            .predecessor
            .as_ref()
            .expect("bundle predecessor")
            .replica_root_sha256,
        predecessor_replica.root_sha256
    );

    let receipts = content_receipts(&plan);
    let (pack_sequence, pack_object) = plan
        .plan
        .content_objects
        .iter()
        .enumerate()
        .find(|(_, object)| object.kind == ContentObjectKind::Pack)
        .expect("new pack content object");
    let remote_pack = ContentObjectRef {
        stored_sha256: pack_object.stored_sha256.clone(),
        stored_bytes: pack_object.stored_bytes,
        remote_identity_digest: receipts[pack_sequence].remote_identity_digest.clone(),
    };
    let locations = new_pack
        .members
        .iter()
        .map(|member| ReplicaLocationInput {
            logical_member_id: member.logical_member_id.clone(),
            storage: MemberStorageLocation::PackRange {
                object: remote_pack.clone(),
                offset: member.offset,
                length: member.length,
            },
        })
        .collect();
    let replica = build_replica_index(
        &logical_index,
        &ReplicaIndexRequest {
            replica_id: plan.plan.destination.destination_id.clone(),
            destination_kind: replica_destination_kind(&plan.plan),
            destination_generation: plan.plan.destination.destination_generation.clone(),
            physical_plan_revision: plan.plan.physical_planner_revision.clone(),
            packer_revision: plan.plan.packer_revision.clone(),
            new_locations: locations,
            policy: LogicalIndexPolicy::production_v1(),
        },
        Some((&predecessor_replica, &predecessor_fixture.logical_index)),
    )
    .expect("complete incremental replica index");
    let pages = replica
        .pages
        .iter()
        .map(|page| page.page.clone())
        .collect::<Vec<_>>();
    let compilation = compile_incremental_replica_publish_result(
        &plan,
        &replica.root,
        &pages,
        &receipts,
        &predecessor_content,
        &index_receipts(&replica),
    )
    .expect("incremental result roots complete authority");
    assert_eq!(
        replica.root.predecessor_root_sha256.as_deref(),
        Some(predecessor_replica.root_sha256.as_str())
    );
    assert_eq!(replica.root.member_count, 4);
    assert_eq!(
        compilation.result.result.content_receipt_count,
        plan.plan.content_object_count
    );
    let mut complete_authority = predecessor_authority
        .authority
        .objects
        .iter()
        .cloned()
        .map(|object| (object.content_object_ref(), object))
        .collect::<BTreeMap<_, _>>();
    for (object, receipt) in plan.plan.content_objects.iter().zip(&receipts) {
        if matches!(
            object.kind,
            ContentObjectKind::Standalone | ContentObjectKind::Extent | ContentObjectKind::Pack
        ) {
            let authority = RemoteContentObjectAuthority {
                stored_sha256: object.stored_sha256.clone(),
                stored_bytes: object.stored_bytes,
                remote_object_id: receipt.remote_object_id.clone(),
                provider_version: receipt.provider_version.clone(),
                remote_identity_digest: receipt.remote_identity_digest.clone(),
            };
            complete_authority.insert(authority.content_object_ref(), authority);
        }
    }
    let successor_binding = AcceptedPredecessorReplica {
        schema: ACCEPTED_PREDECESSOR_REPLICA_SCHEMA.to_owned(),
        backup_replica_plan_id: "brplan_successor".to_owned(),
        backup_set_id: plan.plan.backup_set.backup_set_id.clone(),
        contract_digest: plan.sha256.clone(),
        publish_result_digest: compilation.result.sha256.clone(),
        logical_root_sha256: logical_index.root_sha256.clone(),
        replica_root_sha256: replica.root_sha256.clone(),
        destination_generation: plan.plan.destination.destination_generation.clone(),
        remote_identity_root: replica.root.remote_identity_root.clone(),
        member_count: replica.root.member_count,
        total_logical_bytes: replica.root.total_logical_bytes,
        content_object_count: replica.root.content_object_count,
        total_stored_bytes: replica.root.total_stored_bytes,
    };
    let complete_authority = compile_replica_content_authority(
        &successor_binding,
        complete_authority.into_values().collect(),
    )
    .expect("complete successor remote authority");
    let content_pages = content_pages_for(&compilation);
    let index_pages = compilation
        .replica_index_receipt_pages
        .iter()
        .map(|page| page.page.clone())
        .collect::<Vec<_>>();
    let restore_authority = compile_incremental_production_restore_authority(
        &plan,
        &compilation.result,
        "brplan_successor",
        "publish_successor",
        1,
        &content_pages,
        &index_pages,
        &complete_authority,
    )
    .expect("incremental restore authority");
    assert!(
        compile_production_restore_authority(
            &plan,
            &compilation.result,
            "brplan_successor",
            "publish_successor",
            1,
            &content_pages,
            &index_pages,
        )
        .is_err()
    );
    assert_eq!(
        decode_incremental_production_restore_authority(
            &plan,
            &compilation.result,
            &restore_authority.body,
            &content_pages,
            &index_pages,
            &complete_authority.body,
        )
        .expect("incremental restore authority round trip"),
        (restore_authority, complete_authority)
    );
    assert!(
        compile_replica_publish_result(
            &plan,
            &replica.root,
            &pages,
            &receipts,
            &index_receipts(&replica),
        )
        .is_err()
    );
    let mut drifted_predecessor = predecessor_content;
    drifted_predecessor[0].remote_identity_digest = "0".repeat(64);
    assert!(
        compile_incremental_replica_publish_result(
            &plan,
            &replica.root,
            &pages,
            &receipts,
            &drifted_predecessor,
            &index_receipts(&replica),
        )
        .is_err()
    );
}

#[test]
fn production_bundle_is_canonical_complete_and_plan_bound() {
    let plan = compile(&fixture());
    let sources = plan
        .plan
        .content_objects
        .iter()
        .enumerate()
        .map(|(sequence, _)| BundleObjectSource::BundleFile {
            relative_path: format!("objects/{sequence:010}.blob"),
        })
        .collect();
    let bundle =
        compile_production_bundle_manifest(&plan, sources).expect("production bundle manifest");

    assert_eq!(
        decode_production_bundle_manifest(&plan, &bundle.body).expect("strict bundle round trip"),
        bundle
    );
    let reordered =
        serde_json::to_vec(&serde_json::from_slice::<Value>(&bundle.body).expect("bundle value"))
            .expect("reordered bundle");
    assert_ne!(reordered, bundle.body);
    assert!(decode_production_bundle_manifest(&plan, &reordered).is_err());
}

#[test]
fn production_bundle_rejects_unsealed_generated_sources_and_unsafe_paths() {
    let plan = compile(&fixture());
    let mut sources = plan
        .plan
        .content_objects
        .iter()
        .enumerate()
        .map(|(sequence, _)| BundleObjectSource::BundleFile {
            relative_path: format!("objects/{sequence:010}.blob"),
        })
        .collect::<Vec<_>>();
    let pack_sequence = plan
        .plan
        .content_objects
        .iter()
        .position(|object| object.kind == ContentObjectKind::Pack)
        .expect("pack sequence");
    sources[pack_sequence] = BundleObjectSource::SnapshotFile {
        relative_path: "day=2026-08-09/member-a.bin".to_owned(),
    };
    assert!(compile_production_bundle_manifest(&plan, sources).is_err());

    let mut unsafe_sources = plan
        .plan
        .content_objects
        .iter()
        .enumerate()
        .map(|(sequence, _)| BundleObjectSource::BundleFile {
            relative_path: format!("objects/{sequence:010}.blob"),
        })
        .collect::<Vec<_>>();
    unsafe_sources[0] = BundleObjectSource::BundleFile {
        relative_path: "../outside".to_owned(),
    };
    assert!(compile_production_bundle_manifest(&plan, unsafe_sources).is_err());
}

#[test]
fn production_publish_result_is_bounded_and_binds_all_remote_evidence() {
    let fixture = fixture();
    let plan = compile(&fixture);
    let content_receipts = content_receipts(&plan);
    let replica = build_published_replica(&fixture, &plan, &content_receipts);
    let compilation = compile_replica_publish_result(
        &plan,
        &replica.root,
        &replica
            .pages
            .iter()
            .map(|page| page.page.clone())
            .collect::<Vec<_>>(),
        &content_receipts,
        &index_receipts(&replica),
    )
    .expect("strict production result");

    assert!(compilation.result.body.len() < 4 * 1024);
    assert!(
        compilation
            .content_receipt_pages
            .iter()
            .all(|page| page.body.len() < 64 * 1024)
    );
    assert!(
        compilation
            .replica_index_receipt_pages
            .iter()
            .all(|page| page.body.len() <= 48 * 1024)
    );
    let descriptors = compilation
        .content_receipt_pages
        .iter()
        .map(|page| page.descriptor.clone())
        .collect::<Vec<_>>();
    let summary =
        summarize_content_receipt_pages(&plan, &descriptors).expect("receipt descriptor authority");
    assert_eq!(
        summary.root,
        compilation.result.result.content_receipt_manifest_root
    );
    assert_eq!(
        decode_replica_publish_result(&plan, &compilation.result.body).expect("result round trip"),
        compilation.result
    );

    let reordered_result = serde_json::to_vec(
        &serde_json::from_slice::<Value>(&compilation.result.body).expect("result value"),
    )
    .expect("reordered result");
    assert_ne!(reordered_result, compilation.result.body);
    assert!(decode_replica_publish_result(&plan, &reordered_result).is_err());
    assert_eq!(
        parse_replica_publish_result(&plan, &reordered_result)
            .expect("transport-normalized result"),
        compilation.result
    );

    let shell = replica_index_root_shell(&replica.root);
    validate_replica_index_root_shell(&plan, &shell).expect("root shell");
    assert_eq!(
        assemble_replica_index_root(
            &shell,
            replica
                .pages
                .iter()
                .map(|page| page.descriptor.clone())
                .collect(),
        )
        .expect("reassembled replica root"),
        replica.root
    );

    let value: Value =
        serde_json::from_slice(&compilation.result.body).expect("bounded result JSON");
    assert!(value.get("content_receipts").is_none());
    assert!(value.get("replica_index_receipts").is_none());
    assert!(value.get("replica_index_pages").is_none());
    assert!(value.get("replica_index_root").is_none());
}

#[test]
fn production_restore_authority_is_content_addressed_and_rejects_page_drift() {
    let fixture = fixture();
    let plan = compile(&fixture);
    let content_receipts = content_receipts(&plan);
    let replica = build_published_replica(&fixture, &plan, &content_receipts);
    let compilation = compile_replica_publish_result(
        &plan,
        &replica.root,
        &replica
            .pages
            .iter()
            .map(|page| page.page.clone())
            .collect::<Vec<_>>(),
        &content_receipts,
        &index_receipts(&replica),
    )
    .expect("strict production result");
    let content_pages = compilation
        .content_receipt_pages
        .iter()
        .map(|page| page.page.clone())
        .collect::<Vec<_>>();
    let index_pages = compilation
        .replica_index_receipt_pages
        .iter()
        .map(|page| page.page.clone())
        .collect::<Vec<_>>();
    let authority = compile_production_restore_authority(
        &plan,
        &compilation.result,
        "replica-plan-fixture",
        "publish-task-fixture",
        7,
        &content_pages,
        &index_pages,
    )
    .expect("sealed restore authority");

    assert_eq!(
        decode_production_restore_authority(
            &plan,
            &compilation.result,
            &authority.body,
            &content_pages,
            &index_pages,
        )
        .expect("restore authority round trip"),
        authority
    );
    assert_eq!(authority.sha256, sha256(&authority.body));

    let mut drifted_content_pages = content_pages;
    drifted_content_pages[0].receipts[0].remote_object_id = "different-object".to_owned();
    assert!(
        decode_production_restore_authority(
            &plan,
            &compilation.result,
            &authority.body,
            &drifted_content_pages,
            &index_pages,
        )
        .is_err()
    );

    let mut noncanonical = authority.body.clone();
    noncanonical.push(b'\n');
    assert!(
        decode_production_restore_authority(
            &plan,
            &compilation.result,
            &noncanonical,
            &content_pages_for(&compilation),
            &index_pages,
        )
        .is_err()
    );
}

fn content_pages_for(
    compilation: &carrack_backup_contract::ReplicaPublishCompilation,
) -> Vec<carrack_backup_contract::ContentReceiptPage> {
    compilation
        .content_receipt_pages
        .iter()
        .map(|page| page.page.clone())
        .collect()
}

#[test]
fn production_publish_evidence_fails_closed_on_remote_or_index_drift() {
    let fixture = fixture();
    let plan = compile(&fixture);
    let receipts = content_receipts(&plan);
    let replica = build_published_replica(&fixture, &plan, &receipts);
    let pages = replica
        .pages
        .iter()
        .map(|page| page.page.clone())
        .collect::<Vec<_>>();
    let index_receipts = index_receipts(&replica);

    let mut corrupt_readback = receipts.clone();
    corrupt_readback[0].verification.full_readback_sha256 = Some("0".repeat(64));
    assert!(
        compile_replica_publish_result(
            &plan,
            &replica.root,
            &pages,
            &corrupt_readback,
            &index_receipts,
        )
        .is_err()
    );

    let mut drifted_remote = receipts.clone();
    let pack_sequence = plan
        .plan
        .content_objects
        .iter()
        .position(|object| object.kind == ContentObjectKind::Pack)
        .expect("pack sequence");
    drifted_remote[pack_sequence].remote_identity_digest = "1".repeat(64);
    assert!(
        compile_replica_publish_result(
            &plan,
            &replica.root,
            &pages,
            &drifted_remote,
            &index_receipts,
        )
        .is_err()
    );

    let mut incomplete_index = index_receipts;
    incomplete_index.pop();
    assert!(
        compile_replica_publish_result(&plan, &replica.root, &pages, &receipts, &incomplete_index,)
            .is_err()
    );
}

#[test]
fn staged_replica_index_evidence_requires_exact_page_and_root_coverage() {
    let fixture = fixture();
    let plan = compile(&fixture);
    let content_receipts = content_receipts(&plan);
    let replica = build_published_replica(&fixture, &plan, &content_receipts);
    let index_receipts = index_receipts(&replica);
    let page = &replica.pages[0];
    let page_receipts = index_receipts
        .iter()
        .filter(|receipt| {
            (receipt.kind == ReplicaIndexObjectKind::LocationManifest
                && page
                    .page
                    .shards
                    .iter()
                    .any(|shard| shard.stored_sha256 == receipt.stored_sha256))
                || (receipt.kind == ReplicaIndexObjectKind::LocationList
                    && receipt.stored_sha256 == page.descriptor.page_sha256)
        })
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(
        validate_replica_index_page_receipts(&plan, &page.page, &page_receipts)
            .expect("independently staged replica page"),
        page.descriptor
    );
    assert!(
        validate_replica_index_page_receipts(
            &plan,
            &page.page,
            &page_receipts[..page_receipts.len() - 1],
        )
        .is_err()
    );

    let root_receipt = index_receipts
        .iter()
        .find(|receipt| receipt.kind == ReplicaIndexObjectKind::ReplicaRoot)
        .expect("root receipt");
    validate_replica_index_root_receipt(&plan, &replica.root, root_receipt)
        .expect("independently staged replica root");
    let mut drifted_root_receipt = root_receipt.clone();
    drifted_root_receipt.stored_bytes += 1;
    assert!(
        validate_replica_index_root_receipt(&plan, &replica.root, &drifted_root_receipt).is_err()
    );

    let content_objects = plan
        .plan
        .content_objects
        .iter()
        .zip(&content_receipts)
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
        .collect::<Vec<_>>();
    summarize_replica_index_publication(
        &plan,
        &replica.root,
        std::slice::from_ref(&page.page),
        &content_objects,
        &index_receipts,
    )
    .expect("complete staged replica publication");
    assert!(
        summarize_replica_index_publication(
            &plan,
            &replica.root,
            &[],
            &content_objects,
            &index_receipts,
        )
        .is_err()
    );
}

#[test]
fn receipt_page_descriptor_gaps_cannot_form_final_authority() {
    let fixture = fixture();
    let plan = compile(&fixture);
    let receipts = content_receipts(&plan);
    let replica = build_published_replica(&fixture, &plan, &receipts);
    let compilation = compile_replica_publish_result(
        &plan,
        &replica.root,
        &replica
            .pages
            .iter()
            .map(|page| page.page.clone())
            .collect::<Vec<_>>(),
        &receipts,
        &index_receipts(&replica),
    )
    .expect("strict production result");
    let mut descriptors = compilation
        .content_receipt_pages
        .iter()
        .map(|page| page.descriptor.clone())
        .collect::<Vec<_>>();
    descriptors[0].first_object_sequence = 1;

    assert!(summarize_content_receipt_pages(&plan, &descriptors).is_err());
}

#[test]
fn provider_usage_batch_extension_controls_physical_pack_boundaries() {
    let shared_batch = layout_spec();
    let mut event_batches = shared_batch.clone();
    event_batches.layout_revision = "fixture/events-layout/by-event-v1".to_owned();
    event_batches.usage_batch = vec![identity(FieldRef::EventStartUtcNs)];

    assert_eq!(planned_data_shape(&shared_batch), (1, 0));
    assert_eq!(planned_data_shape(&event_batches), (0, 2));
}

#[test]
fn preupload_location_root_is_not_a_production_field() {
    let artifact = compile(&fixture());
    let mut value: Value = serde_json::from_slice(&artifact.body).expect("plan JSON");
    value
        .as_object_mut()
        .expect("plan object")
        .insert("location_root".to_owned(), Value::String("e".repeat(64)));
    let body = serde_json::to_vec(&value).expect("mutated JSON");

    assert!(decode_replica_content_plan(&body).is_err());
}

#[test]
fn canary_schema_cannot_deserialize_as_a_replica_plan() {
    let fixture = fixture();
    let canary = CanaryTaskSpec {
        schema: CANARY_TASK_SCHEMA.to_owned(),
        canary_id: "aliyun-canary-1".to_owned(),
        destination: fixture.destination,
        objects: vec![CanaryObjectShape {
            ordinal: 0,
            bytes: 10_000,
        }],
        seed_sha256: "f".repeat(64),
        verification_level: ObjectVerificationLevel::FullReadback,
        verification_policy_revision: "aliyun-canary-full-readback/v1".to_owned(),
    };
    canary.validate().expect("valid canary");

    assert!(
        decode_replica_content_plan(&serde_json::to_vec(&canary).expect("canary JSON")).is_err()
    );
    let mut oversized = canary;
    oversized.objects[0].bytes = MAXIMUM_CANARY_OBJECT_BYTES + 1;
    assert!(oversized.validate().is_err());
}

#[test]
fn missing_or_wrong_destination_bound_pack_fails_closed() {
    let mut fixture = fixture();
    let prepared = fixture.prepared.clone();
    fixture.prepared.clear();
    assert!(
        compile_replica_content_plan(ReplicaPlanRequest {
            backup_set: fixture.backup_set.clone(),
            destination: fixture.destination.clone(),
            logical_index: &fixture.logical_index,
            physical_plan: &fixture.physical_plan,
            physical_policy: &fixture.physical_policy,
            predecessor: None,
            prepared_data_objects: Vec::new(),
            verification: VerificationPolicy {
                content_level: ObjectVerificationLevel::FullReadback,
                restore_drill_required: true,
                policy_revision: "aliyun-initial-full-readback/v1".to_owned(),
            },
        })
        .is_err()
    );

    fixture.physical_policy.destination.generation = "another-generation".to_owned();
    fixture.prepared = prepared;
    assert!(
        compile_replica_content_plan(ReplicaPlanRequest {
            backup_set: fixture.backup_set,
            destination: fixture.destination,
            logical_index: &fixture.logical_index,
            physical_plan: &fixture.physical_plan,
            physical_policy: &fixture.physical_policy,
            predecessor: None,
            prepared_data_objects: fixture.prepared,
            verification: VerificationPolicy {
                content_level: ObjectVerificationLevel::FullReadback,
                restore_drill_required: true,
                policy_revision: "aliyun-initial-full-readback/v1".to_owned(),
            },
        })
        .is_err()
    );
}

#[test]
fn pack_receipt_cannot_be_detached_from_the_writer_plan() {
    let mut fixture = fixture();
    let mut alternate_members =
        read_logical_members(&fixture.logical_index).expect("alternate logical members");
    for member in &mut alternate_members {
        member.pack_affinity_tuple = vec![ScalarValue::Utf8("alternate-affinity".to_owned())];
    }
    let alternate_root = physical_new_member_root(&alternate_members).expect("alternate root");
    let alternate = plan_physical_members(&PhysicalPlanRequest {
        logical_root_sha256: fixture.logical_index.root_sha256.clone(),
        predecessor_replica_root_sha256: None,
        expected_new_member_root: alternate_root,
        new_members: alternate_members,
        policy: fixture.physical_policy.clone(),
    })
    .expect("alternate physical plan");
    let alternate_pack = alternate.plan.packs.first().expect("alternate pack");
    let bodies = BTreeMap::from([
        ("member-a".to_owned(), vec![b'a'; 10_000]),
        ("member-b".to_owned(), vec![b'b'; 11_000]),
    ]);
    let receipt = write_pack(&mut Vec::new(), alternate_pack, |planned| {
        bodies
            .get(&planned.logical_member_id)
            .cloned()
            .map(Cursor::new)
            .ok_or_else(|| {
                carrack_backup_pack::PackError::Source("missing alternate body".to_owned())
            })
    })
    .expect("alternate pack receipt");
    assert_ne!(
        receipt.pack_plan_digest(),
        fixture.physical_plan.plan.packs[0].pack_plan_digest
    );
    fixture.prepared = vec![PreparedDataObject::Pack(receipt)];

    assert!(
        compile_replica_content_plan(ReplicaPlanRequest {
            backup_set: fixture.backup_set,
            destination: fixture.destination,
            logical_index: &fixture.logical_index,
            physical_plan: &fixture.physical_plan,
            physical_policy: &fixture.physical_policy,
            predecessor: None,
            prepared_data_objects: fixture.prepared,
            verification: VerificationPolicy {
                content_level: ObjectVerificationLevel::FullReadback,
                restore_drill_required: true,
                policy_revision: "aliyun-initial-full-readback/v1".to_owned(),
            },
        })
        .is_err()
    );
}

#[test]
fn physical_policy_must_bind_the_destination_capability_digest() {
    let mut fixture = fixture();
    fixture.physical_policy.destination.capability_digest = "e".repeat(64);
    let logical_members =
        read_logical_members(&fixture.logical_index).expect("logical members for capability drift");
    let new_member_root = physical_new_member_root(&logical_members).expect("member root");
    fixture.physical_plan = plan_physical_members(&PhysicalPlanRequest {
        logical_root_sha256: fixture.logical_index.root_sha256.clone(),
        predecessor_replica_root_sha256: None,
        expected_new_member_root: new_member_root,
        new_members: logical_members,
        policy: fixture.physical_policy.clone(),
    })
    .expect("physical plan under drifted capabilities");

    assert!(
        compile_replica_content_plan(ReplicaPlanRequest {
            backup_set: fixture.backup_set,
            destination: fixture.destination,
            logical_index: &fixture.logical_index,
            physical_plan: &fixture.physical_plan,
            physical_policy: &fixture.physical_policy,
            predecessor: None,
            prepared_data_objects: fixture.prepared,
            verification: VerificationPolicy {
                content_level: ObjectVerificationLevel::FullReadback,
                restore_drill_required: true,
                policy_revision: "aliyun-initial-full-readback/v1".to_owned(),
            },
        })
        .is_err()
    );
}

#[test]
fn self_consistent_but_rewritten_physical_plan_fails_recomputation() {
    let mut fixture = fixture();
    fixture.physical_plan.plan.new_member_count = 1;
    fixture.physical_plan.body =
        serde_json::to_vec(&fixture.physical_plan.plan).expect("rewritten physical plan");
    fixture.physical_plan.sha256 = sha256(&fixture.physical_plan.body);

    assert!(
        compile_replica_content_plan(ReplicaPlanRequest {
            backup_set: fixture.backup_set,
            destination: fixture.destination,
            logical_index: &fixture.logical_index,
            physical_plan: &fixture.physical_plan,
            physical_policy: &fixture.physical_policy,
            predecessor: None,
            prepared_data_objects: fixture.prepared,
            verification: VerificationPolicy {
                content_level: ObjectVerificationLevel::FullReadback,
                restore_drill_required: true,
                policy_revision: "aliyun-initial-full-readback/v1".to_owned(),
            },
        })
        .is_err()
    );
}

#[test]
fn weak_production_verification_policies_fail_closed() {
    let fixture = fixture();
    for verification in [
        VerificationPolicy {
            content_level: ObjectVerificationLevel::ProviderStat,
            restore_drill_required: true,
            policy_revision: "provider-stat-is-not-backup-proof/v1".to_owned(),
        },
        VerificationPolicy {
            content_level: ObjectVerificationLevel::DeterministicRanges,
            restore_drill_required: false,
            policy_revision: "ranges-without-restore-is-incomplete/v1".to_owned(),
        },
    ] {
        assert!(
            compile_replica_content_plan(ReplicaPlanRequest {
                backup_set: fixture.backup_set.clone(),
                destination: fixture.destination.clone(),
                logical_index: &fixture.logical_index,
                physical_plan: &fixture.physical_plan,
                physical_policy: &fixture.physical_policy,
                predecessor: None,
                prepared_data_objects: fixture.prepared.clone(),
                verification,
            })
            .is_err()
        );
    }
}

#[test]
fn extent_sealing_must_bind_a_full_source_rehash() {
    let mut fixture = fixture();
    let logical_members =
        read_logical_members(&fixture.logical_index).expect("logical members for extents");
    fixture.physical_policy.target_pack_bytes = 6_000;
    fixture.physical_policy.maximum_pack_bytes = 6_000;
    fixture.physical_policy.standalone_threshold_bytes = 6_000;
    fixture.physical_policy.destination.maximum_object_bytes = 6_000;
    fixture.physical_policy.destination.maximum_range_bytes = Some(6_000);
    let new_member_root = physical_new_member_root(&logical_members).expect("member root");
    fixture.physical_plan = plan_physical_members(&PhysicalPlanRequest {
        logical_root_sha256: fixture.logical_index.root_sha256.clone(),
        predecessor_replica_root_sha256: None,
        expected_new_member_root: new_member_root,
        new_members: logical_members.clone(),
        policy: fixture.physical_policy.clone(),
    })
    .expect("extent physical plan");
    fixture.prepared.clear();
    for source in &logical_members {
        let extents = fixture
            .physical_plan
            .plan
            .extent_objects
            .iter()
            .filter(|extent| extent.logical_member_id == source.logical_member_id)
            .cloned()
            .collect::<Vec<_>>();
        if extents.is_empty() {
            continue;
        }
        let body = if source.logical_member_id == "member-a" {
            vec![b'a'; 10_000]
        } else {
            vec![b'b'; 11_000]
        };
        let mut stored = vec![Vec::new(); extents.len()];
        let receipts = write_extent_set(&mut stored, &extents, source, &mut Cursor::new(body))
            .expect("sealed extent set");
        fixture
            .prepared
            .extend(receipts.into_iter().map(PreparedDataObject::Extent));
    }

    compile(&fixture);
    let extent = &fixture.physical_plan.plan.extent_objects[0];
    let source = logical_members
        .iter()
        .find(|member| member.logical_member_id == extent.logical_member_id)
        .expect("extent source record");
    let extents = fixture
        .physical_plan
        .plan
        .extent_objects
        .iter()
        .filter(|candidate| candidate.logical_member_id == source.logical_member_id)
        .cloned()
        .collect::<Vec<_>>();
    let mut drifted = vec![b'a'; 10_000];
    drifted[9_000] ^= 1;
    let mut outputs = vec![Vec::new(); extents.len()];
    assert!(write_extent_set(&mut outputs, &extents, source, &mut Cursor::new(drifted)).is_err());
}
