//! Conformance tests for deterministic planning and sealed raw-pack recovery.

use carrack_backup_index::{LOGICAL_MEMBER_SCHEMA, LogicalMemberRecord};
use carrack_backup_layout::{AccessKey, AccessTimeMode, ScalarValue};
use carrack_backup_pack::{
    DestinationCapabilities, PHYSICAL_PLAN_SCHEMA, PHYSICAL_PLANNER_REVISION_V4,
    PHYSICAL_PLANNER_REVISION_V5, PackError, PhysicalPlanArtifact, PhysicalPlanPolicy,
    PhysicalPlanRequest, RAW_PACK_HEADER_BYTES, extract_member, physical_new_member_root,
    plan_physical_members, plan_physical_members_for_upload_lanes, recover_pack, write_extent_set,
    write_pack,
};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;
use std::io::Cursor;

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn bytes(byte: u8, length: usize) -> Vec<u8> {
    vec![byte; length]
}

fn record(id: &str, body: &[u8], usage: &str, affinity: &str, segment: u64) -> LogicalMemberRecord {
    LogicalMemberRecord {
        schema: LOGICAL_MEMBER_SCHEMA.to_owned(),
        provider_id: "fixture".to_owned(),
        logical_member_id: id.to_owned(),
        logical_path: format!("day=2026-08-03/{id}.bin"),
        source_dataset_id: "fixture-events".to_owned(),
        physical_format: "opaque".to_owned(),
        provider_schema_id: "fixture-events/v1".to_owned(),
        event_start_utc_ns: i64::try_from(segment).expect("test segment") * 1_000,
        event_end_utc_ns: i64::try_from(segment).expect("test segment") * 1_000 + 1_000,
        bytes: u64::try_from(body.len()).expect("test body length"),
        sha256: sha256(body),
        source_identity: format!("fixture/{id}@sha256:{}", sha256(body)),
        layout_spec_digest: "1".repeat(64),
        layout_revision: "fixture/layout-v1".to_owned(),
        index_partition_tuple: vec![ScalarValue::Utf8(usage.to_owned())],
        usage_batch_tuple: vec![ScalarValue::Utf8(usage.to_owned())],
        pack_affinity_tuple: vec![ScalarValue::Utf8(affinity.to_owned())],
        batch_sort_tuple: vec![
            ScalarValue::UnsignedInteger(segment),
            ScalarValue::Utf8(id.to_owned()),
        ],
        access_keys: vec![AccessKey {
            name: "time_major".to_owned(),
            exact_match_tuple: vec![ScalarValue::Utf8("fixture-events".to_owned())],
            time_mode: AccessTimeMode::EventIntervalOverlap,
        }],
        batch_segment_digest: format!("{segment:064x}"),
        standalone_hint: false,
    }
}

fn policy(maximum_object_bytes: u64) -> PhysicalPlanPolicy {
    let mut policy = PhysicalPlanPolicy::range_aware_v3(DestinationCapabilities {
        generation: "fixture-generation-v1".to_owned(),
        capability_digest: "c".repeat(64),
        maximum_object_bytes,
        exact_range_reads: true,
        maximum_range_bytes: Some(maximum_object_bytes),
    });
    policy.target_pack_bytes = maximum_object_bytes;
    policy.maximum_pack_bytes = maximum_object_bytes;
    policy.standalone_threshold_bytes = maximum_object_bytes;
    policy
}

fn plan(
    records: Vec<LogicalMemberRecord>,
    policy: PhysicalPlanPolicy,
) -> Result<PhysicalPlanArtifact, PackError> {
    let expected_new_member_root = physical_new_member_root(&records)?;
    plan_physical_members(&PhysicalPlanRequest {
        logical_root_sha256: "f".repeat(64),
        predecessor_replica_root_sha256: None,
        expected_new_member_root,
        new_members: records,
        policy,
    })
}

fn two_member_fixture() -> (
    Vec<LogicalMemberRecord>,
    BTreeMap<String, Vec<u8>>,
    PhysicalPlanArtifact,
) {
    let first_body = bytes(b'a', 10_000);
    let second_body = bytes(b'b', 11_000);
    let first = record("member-a", &first_body, "batch-a", "day-a", 10);
    let second = record("member-b", &second_body, "batch-a", "day-a", 11);
    let records = vec![first, second];
    let bodies = BTreeMap::from([
        ("member-a".to_owned(), first_body),
        ("member-b".to_owned(), second_body),
    ]);
    let artifact = plan(records.clone(), policy(40_000)).expect("physical plan");
    (records, bodies, artifact)
}

fn write_fixture(
    artifact: &PhysicalPlanArtifact,
    bodies: &BTreeMap<String, Vec<u8>>,
) -> (Vec<u8>, carrack_backup_pack::PackWriteReceipt) {
    let pack = artifact.plan.packs.first().expect("one fixture pack");
    let mut stored = Vec::new();
    let receipt = write_pack(&mut stored, pack, |member| {
        bodies
            .get(&member.logical_member_id)
            .cloned()
            .map(Cursor::new)
            .ok_or_else(|| PackError::Source("missing fixture body".to_owned()))
    })
    .expect("write pack");
    (stored, receipt)
}

#[test]
fn planner_is_deterministic_independent_of_input_order() {
    let (records, _, forward) = two_member_fixture();
    let reverse = plan(records.into_iter().rev().collect(), policy(40_000)).expect("reverse plan");
    assert_eq!(forward, reverse);
    assert_eq!(forward.plan.packs.len(), 1);
    assert_eq!(forward.plan.packs[0].members.len(), 2);
    assert_eq!(
        forward.sha256,
        "8890f8884afccd254a070226937f6a7448c226f2173445f01559406a546b9097"
    );
}

#[test]
fn planner_separates_standalone_hints_and_oversized_extents() {
    let hinted_body = bytes(b'h', 3_000);
    let threshold_body = bytes(b't', 15_000);
    let extent_body = bytes(b'e', 45_000);
    let packed_body = bytes(b'p', 10_000);
    let mut hinted = record("hinted", &hinted_body, "one", "day", 1);
    hinted.standalone_hint = true;
    let records = vec![
        hinted,
        record("threshold", &threshold_body, "two", "day", 2),
        record("extent", &extent_body, "three", "day", 3),
        record("packed", &packed_body, "four", "day", 4),
    ];
    let mut policy = policy(20_000);
    policy.target_pack_bytes = 18_000;
    policy.maximum_pack_bytes = 18_000;
    policy.standalone_threshold_bytes = 15_000;

    let artifact = plan(records, policy).expect("hybrid plan");
    assert_eq!(artifact.plan.standalone_objects.len(), 3);
    assert_eq!(artifact.plan.extent_objects.len(), 3);
    assert!(artifact.plan.packs.is_empty());
    assert_eq!(artifact.plan.content_object_count, 6);
    assert_eq!(
        artifact
            .plan
            .extent_objects
            .iter()
            .map(|extent| (extent.ordinal, extent.source_offset, extent.length))
            .collect::<Vec<_>>(),
        vec![(0, 0, 20_000), (1, 20_000, 20_000), (2, 40_000, 5_000)]
    );
}

#[test]
fn cross_usage_batch_packing_uses_exact_ranges_instead_of_whole_pack_amplification() {
    let first_body = bytes(b'a', 10_000);
    let second_body = bytes(b'b', 10_000);
    let records = vec![
        record("a", &first_body, "batch-a", "day", 1),
        record("b", &second_body, "batch-b", "day", 2),
    ];
    let mut cross_policy = policy(30_000);
    cross_policy.target_pack_bytes = 25_000;
    let co_packed = plan(records.clone(), cross_policy.clone()).expect("range plan");
    assert_eq!(co_packed.plan.packs.len(), 1);

    cross_policy.allow_cross_usage_batch_packs = false;
    let separated = plan(records.clone(), cross_policy).expect("whole fetch plan");
    assert!(separated.plan.packs.is_empty());
    assert_eq!(separated.plan.standalone_objects.len(), 2);

    let small_body = bytes(b'c', 2_000);
    let differently_sized = plan(
        vec![
            records[0].clone(),
            record("c", &small_body, "batch-c", "day", 3),
        ],
        policy(30_000),
    )
    .expect("range-aware plan");
    assert_eq!(differently_sized.plan.packs.len(), 1);
    assert!(differently_sized.plan.standalone_objects.is_empty());

    let mut invalid = policy(30_000);
    invalid.destination.exact_range_reads = false;
    invalid.destination.maximum_range_bytes = None;
    assert!(plan(records, invalid).is_err());
}

#[test]
fn legacy_v3_target_is_rechecked_after_the_first_crossing() {
    let first_body = bytes(b'a', 10_000);
    let second_body = bytes(b'b', 10_000);
    let third_body = bytes(b'c', 10_000);
    let records = vec![
        record("a", &first_body, "batch-a", "day", 1),
        record("b", &second_body, "batch-b", "day", 2),
        record("c", &third_body, "batch-b", "day", 3),
    ];
    let mut bounded = policy(40_000);
    bounded.target_pack_bytes = 25_000;
    let artifact = plan(records, bounded).expect("bounded cross-batch plan");

    assert_eq!(artifact.plan.packs.len(), 1);
    assert_eq!(artifact.plan.packs[0].members.len(), 2);
    assert_eq!(artifact.plan.standalone_objects.len(), 1);
    assert_eq!(artifact.plan.standalone_objects[0].logical_member_id, "c");
}

#[test]
fn v4_soft_target_never_splits_the_current_usage_batch() {
    let first_body = bytes(b'a', 10_000);
    let second_body = bytes(b'b', 10_000);
    let third_body = bytes(b'c', 10_000);
    let records = vec![
        record("a", &first_body, "batch-a", "day", 1),
        record("b", &second_body, "batch-b", "day", 2),
        record("c", &third_body, "batch-b", "day", 3),
    ];
    let mut bounded = policy(40_000);
    bounded.planner_revision = PHYSICAL_PLANNER_REVISION_V4.to_owned();
    bounded.target_pack_bytes = 25_000;
    let artifact = plan(records, bounded).expect("batch-preserving plan");

    assert_eq!(artifact.plan.packs.len(), 1);
    assert_eq!(artifact.plan.packs[0].members.len(), 3);
    assert!(artifact.plan.standalone_objects.is_empty());
    assert!(artifact.plan.packs[0].complete_pack_bytes > 25_000);
}

#[test]
fn planner_rejects_an_unknown_revision_instead_of_guessing_semantics() {
    let body = bytes(b'x', 10_000);
    let mut unsupported = policy(20_000);
    unsupported.planner_revision = "carrack-physical-planner/v999".to_owned();

    assert!(
        plan(
            vec![record("member", &body, "batch", "day", 1)],
            unsupported
        )
        .is_err()
    );
}

#[test]
fn v5_models_empty_members_without_destination_objects() {
    let empty = record("empty", &[], "batch", "day", 1);
    let mut empty_policy = policy(20_000);
    empty_policy.planner_revision = PHYSICAL_PLANNER_REVISION_V5.to_owned();

    let artifact = plan(vec![empty.clone()], empty_policy).expect("empty-member plan");
    assert_eq!(artifact.plan.schema, PHYSICAL_PLAN_SCHEMA);
    assert_eq!(artifact.plan.new_member_count, 1);
    assert_eq!(artifact.plan.new_logical_bytes, 0);
    assert_eq!(artifact.plan.content_object_count, 0);
    assert_eq!(artifact.plan.empty_members.len(), 1);
    assert_eq!(artifact.plan.empty_members[0].logical_member_id, "empty");
    assert!(artifact.plan.standalone_objects.is_empty());
    assert!(artifact.plan.extent_objects.is_empty());
    assert!(artifact.plan.packs.is_empty());

    let legacy = plan(vec![empty], policy(20_000)).expect_err("v3 must reject empties");
    assert!(matches!(legacy, PackError::InvalidInput(_)));
}

#[test]
fn v4_calibration_balances_four_upload_lanes_without_an_extra_object_wave() {
    let records = (0..8_u64)
        .map(|index| {
            let body = bytes(b'a' + u8::try_from(index).expect("fixture byte"), 10_000);
            record(
                &format!("member-{index}"),
                &body,
                &format!("batch-{index}"),
                "day",
                index + 1,
            )
        })
        .collect::<Vec<_>>();
    let mut calibrated_policy = policy(1024 * 1024);
    calibrated_policy.planner_revision = PHYSICAL_PLANNER_REVISION_V4.to_owned();
    let expected_new_member_root = physical_new_member_root(&records).expect("fixture member root");
    let calibrated = plan_physical_members_for_upload_lanes(
        &PhysicalPlanRequest {
            logical_root_sha256: "f".repeat(64),
            predecessor_replica_root_sha256: None,
            expected_new_member_root,
            new_members: records,
            policy: calibrated_policy,
        },
        4,
    )
    .expect("calibrated physical plan");

    assert_eq!(calibrated.calibration.outcome, "calibrated");
    assert!(calibrated.calibration.target_satisfied);
    assert_eq!(
        calibrated.calibration.baseline_parallel_data_object_count,
        1
    );
    assert_eq!(
        calibrated.calibration.selected_parallel_data_object_count,
        4
    );
    assert_eq!(calibrated.physical.plan.content_object_count, 4);
    assert_eq!(calibrated.physical.plan.packs.len(), 4);
    assert!(calibrated.physical.plan.standalone_objects.is_empty());
    assert!(
        calibrated
            .physical
            .plan
            .packs
            .iter()
            .all(|pack| pack.members.len() == 2)
    );
}

#[test]
fn calibration_counts_substantial_singletons_as_existing_upload_lanes() {
    let records = (0..4_u64)
        .map(|index| {
            let body = bytes(b'a' + u8::try_from(index).expect("fixture byte"), 10_000);
            record(
                &format!("member-{index}"),
                &body,
                &format!("batch-{index}"),
                &format!("affinity-{index}"),
                index + 1,
            )
        })
        .collect::<Vec<_>>();
    let mut calibrated_policy = policy(1024 * 1024);
    calibrated_policy.planner_revision = PHYSICAL_PLANNER_REVISION_V4.to_owned();
    let expected_new_member_root = physical_new_member_root(&records).expect("fixture member root");
    let calibrated = plan_physical_members_for_upload_lanes(
        &PhysicalPlanRequest {
            logical_root_sha256: "f".repeat(64),
            predecessor_replica_root_sha256: None,
            expected_new_member_root,
            new_members: records,
            policy: calibrated_policy,
        },
        4,
    )
    .expect("already parallel physical plan");

    assert_eq!(calibrated.calibration.outcome, "already_parallel");
    assert_eq!(calibrated.calibration.plan_evaluations, 1);
    assert_eq!(
        calibrated.calibration.selected_parallel_data_object_count,
        4
    );
    assert!(calibrated.physical.plan.packs.is_empty());
    assert_eq!(calibrated.physical.plan.standalone_objects.len(), 4);
}

#[test]
fn calibration_does_not_count_tiny_baseline_packs_as_fixed_upload_lanes() {
    let records = vec![
        record("tiny-a-1", &bytes(b'a', 1_000), "batch-a-1", "tiny-a", 1),
        record("tiny-a-2", &bytes(b'b', 1_000), "batch-a-2", "tiny-a", 2),
        record("tiny-b-1", &bytes(b'c', 1_000), "batch-b-1", "tiny-b", 3),
        record("tiny-b-2", &bytes(b'd', 1_000), "batch-b-2", "tiny-b", 4),
        record("large", &bytes(b'e', 100_000), "batch-large", "large", 5),
    ];
    let mut calibrated_policy = policy(200_000);
    calibrated_policy.planner_revision = PHYSICAL_PLANNER_REVISION_V4.to_owned();
    calibrated_policy.standalone_threshold_bytes = 80_000;
    let expected_new_member_root = physical_new_member_root(&records).expect("fixture member root");
    let calibrated = plan_physical_members_for_upload_lanes(
        &PhysicalPlanRequest {
            logical_root_sha256: "f".repeat(64),
            predecessor_replica_root_sha256: None,
            expected_new_member_root,
            new_members: records,
            policy: calibrated_policy,
        },
        4,
    )
    .expect("valid mixed-size baseline plan");

    assert_eq!(calibrated.calibration.outcome, "semantic_batch_limited");
    assert!(!calibrated.calibration.target_satisfied);
    assert_eq!(
        calibrated.calibration.baseline_parallel_data_object_count,
        1
    );
    assert_eq!(calibrated.calibration.baseline_content_object_count, 3);
}

#[test]
fn realistic_orderbook_day_collapses_hundreds_of_small_objects_into_one_pack() {
    const MEMBER_BYTES: u64 = 266_441;
    const MEMBER_COUNT: u64 = 186;
    let records = (0..MEMBER_COUNT)
        .map(|index| {
            let id = format!("market-{index:03}");
            let usage = format!("market-{index:03}/day-2026-01-20");
            let mut record = record(&id, b"o", &usage, "orderbook-day-2026-01-20", index + 1);
            record.bytes = MEMBER_BYTES;
            record
        })
        .collect::<Vec<_>>();
    let artifact = plan(records, policy(1024 * 1024 * 1024)).expect("realistic orderbook day plan");

    assert_eq!(artifact.plan.packs.len(), 1);
    assert_eq!(
        artifact.plan.packs[0].members.len(),
        usize::try_from(MEMBER_COUNT).expect("member count fits usize")
    );
    assert_eq!(
        artifact.plan.packs[0].member_payload_bytes,
        MEMBER_BYTES * MEMBER_COUNT
    );
    assert_eq!(artifact.plan.content_object_count, 1);
    assert!(artifact.plan.standalone_objects.is_empty());
}

#[test]
fn maximum_pack_limit_includes_all_format_metadata() {
    let first_body = bytes(b'x', 5_000);
    let second_body = bytes(b'y', 5_000);
    let first = record("first", &first_body, "batch", "day", 1);
    let second = record("second", &second_body, "batch", "day", 2);
    let records = vec![first, second];
    let baseline = plan(records.clone(), policy(20_000)).expect("baseline pack");
    let exact_bytes = baseline.plan.packs[0].complete_pack_bytes;
    assert!(exact_bytes > 10_000);

    let exact = plan(records.clone(), policy(exact_bytes)).expect("exact fit");
    assert_eq!(exact.plan.packs.len(), 1);
    assert_eq!(exact.plan.packs[0].complete_pack_bytes, exact_bytes);

    let too_small = plan(records, policy(exact_bytes - 1)).expect("standalone fallback");
    assert!(too_small.plan.packs.is_empty());
    assert_eq!(too_small.plan.standalone_objects.len(), 2);
}

#[test]
fn singleton_pack_candidates_remain_byte_identical_standalone_objects() {
    let body = bytes(b'x', 10_000);
    let artifact = plan(
        vec![record("member", &body, "batch", "day", 1)],
        policy(20_000),
    )
    .expect("singleton fallback");

    assert!(artifact.plan.packs.is_empty());
    assert_eq!(artifact.plan.standalone_objects.len(), 1);
    assert_eq!(artifact.plan.standalone_objects[0].bytes, 10_000);
    assert_eq!(artifact.plan.standalone_objects[0].sha256, sha256(&body));
}

#[test]
fn equal_standalone_bytes_count_as_one_content_addressed_object() {
    let body = bytes(b'x', 10_000);
    let artifact = plan(
        vec![
            record("member-a", &body, "batch-a", "day", 1),
            record("member-b", &body, "batch-b", "day", 2),
        ],
        policy(20_000),
    )
    .expect("standalone deduplication plan");

    assert!(artifact.plan.packs.is_empty());
    assert_eq!(artifact.plan.standalone_objects.len(), 2);
    assert_eq!(artifact.plan.content_object_count, 1);
}

#[test]
fn planner_rejects_membership_and_segment_identity_drift() {
    let body = bytes(b'x', 10_000);
    let first = record("first", &body, "batch-a", "day-a", 1);
    let mut second = record("second", &body, "batch-b", "day-a", 1);
    second.batch_segment_digest = first.batch_segment_digest.clone();
    assert!(plan(vec![first.clone(), second], policy(30_000)).is_err());

    let request = PhysicalPlanRequest {
        logical_root_sha256: "f".repeat(64),
        predecessor_replica_root_sha256: None,
        expected_new_member_root: "0".repeat(64),
        new_members: vec![first],
        policy: policy(30_000),
    };
    assert!(plan_physical_members(&request).is_err());
}

#[test]
fn streaming_pack_round_trip_recovers_and_extracts_exact_bytes() {
    let (_, bodies, artifact) = two_member_fixture();
    let (stored, receipt) = write_fixture(&artifact, &bodies);
    assert_eq!(
        receipt.stored_bytes(),
        u64::try_from(stored.len()).expect("stored length")
    );
    assert_eq!(receipt.stored_sha256(), sha256(&stored));
    assert_eq!(
        receipt.stored_bytes(),
        artifact.plan.packs[0].complete_pack_bytes
    );
    assert_eq!(
        receipt.pack_plan_digest(),
        artifact.plan.packs[0].pack_plan_digest
    );

    let mut reader = Cursor::new(stored);
    let recovered = recover_pack(&mut reader).expect("recover metadata");
    assert_eq!(recovered.footer.members.len(), 2);
    assert_eq!(recovered.footer_offset, receipt.footer_offset());
    assert_eq!(recovered.footer_sha256, receipt.footer_sha256());

    let mut extracted = Vec::new();
    let extract = extract_member(&mut reader, &recovered, "member-b", &mut extracted)
        .expect("extract member");
    assert_eq!(extracted, bodies["member-b"]);
    assert_eq!(extract.bytes, 11_000);
    assert_eq!(extract.sha256, sha256(&extracted));
    assert_eq!(
        receipt.stored_sha256(),
        "794bae96730d4bfc63f0fc23607c06bcec5737d62ec43c864d7ca6b9b235417c"
    );
}

#[test]
fn writer_rejects_short_long_and_digest_drifted_sources() {
    let (_, bodies, artifact) = two_member_fixture();
    let pack = &artifact.plan.packs[0];
    for replacement in [bytes(b'a', 9_999), bytes(b'a', 10_001), bytes(b'z', 10_000)] {
        let mut modified = bodies.clone();
        modified.insert("member-a".to_owned(), replacement);
        let mut output = Vec::new();
        let result = write_pack(&mut output, pack, |member| {
            Ok(Cursor::new(modified[&member.logical_member_id].clone()))
        });
        assert!(matches!(result, Err(PackError::Corrupt(_))));
    }
}

#[test]
fn extent_writer_binds_the_exact_range_to_a_full_source_rehash() {
    let body = bytes(b'e', 15_000);
    let source = record("extent-source", &body, "batch-a", "day-a", 1);
    let artifact = plan(vec![source.clone()], policy(6_000)).expect("extent plan");
    let extents = &artifact.plan.extent_objects;
    let mut stored = vec![Vec::new(); extents.len()];
    let receipts = write_extent_set(
        &mut stored,
        extents,
        &source,
        &mut Cursor::new(body.clone()),
    )
    .expect("write complete planned extent set");
    let extent = &extents[1];
    let receipt = &receipts[1];

    assert_eq!(stored[1], body[6_000..12_000]);
    assert_eq!(receipt.extent_plan_digest(), extent.extent_plan_digest);
    assert_eq!(receipt.logical_member_id(), source.logical_member_id);
    assert_eq!(receipt.source_offset(), 6_000);
    assert_eq!(receipt.verified_source_sha256(), source.sha256);
    assert_eq!(receipt.stored_sha256(), sha256(&stored[1]));
    assert_eq!(receipt.stored_bytes(), 6_000);

    let mut drifted_outside_extent = body;
    drifted_outside_extent[100] ^= 1;
    let mut drifted_outputs = vec![Vec::new(); extents.len()];
    assert!(
        write_extent_set(
            &mut drifted_outputs,
            extents,
            &source,
            &mut Cursor::new(drifted_outside_extent),
        )
        .is_err()
    );
}

#[test]
fn recovery_and_extraction_fail_closed_on_corruption() {
    let (_, bodies, artifact) = two_member_fixture();
    let (stored, receipt) = write_fixture(&artifact, &bodies);

    let truncated = stored[..stored.len() - 1].to_vec();
    assert!(recover_pack(&mut Cursor::new(truncated)).is_err());

    for offset in [
        0,
        usize::try_from(receipt.footer_offset()).expect("footer offset"),
        stored.len() - 1,
    ] {
        let mut corrupt = stored.clone();
        corrupt[offset] ^= 1;
        assert!(recover_pack(&mut Cursor::new(corrupt)).is_err());
    }

    let mut oversized_footer = stored.clone();
    let trailer = oversized_footer.len() - 96;
    oversized_footer[trailer + 24..trailer + 32].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(recover_pack(&mut Cursor::new(oversized_footer)).is_err());

    let body_offset = usize::try_from(RAW_PACK_HEADER_BYTES).expect("header offset");
    let mut corrupt_body = stored;
    corrupt_body[body_offset] ^= 1;
    let mut reader = Cursor::new(corrupt_body);
    let recovered = recover_pack(&mut reader).expect("metadata survives body corruption");
    let mut extracted = Vec::new();
    assert!(matches!(
        extract_member(&mut reader, &recovered, "member-a", &mut extracted),
        Err(PackError::Corrupt(_))
    ));
}
