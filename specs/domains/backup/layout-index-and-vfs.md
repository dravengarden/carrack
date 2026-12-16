---
description: Read before changing semantic batching, physical planning, logical or replica indexes, or VFS projection.
---

# Layout, indexes and namespace

### req-b40009: Provider layout is exact frozen authority

Evaluate registered versioned provider layouts over the exact input
membership. Canonical output is independent of input order; unknown,
missing or duplicate annotations fail closed. Forbidden boundaries must
be represented exactly in pack affinity. New registry revisions must
not invalidate old records.

- Verified-by: `test:crates/carrack-backup-layout/tests/conformance.rs::canonical_plan_covers_exact_members_once_independent_of_input_order`
- Verified-by: `test:crates/carrack-backup-layout/tests/conformance.rs::canonical_vector_freezes_native_and_wasm_portable_output`
- Verified-by: `test:crates/carrack-backup-layout/tests/conformance.rs::unknown_missing_and_duplicate_annotations_fail_closed`
- Verified-by: `test:crates/carrack-backup-layout/tests/conformance.rs::forbidden_boundary_must_be_exact_in_pack_affinity`
- Verified-by: `test:crates/carrack-backup-layout/tests/conformance.rs::old_records_remain_decodable_after_registering_a_new_revision`

### req-b40010: Late members do not reopen old segments

Incremental segment planning takes an exact predecessor member set;
duplicate or absent predecessor IDs are invalid. Only new members are
grouped and sorted by frozen usage-batch and batch-sort records. Reject late
members under RejectAfterSeal; otherwise create a new segment, without
reclassifying predecessor members.

An admitted shadow window is finite and independently restorable. A later
eligible accepted receipt forms part of a new window under frozen layout
rules rather than mutating an old window. Do not infer a receipt gap or
skip an unaccepted member from event-time ordering; hold a provider-layout
conflict with exact evidence. Append-only membership history and separate
current claim CAS allow at most one live claim and one committed original
window per intake pair. Abandonment may release a claim for re-planning
or carry it to a replacement reservation, never rewrite a frozen window
or consume a missing member silently.

- Verified-by: `test:crates/carrack-backup-layout/tests/conformance.rs::late_member_forms_a_new_segment_without_reclassifying_predecessor`
- Verified-by: `test:crates/carrack-backup-layout/tests/conformance.rs::sealed_usage_batch_rejects_a_late_member`
- Verified-by: `test:crates/carrack-backup-layout/tests/conformance.rs::segment_planning_rejects_tampered_frozen_records`
- Verified-by: `manual:P2-04 verifies late receipt, duplicate, missing member and frozen-layout rejection; P2-03 verifies claim release/transfer without duplicate committed membership.`

### req-b40011: Physical packing respects semantic boundaries

Cross-usage-batch co-packing needs both explicit policy and exact-range
destination support. Preserve revision-specific soft targets: V3 rechecks
after crossing a batch, V4/V5 recheck only when introducing another batch.
Hard ceilings include header, footer and trailer, and destination maximum
object bytes. Unknown planner revisions fail closed.

- Verified-by: `test:crates/carrack-backup-pack/tests/pack.rs::cross_usage_batch_packing_uses_exact_ranges_instead_of_whole_pack_amplification`
- Verified-by: `test:crates/carrack-backup-pack/tests/pack.rs::legacy_v3_target_is_rechecked_after_the_first_crossing`
- Verified-by: `test:crates/carrack-backup-pack/tests/pack.rs::v4_soft_target_never_splits_the_current_usage_batch`
- Verified-by: `test:crates/carrack-backup-pack/tests/pack.rs::maximum_pack_limit_includes_all_format_metadata`
- Verified-by: `test:crates/carrack-backup-pack/tests/pack.rs::planner_rejects_an_unknown_revision_instead_of_guessing_semantics`

### req-b40012: Standalone, extent and empty-member planning

Preserve mandatory standalone hints and split oversized members into
extents. Singleton pack candidates remain byte-identical standalone
objects; equal standalone content can share one content-addressed object.
Planner V5 represents empty members without a destination object.

- Verified-by: `test:crates/carrack-backup-pack/tests/pack.rs::planner_separates_standalone_hints_and_oversized_extents`
- Verified-by: `test:crates/carrack-backup-pack/tests/pack.rs::singleton_pack_candidates_remain_byte_identical_standalone_objects`
- Verified-by: `test:crates/carrack-backup-pack/tests/pack.rs::equal_standalone_bytes_count_as_one_content_addressed_object`
- Verified-by: `test:crates/carrack-backup-pack/tests/pack.rs::v5_models_empty_members_without_destination_objects`

### req-b40013: Logical index is canonical and append-only

Logical index roots bind the selected provider layouts rather than
unrelated registered extensions. Build independent of descriptor order.
An incremental generation reuses prior artifacts; deleting or reclassifying
predecessor membership fails closed.

- Verified-by: `test:crates/carrack-backup-index/tests/logical_index.rs::build_is_deterministic_independent_of_descriptor_order`
- Verified-by: `test:crates/carrack-backup-index/tests/logical_index.rs::unrelated_registered_provider_extension_does_not_perturb_the_backup_set_root`
- Verified-by: `test:crates/carrack-backup-index/tests/logical_index.rs::append_only_generation_reuses_old_artifacts_and_adds_a_late_segment`
- Verified-by: `test:crates/carrack-backup-index/tests/logical_index.rs::predecessor_deletion_and_reclassification_fail_closed`

### req-b40014: Complete and partition-pruned index decoding

Complete portability requires exact reachability of pages and shards:
missing, extra or corrupt bodies are invalid. Exact partition selection
can skip unrelated shards, without claiming complete index verification.
Bounded shards may span partitions; exact results must not expand to
the whole shard's membership.

- Verified-by: `test:crates/carrack-backup-index/tests/logical_index.rs::portable_bodies_decode_only_with_exact_complete_reachability`
- Verified-by: `test:crates/carrack-backup-index/tests/logical_index.rs::bounded_shards_roll_across_partitions_but_exact_reads_remain_exact`
- Verified-by: `test:crates/carrack-backup-index/tests/logical_index.rs::exact_partition_read_skips_an_unrelated_corrupt_shard`
- Verified-by: `test:crates/carrack-backup-index/tests/logical_index.rs::portable_replica_supports_complete_and_partition_pruned_decoding`

### req-b40015: Replica locations bind one logical generation

Replica index requires exact new membership and matching logical root,
valid ranges and exact extent coverage. Reuse predecessor locations only
under matching generation authority. Equal extent bytes with different
remote identities must retain those distinct identities.

- Verified-by: `test:crates/carrack-backup-index/tests/logical_index.rs::replica_requires_exact_new_membership_and_matching_logical_root`
- Verified-by: `test:crates/carrack-backup-index/tests/logical_index.rs::replica_ranges_and_extent_coverage_fail_closed`
- Verified-by: `test:crates/carrack-backup-index/tests/logical_index.rs::replica_increment_reuses_locations_and_rejects_generation_drift`
- Verified-by: `test:crates/carrack-backup-index/tests/logical_index.rs::replica_keeps_equal_extent_bytes_with_distinct_remote_identities`

### req-b40016: Bounded fetch and disposable projections

Fetch planning may coalesce exact requested member ranges only within
both range and amplification limits. Empty members need no fetch.
SQLite index projection rebuild is atomic and changes roots only after
success; reject unsupported schemas and uninitialized queries.

- Verified-by: `test:crates/carrack-backup-index/tests/logical_index.rs::fetch_planner_enforces_both_range_and_amplification_bounds`
- Verified-by: `test:crates/carrack-backup-index/tests/logical_index.rs::empty_members_need_no_remote_object_or_fetch_request`
- Verified-by: `test:crates/carrack-backup-index/tests/logical_index.rs::sqlite_projection_rebuild_is_atomic_and_replaces_roots_only_after_success`
- Verified-by: `test:crates/carrack-backup-index/tests/logical_index.rs::sqlite_projection_rejects_unknown_schema_and_uninitialized_queries`

### req-b40017: VFS namespace is exact and traversable

Namespace output is deterministic, with archive-stable directory
identities bound to the selected generation. Reject unsafe, duplicate or
prefix-conflicting paths and URL dot-segment archive identities. Bounded
pages remain directly traversable and preserve exact totals. Reject
corruption and unreachable artifacts.

- Verified-by: `test:crates/carrack-backup-vfs/tests/namespace.rs::namespace_is_complete_and_independent_of_input_order`
- Verified-by: `test:crates/carrack-backup-vfs/tests/namespace.rs::directory_identities_are_archive_stable_and_generation_bound`
- Verified-by: `test:crates/carrack-backup-vfs/tests/namespace.rs::archive_identity_cannot_be_a_url_dot_segment`
- Verified-by: `test:crates/carrack-backup-vfs/tests/namespace.rs::rejects_unsafe_duplicate_and_prefix_conflicting_membership`
- Verified-by: `test:crates/carrack-backup-vfs/tests/namespace.rs::bounded_pages_remain_directly_traversable`
- Verified-by: `test:crates/carrack-backup-vfs/tests/namespace.rs::corruption_and_unreachable_artifacts_fail_closed`

### req-b40018: VFS projection does not replace recovery authority

Projection pages must cover exactly the namespace. The compact V1
recovery generation binds the admitted replica-plan ID, contract digest
(namespace generation), explicit plaintext codec and canonical archive
root digest; nested root drift or unsupported revision fails closed.

- Verified-by: `test:crates/carrack-backup-vfs/tests/namespace.rs::projection_pages_cover_the_exact_namespace_and_fail_closed`
- Verified-by: `test:crates/carrack-backup-vfs/tests/namespace.rs::recovery_generation_seals_the_exact_d1_namespace_root`
