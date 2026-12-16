---
description: Read before changing source snapshots, raw mirror jobs, transfer ledgers or transport composition contracts.
---

# Raw transfer and composition

### req-d41001: Separate connector semantics from byte-driver capabilities

A connector declares a provider identity, acquisition mode, sorted unique
required operations and finite batch policy. Execution binds an active
connector to an active driver that supports every required operation.
A candidate descriptor is not execution authority; active drivers cannot
have unknown operation capabilities or contradictory range/multipart limits.

- Verified-by: `test:crates/carrack-transfer-contract/tests/conformance.rs::shared_driver_and_connector_fixtures_compose`
- Verified-by: `test:crates/carrack-transfer-contract/tests/conformance.rs::domestic_cloud_drive_candidates_fail_closed_until_canary`
- Verified-by: `test:go/carrack-transfer/contract/contract_test.go::TestDomesticCloudDriveCandidatesCannotBecomeActiveWithoutEvidence`

### req-d41002: Freeze every transfer leg and pool binding

A transfer composition resolves each leg against its exact active driver
revision, capability generation, descriptor digest and unambiguous pool
binding. Pool bindings carry an isolated namespace and payload route.
Rust and Go validate the shared JSON fixtures in `contracts/transfer/`;
backup compositions distinguish local snapshot source from archive sink.

- Verified-by: `test:crates/carrack-transfer-contract/tests/conformance.rs::shared_multi_leg_composition_binds_every_pool_and_driver`
- Verified-by: `test:go/carrack-transfer/contract/contract_test.go::TestSharedMultiLegCompositionBindsEveryPoolAndDriver`
- Verified-by: `test:crates/carrack-transfer-contract/tests/conformance.rs::shared_backup_binding_closes_local_source_and_aliyun_sink`
- Verified-by: `test:go/carrack-transfer/contract/contract_test.go::TestSharedBackupTransferBindingClosesLocalSourceAndAliyunSink`

### req-d41003: Partition only frozen input

Sequence lane planning preserves the entire selected range without gaps
or overlaps and rejects arithmetic overflow. Catalog transfer planning
requires ordered input and enforces finite batch object and byte limits.
Delta planning selects added/changed bodies and preserves deletions as
evidence, not destination delete work.

- Verified-by: `test:go/carrack-transfer/batch/sequence_test.go::TestPlanSequenceLanesPreservesExactRange`
- Verified-by: `test:go/carrack-transfer/batch/sequence_test.go::TestPlanSequenceLanesFailsClosedOnOverflow`
- Verified-by: `test:crates/carrack-transfer/src/catalog_transfer_plan.rs::snapshot_batches_are_exact_and_bounded`
- Verified-by: `test:crates/carrack-transfer/src/catalog_transfer_plan.rs::delta_selects_body_changes_and_preserves_deletes_as_evidence`
- Verified-by: `test:crates/carrack-transfer/src/catalog_transfer_plan.rs::later_invalid_order_prevents_success`

### req-d41004: Canonical snapshot identity is observation-independent

Separate observation provenance from canonical source manifest, object-set
and metadata-set identities. External bounded sorting must yield the same
canonical identity as in-memory sealing. Verification rejects drift in the
observed inventory; replacement is not an automatic append.

- Verified-by: `test:crates/carrack-transfer/src/snapshot.rs::repeated_observations_share_canonical_identity`
- Verified-by: `test:crates/carrack-transfer/src/snapshot.rs::external_seal_matches_in_memory_canonical_identity`
- Verified-by: `test:crates/carrack-transfer/src/snapshot.rs::verification_rejects_observation_drift`
- Verified-by: `test:crates/carrack-transfer/src/snapshot.rs::replacement_is_not_automatic_append`

### req-d41005: Exact assignments before credentials

A finite Lightsail transfer job pins a manifest digest, exact object/byte
totals, source and destination, not-before and deadline, and positive
transfer/object ceilings. Validate fixed job-owned paths, safe identities,
duplicate source identities and totals before credentials or transfer I/O.
Immutable shard plans must reproduce dry-plan assignments.

- Verified-by: `test:crates/carrack-transfer/src/job.rs::validates_exact_job_without_credentials`
- Verified-by: `test:crates/carrack-transfer/src/sharding.rs::dry_plan_and_written_plan_have_identical_assignments`
- Verified-by: `test:crates/carrack-transfer/src/sharding.rs::refuses_to_overwrite_an_immutable_shard`

### req-d41006: Preserve raw source identity and body

The raw mirror worker maps source bucket/key to
`<destination-prefix>/<source-bucket>/<source-key>`. Ledger records retain
source metadata separately from destination identity, with MD5 and SHA-256
of the body. Uploaded and raced-existing records account for a full body's
destination bytes; adopted records account for zero. Resume verifies
manifest membership, run/digest binding, destination mapping and unique
completed identities offline before reuse.

- Verified-by: `test:crates/carrack-transfer/src/ledger.rs::append_is_immediately_readable_and_valid`
- Verified-by: `test:crates/carrack-transfer/src/resume.rs::accepts_valid_completed_state_without_network_clients`
The full MinIO transfer/resume integration test is opt-in, not an enabled
anchor.

### req-d41007: Finite worker resource and error bounds

Bound concurrent staged object count and bytes; reserve source and
destination byte budgets before I/O. Emit private attempt-correlated
events and classified terminal failures without credential or request-body
leaks. An expired source session is not progress.

- Verified-by: `test:crates/carrack-transfer/src/worker.rs::concurrent_batches_bound_object_count_and_staged_bytes`
- Verified-by: `test:crates/carrack-transfer/src/worker.rs::event_stream_is_private_bounded_and_attempt_adjacent`
- Verified-by: `test:crates/carrack-transfer/src/worker.rs::expired_source_session_stops_without_false_progress_or_secret_leakage`

### req-d41008: Legacy campaign policy is a ceiling, not work authority

The legacy window queue consumes explicit transfer-policy byte, network,
object and per-object ceilings; the deploy path freezes those limits into
finite jobs. Operator policy files are inputs to
that workflow, not production placement or allowance decisions. The
legacy raw mirror bucket is a retirement target, not a new transfer target;
use the assigned regional staging pool rather than a hardcoded bucket. Current
lifecycle authority is the [control plane](../control-plane/placement-and-catalog.md).

### req-d41009: Campaign completion requires independent matching evidence

The historical campaign report requires:

- typed source snapshot and fleet ledger schemas, matching manifest digest and totals;
- complete R2 listing with no missing, extra or size-mismatched members;
- matching Hawk totals and typed destination object-set root;
- finite nonnegative cost evidence, zero expensive egress and AWS transfer cost,
  within the campaign ceiling. Estimated billing yields only provisional status.

A throughput result cannot substitute for any of these proofs.

- Verified-by: `test:crates/carrack-transfer/src/report.rs::commits_only_exact_final_evidence`
- Verified-by: `test:crates/carrack-transfer/src/report.rs::rejects_untyped_object_set_roots_even_when_digests_match`
- Verified-by: `test:crates/carrack-transfer/src/report.rs::rejects_root_mismatch_and_expensive_egress`

### req-d41010: Progress projection is not acceptance authority

Raw sync and generic transfer projections enforce monotonic phase transitions
and checked progress bounds. A blocked phase must carry a reason; sink
progress cannot outrun its staging evidence. Direct and staged pipelines
can share a projection without sharing provider semantics.

- Verified-by: `test:crates/carrack-transfer/src/framework.rs::normal_path_is_strictly_monotonic`
- Verified-by: `test:crates/carrack-transfer/src/framework.rs::blocked_phase_requires_a_reason`
- Verified-by: `test:crates/carrack-transfer/src/framework.rs::generic_projection_rejects_sink_progress_beyond_staging`
- Verified-by: `test:crates/carrack-transfer/src/framework.rs::generic_projection_supports_direct_and_staged_pipelines`

### req-d41011: Shared Go object-store transport enforces route and extents

The environment R2 constructor accepts only an official Cloudflare S3
origin and uses direct-no-ambient-proxy routing. Direct transport requires
an inspectable HTTP transport with proxy disabled; reject redirects.
Validate Range totals and hold concurrency permits until response body
closure. Conditional-create conflict readback must not deadlock a single
permit client.

- Verified-by: `test:go/carrack-transfer/objectstore/s3/client_test.go::TestDirectR2ClientDisablesAmbientProxyAndValidatesRange`
- Verified-by: `test:go/carrack-transfer/objectstore/s3/client_test.go::TestRangeResponseFailsClosedOnDifferentTotal`
- Verified-by: `test:go/carrack-transfer/objectstore/s3/client_test.go::TestMaximumConcurrencyCoversOpenResponseBodies`
- Verified-by: `test:go/carrack-transfer/objectstore/s3/client_test.go::TestSingleConcurrencyImmutableConflictReleasesBeforeReadback`
- Verified-by: `test:go/carrack-transfer/objectstore/s3/client_test.go::TestEnvironmentR2ConstructorRejectsAnotherS3Provider`

### req-d41012: Fleet verification closes the exact shard union

Verify each immutable shard manifest and ledger against its assignment,
reject missing or duplicate work, and compute one typed destination
object-set root over the verified union. Recovery of a retained legacy
manifest must reproduce the pinned original manifest digest; an incomplete
ledger cannot be substituted for inventory.

- Verified-by: `test:crates/carrack-transfer/src/fleet.rs::exact_manifests_and_ledgers_form_one_verified_union`
- Verified-by: `test:crates/carrack-transfer/src/retained_manifest.rs::recovers_exact_legacy_manifest_and_rejects_incomplete_ledger`

### req-d41013: Catalog artifacts bind finite immutable runs

Parse catalog run specs against the control-plane digest before planning
the next sequence. Derive immutable snapshot and (after the first sequence)
delta keys from catalog generation and run identity. Publish to the
assigned regional bucket; bind both compressed and original body hashes
and sizes. Enforce artifact and network byte ceilings; adopt immutable
conflicts only after full readback. Verify compressed predecessors before
bounded decoding and publication. The dispatch-scoped catalog artifact
endpoint is distinct from Hawk raw payload transport.

- Verified-by: `test:crates/carrack-transfer/src/catalog_run.rs::exact_digest_and_first_sequence_plan_are_stable`
- Verified-by: `test:crates/carrack-transfer/src/catalog_artifact.rs::artifact_ceiling_cleans_partial_and_never_publishes`
- Verified-by: `test:crates/carrack-transfer/src/catalog_artifact.rs::precondition_conflict_is_adopted_only_after_full_readback`
- Verified-by: `test:crates/carrack-transfer/src/catalog_artifact.rs::predecessor_is_committed_only_after_compressed_verification_and_decode`

### req-d41014: Legacy accounting replay fails closed

The historical file-backed accounting store reconstructs allowance
reservations from events. Reject counter regression, tampering, stale
metrics and oversubscription before dispatch reservation. A reservation
cannot be reused or released without subsequent covering metrics.
Overage freezes dispatch. This is historical campaign tooling, not a
replacement for D1 reservation authority.

- Verified-by: `test:crates/carrack-transfer/src/accounting.rs::rebuilds_pool_and_reserves_atomically`
- Verified-by: `test:crates/carrack-transfer/src/accounting.rs::detects_tampering_and_counter_regression`
- Verified-by: `test:crates/carrack-transfer/src/accounting.rs::refuses_oversubscription_without_writing_event`
- Verified-by: `test:crates/carrack-transfer/src/accounting.rs::reservation_requires_fresh_metrics_and_cannot_be_reused`
- Verified-by: `test:crates/carrack-transfer/src/accounting.rs::release_requires_metrics_after_reservation`
- Verified-by: `test:crates/carrack-transfer/src/accounting.rs::overage_freezes_dispatch`
