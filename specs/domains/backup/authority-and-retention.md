---
description: Read before changing backup admission, publication, generation completion or deletion gates.
---

# Backup authority and retention

### req-b40019: Recompute the destination-bound plan

Admission binds accepted backup-set membership, layout registry and
logical-index root to a pinned destination capability digest and generation.
Recompute the physical plan from exact new members, predecessor root and
policy; a self-consistent rewritten plan or receipt detached from the
writer plan cannot substitute for authority.

- Verified-by: `test:crates/carrack-backup-contract/tests/authority.rs::provider_layout_index_and_physical_plan_form_one_authority_chain`
- Verified-by: `test:crates/carrack-backup-contract/tests/authority.rs::physical_policy_must_bind_the_destination_capability_digest`
- Verified-by: `test:crates/carrack-backup-contract/tests/authority.rs::self_consistent_but_rewritten_physical_plan_fails_recomputation`
- Verified-by: `test:crates/carrack-backup-contract/tests/authority.rs::pack_receipt_cannot_be_detached_from_the_writer_plan`

### req-b40020: Bundle completeness is plan bound

Production bundle binds the snapshot GUID and exact contract digest.
Object sequences, kind, plan identity, stored digest and bytes must agree
with the content plan. Only standalone objects may stream from a safe
relative snapshot path; generated objects need sealed sequence-derived
bundle files. The incremental variant also binds predecessor roots and
content authority.

- Verified-by: `test:crates/carrack-backup-contract/tests/authority.rs::production_bundle_is_canonical_complete_and_plan_bound`
- Verified-by: `test:crates/carrack-backup-contract/tests/authority.rs::production_bundle_rejects_unsealed_generated_sources_and_unsafe_paths`

### req-b40021: Remote verification is not upload success

Receipts bind exact remote identity, provider version, stored bytes and
verification evidence. Required full readback must hash exactly all
stored bytes; multipart receipts must cover the canonical complete part
count. Publication evidence rejects remote or index drift and weak
production verification policies.

- Verified-by: `test:crates/carrack-backup-contract/tests/authority.rs::production_publish_result_is_bounded_and_binds_all_remote_evidence`
- Verified-by: `test:crates/carrack-backup-contract/tests/authority.rs::production_publish_evidence_fails_closed_on_remote_or_index_drift`
- Verified-by: `test:crates/carrack-backup-contract/tests/authority.rs::weak_production_verification_policies_fail_closed`

### req-b40022: Publication requires complete index evidence

Staged receipt and index pages must cover the exact planned sequences
and root; gaps cannot form final authority. Preupload location roots are
not production authority, and canary schemas are not replica plans.

- Verified-by: `test:crates/carrack-backup-contract/tests/authority.rs::staged_replica_index_evidence_requires_exact_page_and_root_coverage`
- Verified-by: `test:crates/carrack-backup-contract/tests/authority.rs::receipt_page_descriptor_gaps_cannot_form_final_authority`
- Verified-by: `test:crates/carrack-backup-contract/tests/authority.rs::preupload_location_root_is_not_a_production_field`
- Verified-by: `test:crates/carrack-backup-contract/tests/authority.rs::canary_schema_cannot_deserialize_as_a_replica_plan`

### req-b40023: V2 policy separates shadow evidence from authoritative quorum

ArchiveSink encryption, physical identity and topology are hard policy
constraints. Duplicate physical destinations cannot satisfy independent
placement. DeliverySink does not contribute to authoritative backup quorum.
The materialization host cannot be the target of a CfProxy leg; a direct
materialization-host leg requires a direct-only strategy. R2-to-host payloads
use the native direct route with no proxy, tunnel, Worker or relay fallback. The effective encoded ceiling is constrained by
selected placement sinks, not arbitrary unused inventory.

The `shadow_only` policy links an independently reserved dataset/archive/slug
to its original source dataset and true replayability. It admits exactly one
verified Google ArchiveSink copy in the approved scope. It is explicitly
excluded from authoritative source backup/quorum, discard and retention
eligibility in D1 as well as the compiler; no cutover authority follows.
Unreplayable authoritative policy
still requires at least two replicas, two distinct failure domains and one
local or non-deletable domain. Never relabel replayability or reduce that
floor for a shadow rollout. Physical identity, encryption and direct-route
constraints apply to both policy modes.

- Verified-by: `test:crates/carrack-backup-contract/tests/dataset_policy.rs::rejects_duplicate_physical_destinations_missing_carrenc1_and_bad_hawk_topology`
- Verified-by: `test:crates/carrack-backup-contract/tests/dataset_policy.rs::lower_bound_placement_and_selected_only_pack_ceiling_behave_exactly`
- Verified-by: `manual:P2-01 proves a one-Google unreplayable shadow can enroll while the same authoritative placement still fails quorum compilation.`

### req-b40024: Prepared checkpoint is not committed

The implemented V2 Phase 1 canary freeze verifies the signed prepared
checkpoint plus frozen physical root and exact member ranges. A reserved
hash alone is insufficient. Generation completion requires an exact
replica manifest and signed commit attestation bound to the frozen
checkpoint, replica root and counted replica set.

- Verified-by: `test:apps/control-worker/src/cf_v2_phase1_generation.rs::freeze_rejects_signature_even_when_the_reserved_hash_matches`
- Verified-by: `test:apps/control-worker/src/cf_v2_phase1_generation.rs::freeze_rejects_changed_physical_root_and_member_ranges`
- Verified-by: `test:crates/carrack-backup-pack/tests/recovery_v2.rs::canonical_recovery_documents_match_independent_golden`

### req-b40025: V2 commit is one control-plane mutation

The live Phase 1 Google-only path requires complete unique ordinals,
provider file IDs and names, pinned parent and nonempty revision IDs,
allowed key IDs and primary recovery object R0. Commit is from reserved
state only, with fresh attestation after reservation and receipt times and
healthy sink/keyring evidence. The D1 mutation records the replica proof,
commit attestation, committed state and scrub schedule together; a worker
receipt alone cannot advance the generation.

D1 migrations 0113 and 0125 allow only the reserved-to-committed
attestation transition without rewriting frozen generation identity.
The generation, member records and replica proofs cannot be deleted;
frozen object plans, signing keys, seal/sink evidence and commit
attestations reject update, deletion and replacement.

The shadow path verifies the exact signed prepared checkpoint and frozen
plan, accepted receipt/source-pin binding and the complete current exact
winner set. Every reservation has a distinct immutable reservation ID;
all plans, attempts, winners, grants and results bind it as well as the
archive, sequence and current revision. Enforce one reserved row per
archive and one committed row per archive/sequence. Require the exact
previous committed head and live policy, signer/keyring, sink and hold
checks. The same mutation
CASes the archive head against the frozen predecessor, accepts the proof and
attestation, marks committed and creates durable marker-publication and
scrub intent. Marker verification is a separate idempotent state; pending
publication is not independently discoverable.

Only `reserved -> committed` or `reserved -> abandoned` is permitted;
both outcomes are terminal. The audited `repair_preemption` reason follows
req-b10009. An abandonment intent first fences
commit and new work. Before the abandonment CAS require no live lease or
grant and exact reconciliation of every attempt, including known winning
copies and unknown external outcomes. Record the reason and atomically
release all member claims for re-planning or transfer them in the same
mutation to an eligible replacement. Missing-source members stay pending
under an explicit hold, not silently skipped. Retain every immutable row and occupancy charge;
abandonment is not physical absence. Re-reserve the same window/next
sequence under a new reservation ID against the unchanged committed head.
An abandoned row can never commit, publish a marker, qualify a proof or
be a predecessor. Historical evidence and canary readers remain unchanged;
no shadow proof confers source retirement authority.

- Verified-by: `test:apps/control-worker/src/cf_v2_phase1_generation.rs::freeze_rejects_signature_even_when_the_reserved_hash_matches`
- Verified-by: `test:apps/control-worker/src/cf_v2_phase1_generation.rs::freeze_rejects_changed_physical_root_and_member_ranges`
- Verified-by: `check:control-check`
- Verified-by: `manual:P2-03 and P2-09 test competing head/terminal CAS, missing-source wedge, confirmed-loss preemption of a live ordinary reservation during a frozen batch, live lease/grant and unreconciled-attempt rejection, atomic claim release/transfer, same-sequence successor/re-reservation and stale results; abandoned winners remain charged until retirement.`

### req-b40026: Retention ownership is version fenced

V1 raw retention excludes V2-owned datasets and V2 staging namespaces,
including dual-layout keys. Shared physical bucket/key protection must
hold across datasets and quarantines. A pending V1 delete is still subject
to safety delay, newly active holds and backup policy changes.

Phase 2 leaves V1 schedules, task specs, backup evidence and every
`dataset_retention_owners` row untouched. No shadow enrollment, generation,
repair or receipt can trigger cutover or source/Google deletion. Reject
shadow identity at authoritative cutover and source-deletion gates even if
called explicitly. Existing V1 namespace and shared-key protections remain.

- Verified-by: `test:apps/control-worker/src/task_raw_retention_sql_tests.rs::v2_retention_owner_and_v2_staged_keys_are_excluded_from_v1_retention`
- Verified-by: `test:apps/control-worker/src/task_raw_retention_sql_tests.rs::dual_layout_v2_dataset_keys_are_excluded_from_v1_candidates_and_pending`
- Verified-by: `test:apps/control-worker/src/task_raw_retention_sql_tests.rs::shared_physical_bucket_key_protected_across_datasets_and_quarantines`
- Verified-by: `test:apps/control-worker/src/task_raw_retention_sql_tests.rs::safety_delay_and_new_holds_gate_already_admitted_deletions`
- Verified-by: `test:apps/control-worker/src/task_raw_retention_sql_tests.rs::policy_replacement_or_backup_requirement_stops_pending_deletion`
- Verified-by: `manual:P2-01 and P2-11 verify unchanged nonempty legacy owner, schedule and task-spec rows and rejection of attempted shadow cutover.`

### req-b40027: V2 retirement preserves governing policies

Forward-only relaxation cannot weaken an older copy's governing
retention policy. Retrospective relaxation applies only to the approved
matching population; later tightening still governs. Do not use current
policy alone as authority for historical deletion.

- Verified-by: `test:apps/control-worker/src/v2_linearized_delete.rs::forward_only_relaxation_never_weakens_older_copy_even_with_later_tightening`
- Verified-by: `test:apps/control-worker/src/v2_linearized_delete.rs::approved_retrospective_scope_applies_only_to_matching_population`
- Verified-by: `test:apps/control-worker/src/v2_linearized_delete.rs::four_step_retrospective_sandwich_preserves_retro_base_and_later_tightening`

### req-b40028: Linearized deletion is separate from physical execution

V2 delete commit requires the V2 owner, delete_requested state, no
deletion protection, elapsed governing safety delay, membership proof
and no active holds, leases or copy references. Warm cache requires expiry
or explicitly eligible pressure eviction above the threshold. All governing
policies must agree on a satisfied quorum or authorized discard branch.
D1 linearizes state and hold/policy epochs with audit and idempotency;
a raced or rejected transition cannot authorize physical deletion.

### req-b40029: Physical R2 deletion needs an exact additional permit

Committed-copy retirement is not dead-attempt GC. It is limited to
canonical attempt keys in dedicated buckets, with a separately supplied
expiring permit bound to the exact D1 decision and incarnation. Wait
for both read-grant drain and late-write window. No bucket listing or
GC environment fence can confer this authority.

- Verified-by: `test:apps/control-worker/src/v2_committed_r2_delete.rs::only_exact_attempt_paths_in_dedicated_buckets`
- Verified-by: `test:apps/control-worker/src/v2_committed_r2_delete.rs::permit_is_exact_and_drain_is_mandatory`

### req-b40030: Browse retirement leaves recovery intact

VFS browse-projection retirement requires the configured count of newer
browseable generations of the same archive. Authorize at most one
retirement and advance bounded deletion of projection rows per tick.
Immutable VFS finalization and cloud-resident recovery indexes survive.

### req-b40052: Policy tuning cannot alter sealed authority

An in-envelope scalar change preserves both hard-policy and allowed-envelope
digests; validate applied values against the compiled bounds. Reducing a
delivery subscription's maximum hold age is a privileged relaxation, not
ordinary tuning. Reducing quorum or changing encryption is not scalar tuning.

- Verified-by: `test:crates/carrack-backup-contract/tests/dataset_policy.rs::tunable_envelope_invariance_delivery_hard_caps_nullable_override_and_retrospective_scope`

### req-b40053: Temporary retirement is independently evidence-gated

Phase 1 does not expose the early after-sink-copy-verified mode; its
tested predicate would require an immutable source pin retained through
commit and drills. Live eligibility requires base and stage-order gates
plus dead-attempt or recovery-proven publication evidence. Published
retirement needs post-drain lookup and a live token; staging multipart
absence requires an exact, nontruncated empty inventory.

Wave 1 shadow retirement retains recovery-proven eligibility: committed
and independently discoverable, anchored generation, complete exact target sink
evidence, both independent `api_clean_restore` and `local_dir_restore`
qualifications in shadow drill receipts valid for at most 90 days and
bound to the exact target authority under req-b40059, full target D/R and
marker scrub less than 24 h old, all applicable birth/current/governing protection, holds,
leases, references, keyring/credential health, and exact R2 identity. Require
60 s minimum (and all governing) safety delay, ended late-write window,
660 s read-grant drain, post-drain lookup of every exact pinned target
recovery revision less than 30 min old under the pinned token revision. Stage copies retire before ciphertext
for the whole generation. At decision commit require at least 50 min of
token lifetime, for post-drain lookup more than 10 min, and for delete start
more than 60 s. Use a bounded 90 s lock within the existing 120 s limit, at
most four copies per tick and 5 s bounded physical operations. Atomically append the
D1 decision/log before conditional external fence acknowledgement and
recheck live authority before deletion. Keep `CARRACK_V2_GC_EXTERNAL_ENABLED`
false and `CARRACK_V2_COMMITTED_R2_DELETE_PERMIT` absent for this rollout; no
bucket enumeration or unrelated committed-deletion lane supplies authority.

Wave 2 early retirement is explicit per enrolled policy and disabled until
P2-09 recovery acceptance. Require common safety gates, exact accepted
ordinal sink evidence and fresh full precommit verification, plus a durable
source pin matching plan binding, plaintext digest/bytes, immutable locator
and retained custody through commit, drills and the independent repair
horizon. Post-drain lookup binds that exact revision, and confirmed staging
absence for the ordinal precedes its ciphertext retirement. Precommit scrub
cannot confer generation proof. Unknown source or eligibility retains copies.

All retirement uses exact attempt/incarnation/ETag/bytes. Release occupancy
only after independently confirmed absence; staging additionally needs an
exact nontruncated empty multipart inventory, ciphertext completed-session
provenance. Dead-orphan retirement requires an exact never-winning dead
attempt, no pins/references and late-write end plus drain. Dead, uncertain
or unregistered sessions stay charged through the one-day abandoned-
multipart drain and exact confirmed absence. A delete request or sink upload
success is never a release. Preserve the immutable old fence history,
credential-rotation interlocks and strict disarm/reconciliation gate.

Use separate precommit retirement classes for ever-winning R2 copies:
`abandoned` requires the audited terminal reservation and reconciled
attempts; `superseded_revision` requires Wave 2 current-slot CAS to a
replacement revision, a verified reconstruction pin and a fenced old
revision. Neither class may retire a copy referenced by any live reservation,
grant, source pin, retained ciphertext reuse or committed proof. Require
the common physical identity, hold, safety-delay and fence checks,
late-write end, 660 s drain and exact absence. Stage-before-cipher order
applies within the terminal reservation or superseded ordinal, not unrelated
current copies. Do not require nonexistent commit/drill or live Google
proof for these never-committed copies. Keep uncertain writes charged and
preserve historical winner evidence.

Add a dedicated Wave 2 committed-residue retirement class `incident_superseded`
in 0128 for ever-winning committed R2 copies of a window whose confirmed-loss
incident occurred before qualification and has been closed by a committed,
anchored, both-mode distinct-domain qualified successor. Require the common
physical identity, hold, fence, safety-delay, late-write end, 660 s drain,
stage-before-cipher order, and exact confirmed absence gates, plus zero live
references (including retained ciphertext reuse). `incident_superseded` is
strictly forbidden while the incident remains open or in Wave 1 (where lost
unqualified copies stay retained).

- Verified-by: `test:apps/control-worker/src/cf_v2_phase1_retirement.rs::early_retirement_needs_an_immutable_source_pin`
- Verified-by: `test:apps/control-worker/src/cf_v2_phase1_retirement.rs::retirement_requires_a_full_verified_wave_token_reserve`
- Verified-by: `test:apps/control-worker/src/cf_v2_phase1_retirement.rs::multipart_absence_requires_exact_nontruncated_empty_response`
- Verified-by: `manual:P2-07 local fence acceptance covers pin loss, late write, token expiry, hold/epoch races and exact absence for both modes and terminal/superseded/incident_superseded winners; P2-03/P2-09 prove missing-source abandonment and post-successor incident_superseded release restore shared capacity for unrelated enrollments and canary cleanup while keeping copies retained while open or in W1.`
