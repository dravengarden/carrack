---
description: Read before changing V2 Phase 2 shadow dual-run authority, source custody, marker discovery, sole-sink repair or shadow scrub.
---

# V2 shadow dual-run authority and recovery

### req-b40055: Shadow authority is additively isolated

Phase 2 uses forward-only additive D1 migrations after 0125. Reuse generic
authority where existing constraints fit, otherwise add scoped enrollment,
frozen plan/source, publication, repair, occupancy, scrub, retirement and
immutable side specs. Use separate shadow generations/heads, proofs,
`v2_shadow_policy_activations`, `v2_shadow_drill_receipts` and
`v2_shadow_tuning_scopes`. Never write ordinary `archive_generations_v2`,
`replica_proofs_v2`, `dataset_policy_activations`, `dataset_active_policies`,
`dataset_tunable_configs` or dataset-level `tier1_tuning_scopes` for
shadow identities. Never write their `recovery_verification_receipts`
except attested `key_backup_verified_receipt`. Preserve Phase 1 evidence,
readers, keyring and V1 schedules/owners/task specs; never rebuild
`task_specs` or touch `archive_encryption_keys` or its triggers with
DDL, writes or dumps. No old guard is weakened or V1 intake trigger added.
One authority lane per independent identity, one atomic capacity predicate
across lanes, one fence per physical key and shared account interlocks.

Enrollment, policy preview, intake and ordinary reservation require an active
stream, dataset and source. Accept `provider_kind=hyperliquid` or the existing
`source_id=hyperliquid` registration with `provider_kind=s3-compatible`.
Other S3-compatible sources are ineligible. Preserve V1 registrations.

The first activation fixes the [raw exclusion boundary](../providers/recording-and-sync.md).
Later activations preserve it. Only the complete ordered seal authorizes
anti-join intake. Partial capture and partial seals grant no authority.

- Verified-by: `check:control-check`
- Verified-by: `manual:P2-01 proves populated 0125 upgrade, shared capacity, unchanged immutable/V1 rows and rejection of legacy api/local drill, V4 activation and dataset-level tuning reuse for shadows.`

### req-b40056: Shadow window source custody is independently reproducible

The canonical window binds the source dataset/stream, exact admitted
intake pairs and immutable receipt identities, source membership/root, original paths and timestamps,
plaintext sizes and hashes, frozen provider layout and encoder revisions.
An immutable protected snapshot/pack or independently verified replay
source must be revalidated against those bindings, not inferred from file
existence. Retain the pin through commit and two independent drills and the
repair horizon; for unreplayable raw windows retain it for the lifetime of
the single-Google shadow archive unless an equally verified independent
source supersedes it. Control records evidence and denies work when the
source is unavailable, changed, expired or ambiguously scoped. Source pins
never authorize V1 deletion or change recorder ownership.

- Verified-by: `test:apps/carrack/src/backup_bundle.rs::production_bundle_fails_if_the_snapshot_drifted`
- Verified-by: `test:crates/carrack-backup-pack/tests/pack.rs::extent_writer_binds_the_exact_range_to_a_full_source_rehash`
- Verified-by: `manual:P2-04 reconstructs exact bytes from a pinned source after staging loss and rejects mutable/expired pins.`

### req-b40057: Committed shadow markers enable independently anchored discovery

After the exact D1 commit/head CAS, a durable outbox publishes a canonical
checkpoint-signed CARRENC1 `carrack-v2-shadow-commit-marker/v1` metadata
marker create-only in the pinned Google root/prefix with attempt-qualified
`.committed.enc` name. Keep the old recovery wire unchanged; a versioned
shadow reader cannot be interpreted as authoritative source proof. The marker binds the accepted signed commit,
archive/window/sequence/reservation, predecessor, logical/namespace/replica roots,
complete canonical replica manifest, sink/endpoint and key set, and any
authenticated supersession. It is outside the manifest it authenticates.
Independently verify the exact remote file, revision, bytes and ciphertext
digest; persist immutable evidence and schedule its scrub. Retry only exact
intent after ambiguous completion. A pending marker is not discoverable.

Use a disjoint shadow prefix and signed marker schema to select incremental
protection: protect every verified shadow marker and every exact D/R
file/revision reachable from its manifest, including earlier windows and
historical repair evidence. The cumulative-only
`discover_protected_commit_root_ids` maximum-sequence helper must never
classify shadow roots. Incomplete/unknown protection evidence holds the
scope; retain the legacy cumulative behavior.

The canonical `carrack-v2-shadow-head-anchor/v1` binds archive and scope/
activation digest, monotonic anchor revision and previous anchor digest,
head sequence/reservation/checkpoint and commit digest, exact verified
marker locator/revision/bytes/ciphertext digest, key/signer identity and
verification/issue times. After marker verification Control persists the
exact intent and obtains a signature from the independently pinned archive
signer through a finite task. Export identical signed bytes append-only to
both offline custody domains, retaining the exact canonical signed marker
and chain-link metadata needed to verify that anchored history even if a
payload or remote marker is lost; each uses its independently pinned custody
signer for a durable receipt binding domain, anchor digest/revision, retained signed-metadata digest and storage time. Each domain enforces monotonic
append and the previous digest. Reconcile a partial export by replaying
the same immutable intent, not issuing another revision until both receipts
are accepted. Require zero generation lag and marker verification and dual
export within the last 24 h for ordinary continuation. Late export raises
a hold; after reconciliation, refresh stale evidence with fresh exact
verification and a new anchor revision, never roll back the head.

Zero-D1 discovery takes its current anchor digest/revision from trusted
custody evidence, never Google. Verify the independent pin and both
matching custody receipts, canonical marker/attestation signatures,
CARRENC1 and every predecessor/supersession binding in a bounded complete
listing. Reject anchor rollback/disagreement, missing history links, gaps,
forks, missing unsuperseded or selected replacement data, scope drift,
truncation and authenticated listed shadow markers beyond the anchor.
Deduplicate identical commit evidence, never conflicting roots. Explicit operator disaster-recovery selection binds archive,
scope, sequence, checkpoint digest and reason under independently pinned
keys; it may select a different head, never waive gap/fork/integrity checks.
Do not choose by filename or mutable `HEAD.enc`. Restore every selected
window with its latest authenticated repair.
Preserve independent signed historical links; republish exact verified
historical commit/link metadata if needed to recover a missing link. No
Google object deletion is authorized.

- Verified-by: `test:apps/control-worker/src/sink_byte_movers.rs::d46_v6_pinned_root_scope_isolates_shared_drives_and_protects_commit_roots`
- Verified-by: `test:crates/carrack-backup-pack/tests/recovery_v2.rs::canonical_recovery_documents_match_independent_golden`
- Verified-by: `manual:P2-06 and P2-11 protect both windows and all referenced D/R objects in a two-window listing, preserve the legacy cumulative helper, and test dual export ordering/expiry, stale or mismatched custody anchor, gaps, beyond-anchor markers, explicit disaster-recovery selection and interrupted publication without D1.`

### req-b40058: Sole-sink repair preserves committed history and frozen source identity

Both waves distinguish transient unavailability from confirmed loss
or mismatch. Transient failure holds and reconciles; confirmed loss opens
an immutable incident for the exact original window and affected proof,
holds ordinary admission and preempts live ordinary work (req-b10009).
Wave 1 records the incident and drains eligible healthy targets without
dispatching repair. In Wave 2 claim the protected successor slot
(req-b20010) and reconstruct from the
verified retained source with unchanged membership and namespace roots and
frozen extent geometry. Reserve a new standard successor against the
current committed head ahead of ordinary continuation, bind the affected historical generation/proof in a
separate authenticated repair link and independently verify fresh Google
objects. Commit the successor and exact supersession link atomically, then
publish marker/anchor; qualify recovery before closing the repair incident
or retiring its temporary copies. Restore selects the latest verified replacement for the
original window, preserving all historical evidence. Use the same healthy
Google principal or an explicitly approved replacement; no verified source
means held with critical integrity alert. Do not use peer repair without
an actual verified peer or overload physical-repack predecessor semantics.

For a reserved generation, advance the current-slot CAS to a new attempt-set
revision of the same frozen ordinal/plan only on confirmed loss and
verified retained custody. Fence old grants/acceptance and reconcile old
attempts. A sink-only revision pins an exact still-verified ciphertext
winner (incarnation/ETag/bytes/digest) as copy source with a new sink-copy
grant and zero new R2 bytes; do not rewrite the old winner. Otherwise use
one replacement-pending ordinal, reclaim eligible `superseded_revision`
copies if needed and reserve fresh bytes under req-b20010 before any
re-stage/re-seal grant. Preserve old evidence and charges until exact
absence. Only the current independently verified set can commit.
Missing source holds the affected window and permits terminal abandonment
under req-b40025; re-reserve without consuming a sequence. Both repair
paths must pass before early retirement activation.

- Verified-by: `test:crates/carrack-cf-data-plane/src/attempt_grant.rs::backup_repair_copy_grant_round_trip_source_binding_and_tamper_rejection`
- Verified-by: `test:crates/carrack-backup-pack/tests/recovery_v2.rs::canonical_ordinals_and_extent_coverage_fail_closed`
- Verified-by: `manual:P2-09 tests earlier K sole-sink loss with newer unqualified R2 residues at cap, target drain and protected-slot successor despite a frozen/failed batch, live ordinary preemption and later member re-plan, 1 GiB sink-only/reconstruction replacement, stale revision/roots and interrupted successor/marker replay.`

### req-b40059: Shadow scrub is bounded, exact and independently scheduled

D1 schedules fair bounded indexed due work across enrolled archives and
generations: weekly exact revision lookup, 30-day full verification and
quarterly independently scoped authenticated-decrypt recovery drills.
Include every D/R object and commit marker. Issue exact read-only signed
grants, accept one result bound to file/revision, grant revision, mode and
live TTL, and hold on missing/mismatched/unknown evidence. Expired
executions reconcile as inconclusive; no stale result advances a proof.
Precommit verification is ordinal-specific, separately recorded and not a
generation proof. Preserve mandatory integrity work under budget holds and
all account/credential interlocks.

Append-only `v2_shadow_drill_receipts` bind the independently verified
chain-head anchor, exact finite target set, mode, custody domain, signed
result, D1-checked verification time and expiry at most 90 days later.
`v2_shadow_drill_generation_evidence` binds each chain member's exact
reservation, committed checkpoint, proof/authority digest, manifest/root
identity and disposition.

In both waves a qualification drill verifies the entire anchored signed
metadata chain and all predecessor/supersession links, using exact
independently retained signed metadata if a remote link is lost. It
restores and verifies full payloads only for the specified unqualified
target generation(s). Record successful targets as `qualified`, failed
targets as `failed` and non-target members as `metadata_only`.
For every earlier window K under an open confirmed-loss incident, record
`excluded_confirmed_loss` with the exact incident ID and affected proof
instead of requiring its unavailable payload. Control verifies the incident
was confirmed and open for the selected drill snapshot; an exclusion cannot
excuse missing/invalid metadata, qualify K, close its incident or authorize
its R2 retirement. Transient/unknown failure is not an exclusion.

Each target qualifies independently only when its exact payload and
complete metadata chain pass in both `api_clean_restore` and
`local_dir_restore` from distinct offline custody domains. No partial,
failed, expired or superseded target evidence qualifies. If a target fails,
record its failure and reconcile; once loss is confirmed, re-scope that
target as an incident exclusion, without invalidating healthy targets.
Page verification into finite leased work; seal exact per-target evidence
only after the whole metadata chain verifies. This typed drill explicitly selects
its pinned batch anchor, not a latest-head discovery claim; later markers
cannot supply evidence for that snapshot. Normal Zero-D1 recovery still
requires every selected payload and all anti-rollback checks in req-b40057.

After initial one-window qualification, bound each enrollment's drill
batch to two newly committed windows, 24 h from its first unqualified
commit, or insufficient global headroom for its next exact window,
whichever comes first. Never admit on assumed future release. On any
bound, freeze ordinary windows/commits at the batch's anchored snapshot,
dispatch both target-scoped modes and fresh full target scrub, then retire
eligible R2 copies. An incident on K or a failed drill lifts the batch
head-freeze for eligible successor-repair commits only; no ordinary window
continuation while the loss/drill hold is unresolved. The exception does
not waive any repair verification or head CAS. Drills remain bound to their
selected anchor; if repair advances the head, accept unchanged still-active
target proofs only after exact D1 reachability/hold checks, otherwise
requalify. Ordinary-admission holds are not blanket retirement holds:
retire healthy targets independently under all applicable protection and
exact absence gates, never K on the excluded evidence. Flush oldest due
batches at cap pressure, preserve the successor slot, and keep unrelated
enrollments and canary cleanup progressing. Ordinary admission resumes
only after its holds clear and sufficient exact capacity is available.

- Verified-by: `test:apps/byte-mover-worker/src/sink_account_do.rs::scrub_metadata_pins_revision_parent_checksum_and_trash_state`
- Verified-by: `test:crates/carrack-cf-data-plane/src/sink_scrub_receipt.rs::scrub_signature_binds_revision_mode_and_exact_ttl`
- Verified-by: `manual:P2-06/P2-07/P2-09 verify both target modes from distinct offline custody domains (rejecting same-domain drills), fair due work, W1 budget-held integrity progress, whole-chain metadata, exact incident exclusions and 90-day expiry; at cap pressure K is lost while newer targets hold R2, those targets qualify/scrub/retire, W1 retains lost-before-qualification copies without starving two enrollments or canary cleanup, W2 repair advances a frozen/failed batch, ordinary commits remain blocked, and incident_superseded releases lost-target R2 copies only after successor qualification.`
