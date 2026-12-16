---
description: Read before changing placement, paid lifecycle, catalog replication or tuning authority.
---

# Placement, catalog and bounded control

### req-b20001: Deterministic eligible placement

The control plane selects from compatible, freshly observed candidates;
selection is deterministic and load-first. Replayable work waits for Hawk
rather than selecting a paid fallback solely because Hawk is unavailable.

- Verified-by: `test:apps/control-worker/src/task_placement_repository.rs::selection_is_deterministic_and_load_first`
- Verified-by: `test:apps/control-worker/src/task_placement_repository.rs::selection_rejects_stale_or_incompatible_candidates`
- Verified-by: `test:apps/control-worker/src/task_placement_repository.rs::replayable_work_waits_for_hawk_instead_of_paying_for_fallback`

### req-b20002: Allowance authority is not executor arithmetic

Lightsail allowance is computed from the control-plane policy and observation,
not trusted from reported allowance totals. Observations cannot regress;
monotonic billed overage freezes the pool. Model revisions and reported totals
must agree with the active model.

- Verified-by: `test:apps/control-worker/src/lightsail_allowance.rs::allowance_is_recomputed_from_control_plane_policy`
- Verified-by: `test:apps/control-worker/src/lightsail_allowance.rs::observation_regression_is_rejected`
- Verified-by: `test:apps/control-worker/src/lightsail_allowance.rs::model_revision_contract_requires_exact_totals`
- Verified-by: `test:apps/control-worker/src/lightsail_allowance.rs::tied_timestamp_lower_id_overage_is_rejected_and_monotonic_overage_freezes_pool`

### req-b20003: Bounded paid lifecycle

Provider operation planning must match the frozen pool lifecycle policy.
Lightsail lifecycle is explicitly ephemeral (bounded lifetime) or persistent
(no automatic deletion deadline). Persistent does not mean unrestricted
provisioning. Adoption binds a fresh observation of an exact existing
resource, rather than provisioning another.

- Verified-by: `test:apps/control-worker/src/provider_operation_plan.rs::persistent_lightsail_has_no_automatic_delete_deadline`
- Verified-by: `test:apps/control-worker/src/provider_operation_plan.rs::provider_lifecycle_must_match_the_frozen_pool_policy`
- Verified-by: `test:apps/control-worker/src/provider_operation_plan.rs::adoption_binds_fresh_exact_resource_without_provisioning`

### req-b20004: Retirement is exact and evidence-gated

Retirement operation identity changes with the exact provider resource.
Executor revocation requires complete drain and flush evidence, with a
fresh, non-future final observation; a dirty final observation blocks it.

- Verified-by: `test:apps/control-worker/src/executor_retirement_plan.rs::operation_identity_changes_with_exact_resource`
- Verified-by: `test:apps/control-worker/src/executor_retirement.rs::requires_complete_drain_and_flush_evidence`
- Verified-by: `test:apps/control-worker/src/executor_retirement.rs::dirty_final_observation_blocks_revocation`
- Verified-by: `test:apps/control-worker/src/executor_retirement.rs::stale_or_future_final_observation_blocks_revocation`

### req-b20005: Region-specific staging

Storage placement selects from the eligible regional pool set, with stable
preference ordering and fail-closed invalid preference handling. A location
hint is not a substitute for the source-region binding.

- Verified-by: `test:apps/control-worker/src/storage_placement.rs::selection_is_stable_and_fails_closed_on_invalid_preference`

### req-b20006: Catalog staging is not commit

D1 owns the catalog head; scan output is a staged candidate.

- First version may contain a snapshot without a delta.
- A candidate with removals is quarantined; stale predecessor roots are rejected.
- Commit decision identity binds the exact transition.

- Verified-by: `test:apps/control-worker/src/catalog_stage.rs::accepts_snapshot_only_first_version`
- Verified-by: `test:apps/control-worker/src/catalog_stage.rs::deletion_is_quarantined_and_stale_roots_are_rejected`
- Verified-by: `test:apps/control-worker/src/catalog_commit.rs::decision_identity_binds_the_exact_transition`

### req-b20007: Catalog consumer is not catalog authority

D1 supplies a generation- and sequence-pinned synchronization plan, choosing
a committed snapshot or a continuous adjacent delta chain of at most 64
steps. Acceptance binds the consumer executor identity to the committed
state root and version. A consumer watermark is not body-deletion authority.

### req-b20008: Atomic local catalog replica

Hawk's SQLite replica verifies compressed artifact identity, object count
and resulting canonical state root. Apply each adjacent delta in one
transaction; an old-member compare-and-set mismatch rolls back all changes.
Cross-generation recovery requires a snapshot; local advance is accepted
only inside the frozen plan window.

- Verified-by: `test:crates/carrack-catalog-replica/src/lib.rs::bootstrap_and_adjacent_delta_are_exact_and_durable`
- Verified-by: `test:crates/carrack-catalog-replica/src/lib.rs::failed_compare_and_set_rolls_back_every_delta_change`
- Verified-by: `test:crates/carrack-catalog-replica/src/bin/carrack-catalog-sync.rs::cross_generation_recovery_requires_one_snapshot`
- Verified-by: `test:crates/carrack-catalog-replica/src/bin/carrack-catalog-sync.rs::local_advance_is_accepted_only_inside_the_exact_plan_window`

### req-b20009: V2 reservation is not acceptance

The implemented V2 Google-only canary first-birth reservation is limited to
the configured isolated dataset and exact frozen roots. It requires current
policy, sink eligibility, first-key escrow and applicable canary capability.
Reservation binds generation sequence 1 and audit evidence in D1; it does
not confer commit, replica or deletion authority. The migration profile is
restore-first, not a policy activation.

Shadow enrollment freezes the source receipt boundary, exact independent
archive identity, policy/sink/keyring authority and budget. D1 reserves one
next sequence per archive, with a new reservation identity bound to the
current committed predecessor and its checkpoint digest. Abandonment does
not consume a sequence; only a committed row advances the head. Prioritize
eligible successor-repair reservations over ordinary continuing windows.
Ordinary continuation requires the preceding marker independently verified
and a fresh matching dual-custody head anchor (req-b40057); no head lag
is allowed. Unresolved integrity loss holds ordinary admission for the
affected archive only. A confirmed-loss incident or failed chain drill
lifts the batch head-freeze for eligible successor-repair reservations
and commits only; ordinary continuation remains blocked. Preempt an
ordinary live reservation under req-b10009 before reserving its next
sequence for repair. Repair of confirmed loss may use the exact D1 committed head
and retained signed history even when its marker is unavailable, never a
reserved/abandoned predecessor; it still obeys exact scope, capacity and
budget admission. Source, policy, scope, custody and live admission checks repeat at the
mutation: clean keyring audit less than 36 h, exact sink/credential health
less than 24 h, two independent offline custody domains for all referenced
keys, and matching current activation/capability. Use scoped shadow opt-in,
never a global grant flag. Existing canary first-birth semantics remain
unchanged.

- Verified-by: `test:apps/control-worker/src/cf_v2_generation_reservation.rs::migration_profile_is_google_only_and_restore_first`
- Verified-by: `check:control-check`
- Verified-by: `manual:P2-03 and P2-09 reject closed/paused admission, duplicate reservations, reserved/abandoned predecessors, stale anchors and ordinary admission under loss/drill hold; test live preemption, repair-only freeze exception and successor admission at the unchanged head with held archives skipped.`

### req-b20010: Rollout budget does not credit retries

V2 rollout budget projection prices all tracked meters, never reduces the
projection by crediting retries, and evaluates the complete budget rather
than ciphertext cost alone.

The 30-day shadow pilot has a USD 1 soft ceiling, stops new discretionary
admission at USD 0.80, and freezes explicit per-enrollment subcaps whose
sum is at most that threshold. Use checked integer prices and complete
plan estimates for all 17 meters, including marker, cleanup, full readback,
separate capture and seal passes at the full approved baseline bound,
anchor export, drills, 2% retry reserve and seven days at the frozen
daily-peak storage ceiling. For a stream bound `B = maximum_batch_members`
in 1–256, charge `2 × (3 × B + 8)` D1 reads per pair for the capture query
and member guard, plus key and page overhead. Consume outstanding
projection without double counting. Keep prior canary
ledger and outstanding estimates. Charge max(estimate, attributable actual)
per day, pin the baseline/sample digest and retain missing meter estimates. No new permanent budget-stop record or bypass of an
existing stop. Cleanup, receipts, scrub and reconciliation remain open.

At attempt admission one atomic predicate covers all existing and shadow
staging/ciphertext/marker reservations (including staged marker plaintext), including incomplete/uncertain
attempts: combined reserved bytes at most 8 GiB and each ordinary generation
at most `min(8 GiB, 2 * stored_bytes + 1 GiB)`. Retained residues across
reservations of the same archive/sequence and all revisions count until
absence. A sink-only revision adds zero R2 bytes when referencing an exact
still-verified ciphertext winner; count physical copies once. For one
in-flight reconstruction ordinal per reserved generation, bound total
per-generation occupancy by
`min(8 GiB, 2 * stored_bytes + 2 * max_ordinal + 1 GiB)`, where
`max_ordinal` is the largest planned staging/encoded object bound (at most
1 GiB). Use checked integer arithmetic; global 8 GiB remains absolute.

In both waves protect one global successor slot in the same ledger CAS.
Let `H` be the maximum ordinary per-generation ceiling
`min(8 GiB, 2 * stored_bytes + 1 GiB)` over all committed or reserved
original shadow windows and the proposed window (zero if none, at most
5 GiB). With `C` all exact charged bytes, and `S` the already charged
bytes owned by the one claimed successor slot (zero when unclaimed),
require `C + max(0, H - S) <= 8 GiB`. Unused headroom is not a physical
copy or an occupancy release. Establish this margin before new shadow
admission; include all existing canary charges without revoking them.
Every ordinary admission, including canary and replacement, preserves it.
Preflight the full ordinary footprint and prove its worst-case successor
fits its H contribution, including marker overhead; split future windows
within frozen layout boundaries or hold if either footprint cannot fit.

Claim the slot atomically for an eligible incident/head with verified
source and a full successor footprint at most H; reserve/charge its
planned bytes once as S.
At a preempted sequence, retain the ordinary lineage's frozen envelope B
(including any replacement allowance); only its typed successor may add
the slot. Combined same-sequence charges are at most `min(8 GiB, B + H)`,
with ordinary charges at most B; every slot, including all revisions, is bounded by H.
All lineage residues count until absence; no new ID resets an allowance.
Retain slot ownership through reconciliation and exact absence of its
temporary/residual copies, restoring unused headroom atomically as
charges release. Do not let ordinary admissions consume it or claim a
second successor concurrently. Flush/retire healthy drill targets and
preempted winners under pressure without waiting for the lost window;
genuine source/health/budget holds or uncertain copies remain held and
reported, not retried indefinitely or bypassed. The slot is capacity,
not authorization to spend or transfer.

Reserve the full replacement stage/seal footprint atomically before work.
If it does not fit, fence the superseded revision without new allocation,
retire unreferenced copies through late-write/drain and confirmed absence,
then retry admission. If capacity still cannot fit, abandon the reconciled
reservation and re-plan the same window/sequence after terminal-copy
retirement; do not hold a deadlocked live reservation. Never net out
unsettled charges.
Bind exact reservation/revision/attempt and ledger version in the atomic
write; release only under req-b40053. Unknown account-wide free-tier headroom blocks new
discretionary work; delayed metrics cannot authorize transfers or deletes.
Subcaps cannot revoke unsettled reservations or exceed the shared ceiling.

- Verified-by: `test:apps/control-worker/src/cf_v2_rollout_budget.rs::projection_prices_all_meters_and_never_credits_retries`
- Verified-by: `test:apps/control-worker/src/cf_v2_rollout_budget.rs::ciphertext_alone_exceeds_the_complete_rollout_authorization`
- Verified-by: `test:apps/control-worker/src/cf_v2_rollout_budget.rs::thresholds_handle_both_sides_of_each_boundary`
- Verified-by: `test:apps/control-worker/src/cf_v2_rollout_budget.rs::bounded_two_gib_canary_plan_prices_every_meter_and_keeps_headroom`
- Verified-by: `manual:P2-02, P2-07 and P2-09 prove concurrent old/new admission (including marker and abandoned charges) preserves H, one eligible successor consumes/replenishes its slot at cap despite healthy unqualified and preempted residues, exact absence and fair target retirement (plus W2 incident_superseded release restoring capacity), zero-byte reuse and a 1 GiB replacement after superseded-copy absence.`

### req-b20011: Tuning is bounded and atomic

Tier-1 tuning uses the shared typed patch validator and D1 authority, not
host-local configuration as a second authority.

- Reject hard-sealed fields and out-of-bound values together; no partial apply.
- Enforce per-step and cooldown bounds plus applicable host-profile intersection.
- D1 mutation requires live freeze epoch, exact revision CAS and audit backing.
- Tuner credentials are distinct from privileged tokens; operator freeze and
  rollback have a separate emergency rate bucket from routine tuner writes.

Wave 1 collects observations without applying candidates. Wave 2 may
preview/apply/promote/rollback only allowed Tier-1 scalar changes for an
enrolled shadow dataset or exclusively shadow-dedicated sink, using
`v2_shadow_tuning_scopes` with exact active shadow activation/envelope,
revision, audit and live freeze CAS/LKG checks. Never manufacture a
`dataset_active_policies` row or write a legacy dataset-level
`tier1_tuning_scopes` row for a shadow. Require complete attributable
observations bound to release, policy, profile and baseline, finite cooldown
and the existing observation window and LKG/freeze/CAS rules. Missing,
stale or regressed evidence cannot promote; use rollback/freeze and retain
integrity lanes. No mutation of the global Crypto/data-plane profile,
legacy presets, hard-sealed policy, credential scope or retention authority.
The initial scoped ciphertext part and Google chunk geometry stays fixed;
only the approved dataset/dedicated-sink scalar envelope is tunable.

- Verified-by: `test:crates/carrack-backup-contract/src/ai_tuning/mod.rs::rejects_hard_sealed_and_out_of_bounds_together_all_or_nothing`
- Verified-by: `test:crates/carrack-backup-contract/src/ai_tuning/mod.rs::enforces_step_limit_cooldown_and_empty_host_intersection`
- Verified-by: `test:apps/control-worker/src/ai_tuning_routes.rs::migration_0122_triggers_enforce_live_clock_audit_backing_freeze_cas_and_indexed_diagnostics`
- Verified-by: `test:apps/control-worker/src/ai_tuning_routes.rs::tuner_secret_must_be_distinct_from_all_other_privileged_tokens`
- Verified-by: `test:apps/control-worker/src/ai_tuning_routes.rs::operator_rollback_and_freeze_share_emergency_rate_bucket_isolated_from_tuner_writes`
- Verified-by: `manual:P2-01 and P2-10 prove legacy dataset scope rejection, exact shadow envelope and dedicated-sink exclusivity, missing/zero/stale observations, hard-field rejection, independent freeze/rollback and V1 isolation.`

### req-b20012: Tuning recovery and frozen grants

Operator baseline reset remains available while frozen and preserves unrelated
operator settings. Live executor-profile preview/apply and rollback/promotion
return 501 until authoritative host-profile enrollment and consumers exist. Frozen grant tuning parameters are
signed and bounds-checked; tuning cannot change an already issued grant.

- Verified-by: `test:apps/control-worker/src/ai_tuning_routes.rs::r11_reset_baseline_while_frozen_with_promoted_nonempty_dataset_lkg_preserves_operator_settings`
- Verified-by: `test:apps/control-worker/src/ai_tuning_routes.rs::r7_executor_profile_rollback_and_promote_rejected_with_501`
- Verified-by: `test:crates/carrack-cf-data-plane/src/attempt_grant.rs::v2_frozen_tier1_tuning_fields_are_signed_and_bounds_checked`

### req-b20013: Reservations remain charged until covered

Raw transfer admission accounts for both body directions and retry reserve.
Frozen reservations count against remaining headroom; pool overage blocks
admission. Repair-reservation coverage requires an observation beyond the
last possible I/O time plus the settling floor.

- Verified-by: `test:apps/control-worker/src/catalog_raw_transfer_admission.rs::material_accounts_for_both_body_directions`
- Verified-by: `test:apps/control-worker/src/catalog_raw_transfer_admission.rs::frozen_reservations_and_pool_overage_block_raw_transfer_headroom`
- Verified-by: `test:apps/control-worker/src/catalog_raw_transfer_allowance_reconciler.rs::repair_reservation_coverage_requires_last_possible_io_plus_settling_floor`

### req-b20014: Test campaign plan is finite and non-executable

Sample campaigns reject production environment, unbounded execution and
mismatched acceptance. Compilation freezes one non-executable plan with a
digest bound to budget and planning time. Promotion requires the exact plan
digest, idempotent request identity and an expiry no later than the absolute
delete deadline; it is not generic production release authorization.

- Verified-by: `test:apps/control-worker/src/sample_campaign.rs::rejects_production_or_unbounded_and_mismatched_campaigns`
- Verified-by: `test:apps/control-worker/src/sample_campaign.rs::compiler_freezes_one_finite_non_executable_plan`
- Verified-by: `test:apps/control-worker/src/sample_campaign.rs::compiler_digest_changes_with_budget_or_planning_time`
- Verified-by: `test:apps/control-worker/src/sample_campaign_promotion.rs::promotion_request_is_digest_cost_and_time_bounded`

### req-b20015: B4 and B5 use attributable observations, not replicated stage bytes

Collect daily spend and weekly/monthly B4 rollups from authoritative
read-only billing/Analytics Engine observations and accepted receipts;
never read or persist credential values in evidence. Overall useful verified encoded bytes
count the first accepted final Google copy of each committed source-window
ordinal once; exclude stage/seal winners, marker bytes, repeated receipts
and replacement work. Record stage, marker, repair and abandoned/retried
volume and cost separately. The authoritative final-copy helper supplies
the default denominator for the exact committed scope/window, replacing
the raw winners sum while preserving the legacy wire. Never use a
caller-supplied byte override as shadow tuning or admission evidence.
Bind sample/window, release, policy/profile and
baseline digests; reconcile idempotently with indexed bounded retention and
all required meter availability. Unknown, stale, incomplete and zero-volume
samples cannot imply improvement. B5 evaluates cost/performance drift and
mandatory integrity alerts against the scoped baseline. Delayed observations
never grant transfer or deletion authority. Apply Tier-1 candidates only in
Wave 2 under `req-b20011`.

- Verified-by: `test:apps/control-worker/src/cf_cost_perf_observability.rs::b4_b5_rollup_calculations_drift_alerts_and_d1_persistence`
- Verified-by: `manual:P2-02 tests the authoritative denominator helper; P2-05 tests route wiring excludes stage/seal/marker/repair and repeated receipts; P2-10 rejects incomplete or caller-overridden observations.`
