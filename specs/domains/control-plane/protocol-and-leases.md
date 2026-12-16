---
description: Read before changing executor command delivery, task authority, lease or result transitions.
---

# Control protocol and leases

### req-b10001: Single command authority

D1 owns authoritative executor command order, task leases and results.
The per-agent Durable Object is a connection and notification router;
command pages and acceptance use HTTPS. Delivery may repeat; the executor
cannot infer accepted progress from socket liveness.

- Verified-by: `test:apps/control-worker/src/executor_commands.rs::page_root_binds_order_cursor_and_payload`
- Verified-by: `test:apps/carrack-agent/src/command_inbox.rs::resume_progress_comes_only_from_durable_transitions`

### req-b10002: Generation-bound durable replay

The local inbox persists a validated command page and its cursor atomically
before sending acceptance.

- Reject a different executor generation or a gap in command sequence.
- Expire local commands without blocking subsequent sequences.
- Derive resume acceptance and completion watermarks from durable transitions.
- Persist results in the outbox before delivery, including rejected commands.

- Verified-by: `test:apps/carrack-agent/src/command_inbox.rs::page_is_atomically_persisted_before_acceptance`
- Verified-by: `test:apps/carrack-agent/src/command_inbox.rs::generation_conflict_and_sequence_gap_fail_closed`
- Verified-by: `test:apps/carrack-agent/src/command_inbox.rs::expired_commands_do_not_block_later_sequences`
- Verified-by: `test:apps/carrack-agent/src/command_inbox.rs::rejected_result_is_durable_before_delivery`

### req-b10003: Immutable acceptance identity

Command-page identity binds order, cursor and payload. Command acceptance
identity is stable and bound to its evidence, not to the transient connection.

- Verified-by: `test:apps/control-worker/src/executor_commands.rs::page_root_binds_order_cursor_and_payload`
- Verified-by: `test:apps/control-worker/src/executor_commands.rs::acceptance_identity_is_stable_and_evidence_bound`

### req-b10004: Lease eligibility and exclusive deadlines

Lease acquisition fails closed unless all durable prerequisites hold:

- Task is pending or waiting for retry; not-before reached; deadline not reached.
- Exact selected placement is unexpired and matches executor and generation.
- Executor is ready with fresh capability observation.
- Required allowance reservation is active and pool open.
- Typed execution authority and dependencies are satisfied.

Blockers are returned in stable protocol order. Missing placement expiry is
treated as expired.

- Verified-by: `test:apps/control-worker/src/task_lease.rs::accepts_only_complete_eligibility`
- Verified-by: `test:apps/control-worker/src/task_lease.rs::blocker_order_matches_the_wire_contract`
- Verified-by: `test:apps/control-worker/src/task_lease.rs::deadlines_are_exclusive_and_missing_placement_expires`

### req-b10005: Lease mutation rechecks live evidence

Acquisition and renewal SQL enforce live time, current capability and
credential freshness. A missing join fact cannot become authorization;
an explicitly allowance-free placement needs no Lightsail allowance row.

- Verified-by: `test:apps/control-worker/src/task_lease_repository.rs::missing_join_facts_fail_closed_in_protocol_order`
- Verified-by: `test:apps/control-worker/src/task_lease_repository.rs::explicit_no_allowance_placement_does_not_require_lightsail_rows`
- Verified-by: `test:apps/control-worker/src/task_lease_repository.rs::acquire_and_renew_sql_enforce_live_clock_capabilities_and_fresh_credentials`

### req-b10006: Fence results at acceptance

A report binds task, executor, attempt and payload, without incorporating the
bearer in its digest. A genuine fenced attempt may leave compact audit
evidence but cannot advance the live task or create materialization
obligations. Backup repair results cannot create those obligations either.

- Verified-by: `test:apps/control-worker/src/task_result_repository.rs::report_digest_binds_task_executor_and_payload_without_bearer`
- Verified-by: `test:apps/control-worker/src/task_result_repository.rs::repair_result_cannot_create_materialization_obligations_and_fenced_only_never_mutates_live_attempt`

### req-b10007: Preset revision and schedule authority

Automation accepts typed bounded presets, with exact predecessor activation.
Each scheduled run identity binds revision, schedule and due slot. Advance
one interval at a time rather than silently skipping backlog; arithmetic
overflow fails closed.

- Verified-by: `test:apps/control-worker/src/preset.rs::rejects_duplicate_identifiers_and_short_intervals`
- Verified-by: `test:apps/control-worker/src/preset.rs::serde_rejects_unknown_fields_and_programs`
- Verified-by: `test:apps/control-worker/src/preset.rs::activation_requires_an_exact_valid_predecessor`
- Verified-by: `test:apps/control-worker/src/scheduler.rs::advances_one_interval_without_skipping_backlog`
- Verified-by: `test:apps/control-worker/src/scheduler.rs::identity_pins_revision_schedule_and_due_slot`
- Verified-by: `test:apps/control-worker/src/scheduler.rs::arithmetic_overflow_fails_closed`

### req-b10008: Finite execution membership

Control-plane relay-task compilation freezes the selected delta members,
budget and stable task identity. Noncanonical membership, mismatched totals
or arithmetic overflow cannot produce a task.

Shadow preparation, signing, staging and repair reconstruction bind exact
Control-selected source window, generation, reservation, plan, current
attempt-set revision and typed finite
limits. Reuse generic task/placement/lease mechanics with additive immutable
V2 side specs; never rebuild `task_specs`. Default and filtered legacy task
claims exclude `v2.stage` and new shadow-only kinds; existing peer repair
retains its separate behavior. A dedicated signed V2 discovery/lease
lane exposes only selected work, and exact lease-bound results plus
independent publication evidence advance the task.

- Verified-by: `test:apps/control-worker/src/task_compiler.rs::freezes_members_and_derives_stable_identity`
- Verified-by: `test:apps/control-worker/src/task_compiler.rs::rejects_membership_and_budget_disagreement`
- Verified-by: `test:apps/control-worker/src/task_compiler.rs::rejects_noncanonical_members_and_overflow`
- Verified-by: `test:apps/control-worker/src/cf_v2_phase1_stage_results.rs::staging_result_requires_closed_ordered_exact_safe_receipt_and_digest`
- Verified-by: `manual:P2-08 proves explicit selected-work discovery, lease renewal/fencing, result replay and legacy claim isolation.`

### req-b10009: Shadow orchestration is finite and Control-owned

A bounded Control reconciler drives per-enrollment fair work selection,
intake, placement, leases, grant issuance, independent verification,
commit/abandon, marker publication, anchor export, drill and scrub.
Control rechecks the [registered Hyperliquid source](../backup/shadow-dual-run.md)
at preview, intake and ordinary reservation, even after enrollment.
Persist stable scoped operation ID, canonical request digest and exact
intent before every external side effect; identical replay returns the
recorded disposition, changed replay conflicts. Reconcile unknown responses
and expired attempts before retrying. A dedicated signed selected-work lane
serves only assigned finite preparation, signing and staging work. The
materialization host never self-schedules, authorizes a transfer, accepts
output, holds general operator/sink-admin authority or deletes source raw
bytes. Workers receive bounded grants and return evidence; Control carries
metadata, not dataset bodies. Preserve the default/filtered claim exclusion
of V2 stage and shadow-only kinds, existing peer repair, V1 precedence, existing pressure/freshness/free-space gates and legacy
operator canary diagnostics. A held archive must not starve unrelated
bounded work. After V1 and mandatory reconciliation/retirement/integrity
lanes, select eligible successor repairs ahead of ordinary continuation;
skip held repairs fairly. Fence missing-source reservations for abandonment
and release eligible abandoned/superseded capacity without requiring
commit.

Opening a confirmed-loss incident atomically sets the affected archive's
ordinary integrity hold and fences new ordinary attempts, grants and commit,
including any in-flight N+1 reservation or frozen drill batch; late results
are reconciliation evidence only. Incident
opening and ordinary commit contend on the same live-authority CAS; a
commit that won before the hold remains immutable. For a live ordinary
reservation, drain and reconcile every lease, grant and attempt, then
CAS to terminal `abandoned` with `reason = 'repair_preemption'` and
exact incident/audit binding under req-b40025. Release its member claims
for later re-planning, not consumption by the repair. Dispatch its
abandoned-winner retirement; all bytes remain charged until exact absence.
In Wave 2 immediately admit the first eligible successor against the
unchanged committed head, with the same next sequence/new reservation ID
and protected slot under req-b20010. Do not wait for ordinary re-planning
or physical cleanup if reserved headroom fits; otherwise keep repair
priority while draining eligible copies. Wave 1 holds the incident for
Wave 2 but frees eligible capacity. Do not re-admit ordinary work until
the loss/drill hold clears.

Wave 2 repair task kinds have distinct immutable side specs,
revision-scoped leases/grants/results and no legacy claim path. Use a
rotating due/enrollment cursor and bounded tick budget;
a selected task remains lease- and deadline-bound, not a permanent grant.

- Verified-by: `test:apps/carrack/src/v2_canary.rs::each_object_is_published_before_any_seal_copy_or_next_slow_upload`
- Verified-by: `test:apps/carrack/src/v2_canary.rs::resume_reuses_accepted_winners_and_restages_only_failed_objects`
- Verified-by: `test:apps/control-worker/src/task_placement_repository.rs::v2_staging_load_does_not_change_v1_placement`
- Verified-by: `manual:P2-03/P2-08/P2-09 race confirmed loss against live ordinary work/commit during a frozen batch; prove stage/lease/acknowledgement boundary interruption recovery, drain/reconciliation, audited repair_preemption, claim release and abandoned cleanup, immediate same-next-sequence successor with no ordinary race, legacy claim rejection of repair kinds, replay, V1 priority and unrelated enrollment fairness.`
