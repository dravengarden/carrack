---
description: Read before changing deployment plans, artifact pins or infrastructure environments.
---

# Independent releases and environments

### req-a20001: Exactly one deployment unit

A deployment plan names one independently deployable unit: control plane,
control web, agent, recorder, segment relay, telemetry, materializer,
processor, V2 backup runner, Crypto Worker or Byte Mover Worker. Its restart
list must equal that singleton. Non-recorder plans cannot include a recorder
restart.

- Verified-by: `test:apps/control-worker/src/deployment_boundary.rs::subsystem_deployment_cannot_restart_recorder`
- Verified-by: `manual:P2-11 verifies independent backup-runner and Worker release plans have no recorder restart or V1 restart.`

### req-a20002: Immutable plan identity

Release deployment v2 requires distinct lowercase SHA-256 current and desired
release identities. The compiled plan digest binds target, maturity and gap
bound; active recorder generations are canonicalized by identity.

- Verified-by: `test:apps/control-worker/src/deployment_boundary.rs::plan_digest_binds_maturity_target_and_gap_bound`
- Verified-by: `test:apps/control-worker/src/deployment_boundary.rs::plan_digest_canonicalizes_active_recorder_order`

### req-a20003: Exact executor and artifact binding

| Unit | Required plan binding |
| --- | --- |
| Agent | Exact nonzero executor generation; no artifact tuple |
| Telemetry | Exact generation, executable/configuration/service digests, telemetry pool |
| Segment relay | Exact generation, executable/configuration/service digests, shard |

Executable digest must equal the desired release digest where an artifact tuple
is required.

- Verified-by: `test:apps/control-worker/src/deployment_boundary.rs::agent_deployment_requires_one_exact_executor_generation`
- Verified-by: `test:apps/control-worker/src/deployment_boundary.rs::telemetry_deployment_requires_one_exact_executor_generation`
- Verified-by: `test:apps/control-worker/src/deployment_boundary.rs::segment_relay_install_has_its_own_exact_target_and_artifacts`

### req-a20004: Recorder deployment remains fail-closed

GA recorder deployment is rejected even with interruption fields. A pre-GA
replacement requires an exact active generation and current release match.

- Maximum gap: 90–86400 seconds.
- Explicit data-loss acceptance, required gap evidence and audit reason.
- Exact target, shard and executable/configuration/service/sysusers digests.

- Verified-by: `test:apps/control-worker/src/deployment_boundary.rs::ga_recorder_remains_frozen_even_with_pre_ga_interruption_fields`
- Verified-by: `test:apps/control-worker/src/deployment_boundary.rs::pre_ga_interruption_rejects_wrong_target_unbounded_gap_and_missing_evidence`
- Verified-by: `test:apps/control-worker/src/deployment_boundary.rs::pre_ga_production_recorder_interruption_is_exact_and_auditable`

### req-a20005: Initial recorder installation is not replacement

An initial pre-GA installation uses the SHA-256 of the empty body as absent
current release, targets a generation without an active recorder and specifies
a valid shard. It must not claim an interruption.

- Verified-by: `test:apps/control-worker/src/deployment_boundary.rs::initial_pre_ga_recorder_install_is_targeted_and_does_not_claim_a_gap`

### req-a20006: Environment-specific configuration

Public Worker templates use synthetic buckets and preserve the binding names
and cross-Worker relationships. Operators supply deployment identities,
concrete stacks and campaign policies outside the public distribution.
Production bootstrap and parity configuration are separately generated with
explicit D1 identity and environment tag; neither generator overwrites an
existing config. Generated files are private (mode 0600). Production bootstrap
disables container launch and catalog transfer planning.

- Verified-by: `check:ops-check`

### req-a20007: Infrastructure dependency pinning

OpenTofu stacks and standalone module checks retain their dependency lock files. Infrastructure validation
uses the Nix shell's absolute, existing, host-shared plugin cache outside the
worktree and rejects the dependency-lock bypass.

- Verified-by: `check:opentofu-cache-check`

### req-a20008: Shadow release and activation are independently gated

Deploy the V2 backup runner and finite Workers as independent pinned
release units with explicit executable/configuration/service identity; no
recorder restart or V1 schedule/owner change. Shadow admission, repair,
early retirement and tuning start disabled independently; exact D1 enrollment and
capability, not environment alone, authorize each operation. Wave 1 requires integrated local migration/native/Wasm/Worker
parity, an M0 default-off compile-safe module scaffold, preserved V1 and
historical canary contracts, legacy authority reuse rejection, gap-free
abandon/re-reserve, exact two-dataset continuation, all-window protection,
verified marker and dual-custody anchor, Zero-D1 recovery and target drills,
earlier-loss exclusion at cap, protected successor margin, live ordinary
preemption, two-enrollment pressure flush, scrub and proven retirement.
Verify populated upgrades and paged baseline exclusion with more than
40,000 accepted pairs in SQLite and 5,000 in local Workerd.
Production begins only with separately approved
one-window raw enrollment; qualify it before continuing or adding a second.
Wave 2 early retirement requires accepted successor and precommit repair,
including earlier loss at cap during a frozen/failed batch, preempted
ordinary reservation, successor-slot recovery, a 1 GiB replacement and
stale-revision fencing;
scoped tuning requires complete attributable baseline and rollback tests.
Default-off activation is separate from release approval.

For incompatible rollback, stop discretionary admission, reconcile exact
outstanding tasks/grants/marker and retirement intents, disarm and reconcile
external fences with empty enabled scopes, no pending transitions, lock-free
at least 120 s and no unresolved irreversible delete-started rows. Otherwise
continue forward recovery. Do not rewind D1 across authority/keyring history
or turn rollback into V1 cutover. A private deployment wrapper must pass a
locked build, local migration and route parity against the integrated release.

- Verified-by: `test:apps/control-worker/src/deployment_boundary.rs::subsystem_deployment_cannot_restart_recorder`
- Verified-by: `check:verify-compact`
- Verified-by: `manual:P2-11 records both wave acceptance and disarm/recovery fixtures plus the private wrapper locked build and isolated parity; activation requires separate approval.`
