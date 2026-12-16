# Carrack control operations

## Common CLI shape

The CLI contract is being implemented under `carrack control`. Never emulate a
missing subcommand with direct SQL or an untyped remote command.

```text
carrack control status
carrack control storage resolve <source-region>
carrack control automation-preset active
carrack control automation-preset runs [--limit 50]
carrack control automation-preset get <preset-id> <revision>
carrack control automation-preset publish <preset-id> \
  --file <publish.json> --idempotency-key <stable-key>
carrack control automation-preset activate <preset-id> <revision> \
  --file <activation.json> --idempotency-key <stable-key>
carrack control intent list [--state planned] [--kind executor.drain] \
  [--limit 50]
carrack control intent submit --file <intent.json> \
  --idempotency-key <stable-key>
carrack control intent get <intent-id>
carrack control intent promote-sample-campaign <intent-id> \
  --file <promotion.json> --idempotency-key <stable-key>
carrack control intent apply-executor-drain <intent-id> \
  --file <apply.json> --idempotency-key <stable-key>
carrack control intent apply-catalog-bootstrap <intent-id> \
  --file <apply.json> --idempotency-key <stable-key>
carrack control intent apply-catalog-policy-update <intent-id> \
  --file <apply.json> --idempotency-key <stable-key>
carrack control intent release <intent-id>
carrack control intent approve-release <intent-id> \
  --file <approval.json> --idempotency-key <stable-key>
carrack control intent claim-release <intent-id> \
  --file <claim.json> --idempotency-key <stable-key>
carrack control intent execute-release-lightsail \
  --dispatch <claim-response.json> --agent-binary <carrack-agent> \
  --bootstrap-config <bootstrap.json> [--ssh-private-key <plan-bound-key>] \
  --aws-profile <observation-profile> \
  --result-output <new-mode-0600-json>
carrack control intent execute-telemetry-release-lightsail \
  --dispatch <claim-response.json> --telemetry-binary <telemetry-spool-agent> \
  --telemetry-config <telemetry.toml> --service-unit <telemetry.service> \
  --bootstrap-config <bootstrap.json> [--ssh-private-key <plan-bound-key>] \
  --access-key-id-file <root-only-file> \
  --secret-access-key-file <root-only-file> \
  --aws-profile <observation-profile> \
  --result-output <new-mode-0600-json>
carrack control intent release-result <intent-id> \
  --file <result.json> --idempotency-key <stable-key>
carrack control executor list
carrack control executor-pool reconciliation-plans [--limit 50]
carrack control executor-pool reconciliation-plan <reconciliation-plan-id>
carrack control executor identities
carrack control executor health
carrack control executor register-managed --file <registration.json> \
  --idempotency-key <stable-key>
carrack control executor commands <executor-id> --generation <n> \
  [--after <sequence>] [--state failed|rejected|running] [--limit 50]
carrack control executor retirement-readiness <executor-id> --generation <n>
carrack control executor plan-retirement <executor-id> --generation <n> \
  --ttl-seconds 3600 --reason <text> --idempotency-key <key>
carrack control executor retirement-plan <retirement-plan-id>
carrack control executor approve-retirement <retirement-plan-id> \
  --file <approval.json> --idempotency-key <key>
carrack control executor claim-retirement <retirement-plan-id> \
  --file <claim.json> --idempotency-key <key>
carrack control executor retirement-result <retirement-plan-id> \
  --file <result.json> --idempotency-key <key>
carrack control executor execute-retirement-lightsail \
  --dispatch <claim-response.json> --aws-profile <profile> \
  --result-output <new-mode-0600-json>
carrack control executor reconcile-retirement-lightsail \
  --dispatch <claim-response.json> --aws-profile <observation-profile> \
  --result-output <new-mode-0600-json>
carrack control executor reconcile-retirement-inventory <retirement-plan-id> \
  --file <inventory.json> --idempotency-key <key>
carrack control executor observe-retirement-inventory <retirement-plan-id> \
  --file <inventory.json> --idempotency-key <key>
carrack control executor plan-retirement-recovery <retirement-plan-id> \
  --file <recovery.json> --idempotency-key <key>
carrack control executor retirement-recovery-plan <recovery-plan-id>
carrack control executor approve-retirement-recovery <recovery-plan-id> \
  --file <approval.json> --idempotency-key <key>
carrack control executor claim-retirement-recovery <recovery-plan-id> \
  --file <claim.json> --idempotency-key <key>
carrack control executor retirement-recovery-result <recovery-plan-id> \
  --file <result.json> --idempotency-key <key>
carrack control executor retry-retirement-recovery-lightsail \
  --dispatch <claim-response.json> --aws-profile <mutation-profile> \
  --result-output <new-mode-0600-json>
carrack control executor reobserve-retirement-recovery-lightsail \
  --dispatch <claim-response.json> --aws-profile <observation-profile> \
  --inventory-output <new-mode-0600-json> \
  --result-output <new-mode-0600-json>
carrack control executor run-retirement-retry-lightsail <recovery-plan-id> \
  --mutation-aws-profile <mutation-profile> \
  --state-directory <private-state-directory> \
  --idempotency-prefix <stable-prefix>
carrack control executor run-retirement-reobserve-lightsail <recovery-plan-id> \
  --observation-aws-profile <observation-profile> \
  --state-directory <private-state-directory> \
  --idempotency-prefix <stable-prefix>
carrack control executor enrollment request --file <request.json> \
  --secret-output <new-mode-0600-file> \
  --bootstrap-output <new-mode-0600-json> \
  --capabilities-digest-hex <sha256> --idempotency-key <key>
carrack control executor enrollment status <enrollment-id>
carrack control executor enrollment await-ready <enrollment-id>
carrack control executor enrollment revoke <enrollment-id> --reason <text>
carrack control executor revoke <executor-id> --generation <n> \
  --reason <text> --idempotency-key <key>
carrack control executor plan --file <spec.json>
carrack control executor apply <plan-id> --approval <approval-id>
carrack control executor-provider-operation get <plan-id>
carrack control executor-provider-operation approve <plan-id> \
  --file <approval.json> --idempotency-key <key>
carrack control executor-provider-operation claim <plan-id> \
  --file <claim.json> --idempotency-key <key>

For an `ephemeral` operation, pass the self-delete binary, credential or issuer
arguments shown below. For a `persistent` operation, omit them; the adapter
rejects installing a delete timer on retained capacity.

carrack control executor-provider-operation bootstrap-lightsail \
  --dispatch <claim-response.json> --agent-binary <carrack-agent> \
  --bootstrap-config <bootstrap.json> --bootstrap-secret <secret> \
  --self-delete-binary <carrack-lightsail-self-delete-rust> \
  --self-delete-credential <root-only-json> \
  --aws-profile <profile> --result-output <new-result.json>
carrack control executor-provider-operation provision-lightsail \
  --dispatch <claim-response.json> --agent-binary <carrack-agent> \
  --bootstrap-config <bootstrap.json> --bootstrap-secret <secret> \
  --self-delete-binary <carrack-lightsail-self-delete-rust> \
  --ssh-private-key <root-only-plan-bound-private-key> \
  --aws-profile <paid-operation-profile> \
  --self-delete-issuer-profile <long-term-iam-user-profile> \
  --result-output <new-result.json>
carrack control executor-provider-operation result <plan-id> \
  --file <result.json> --idempotency-key <key>
carrack control executor-provider-operation compile-sample-task <scpo-plan-id>
carrack control lifecycle-renewal plan \
  --file <renewal.json> --idempotency-key <key>
carrack control lifecycle-renewal list \
  --due-before-ms <unix-ms> --limit 50
carrack control lifecycle-renewal approve <plan-id> \
  --file <approval.json> --idempotency-key <key>
carrack control lifecycle-renewal claim <plan-id> \
  --file <claim.json> --idempotency-key <key>
carrack control lifecycle-renewal renew-lightsail \
  --dispatch <claim-response.json> \
  --self-delete-binary <carrack-lightsail-self-delete-rust> \
  --aws-profile <observation-profile> \
  --self-delete-issuer-profile <long-term-iam-user-profile> \
  --result-output <new-result.json>
carrack control lifecycle-renewal reconcile-lightsail \
  --dispatch <claim-response.json> \
  --aws-profile <observation-profile> \
  --result-output <recovered-result.json>
carrack control lifecycle-renewal result <plan-id> \
  --file <result.json> --idempotency-key <key>
carrack control alerts list --state open --limit 50
carrack control alerts activity --limit 30
carrack control alerts diagnose-retirement-recovery <alert-id>
carrack control alerts acknowledge <alert-id> \
  --reason <text> --idempotency-key <key>
carrack control alerts policy-get
carrack control alerts health-policy-get
carrack control alerts health-policy-set \
  --file <policy-update.json> --idempotency-key <key>
carrack control alerts policy-set \
  --file <policy-update.json> --idempotency-key <key>
carrack control lightsail-allowance list
carrack control lightsail-allowance configure \
  --file <monthly-pool.json> --idempotency-key <stable-key>
carrack control lightsail-allowance observe \
  --file <cumulative-observation.json> --idempotency-key <stable-key>
carrack control lightsail-allowance observe-aws <allowance-pool-id> \
  --aws-profile <read-only-profile> [--if-current]
carrack control executor-provider register \
  --file <registration.json> --idempotency-key <stable-key>
carrack control telemetry watermark --file <watermark.json>
carrack control task get <task-id>
carrack control task list
carrack control task materializations
carrack control task raw-retention
carrack control task compile-relay <delta-set-id> \
  --file <budget-and-audit.json> --idempotency-key <key>
carrack control artifact get <artifact-id>
carrack control catalog stage <catalog-id> --file <version-report.json>
carrack control catalog commit <catalog-id> --file <commit.json>
carrack control retention explain <copy-id>
carrack control retention legacy-r2-submit \
  --file <retirement.json> --idempotency-key <key>
carrack control retention legacy-r2-get <retirement-id>
carrack control retention legacy-r2-step <retirement-id>
carrack control retention legacy-r2-reconcile-empty <retirement-id>
carrack-agent run-materializer --control-endpoint <url> \
  --executor-id <hawk-id> --executor-generation <n> \
  --private-key-file <mode-0600-key> \
  --materializer-binary <carrack-segment-materialize> \
  --r2-endpoint <endpoint> --output-root <raw-root> \
  --state-root <private-state-root>
carrack-catalog-sync --control-endpoint <url> \
  --executor-id <hawk-id> --executor-generation <n> \
  --private-key-file <mode-0600-key> --catalog-id <catalog-id> \
  --r2-endpoint <endpoint> --database <catalog.sqlite> \
  --artifact-directory <private-transient-directory>
carrack-agent run-command-inbox --control-endpoint <url> \
  --executor-id <id> --executor-generation <n> \
  --private-key-file <mode-0600-key> \
  --database <private-command-state.sqlite> \
  --role <enrolled-role> \
  --capabilities-digest-hex <sha256> \
  --spool-directory <bounded-spool> \
  --spool-limit-bytes <bytes>
```

Lightsail allowance configuration is one immutable
`(account, Region, bundle group, UTC month)` pool. Hawk must submit cumulative,
complete observations with NetworkIn, NetworkOut, earned allowance, safe
allowance, overage, source payload digest, and bounded producer revision.
The v2 pool fixes the per-instance monthly transfer allowance, maximum
contributing instance count, safety basis points, and aggregate ceiling before
work admission. `observe-aws` validates the AWS account, reads only matching
live Lightsail instances, excludes the newest two five-minute CloudWatch
buckets, de-duplicates metric timestamps, prorates allowance by exact UTC-month
instance-seconds, and submits a content-addressed observation. Do not delete a
contributing instance before its final monthly observation: Lightsail no longer
exposes that instance's metrics, so the live-inventory adapter will fail closed
rather than invent complete cumulative facts.
For Hawk automation use the
`carrack.nixosModules.hawk-lightsail-allowance-observer` module and its
standalone `carrack-lightsail-allowance-observer` Rust package. The timer loads
the bearer through a systemd credential, runs with low CPU and IO weights, and
passes `--if-current`; a future or expired pool therefore exits successfully
before invoking AWS. The current phase-one bearer remains an operator token and
must stay root-readable. Do not describe this as least privilege: replace it
with the enrolled Hawk signed observation endpoint before GA.
Counters and coverage cannot regress. These calls append facts only: they
cannot select an executor, reserve bytes, unblock a task, or authorize spend.
Cloudflare Cron independently admits an exact raw-transfer task only when the
latest observation is fresh and the pool still covers its complete network
ceiling plus the configured safety reserve. Inspect the resulting reservation
and task state with `lightsail-allowance list` and `task get`; never infer
admission from a successful observation response.

The inbox executes only compiled command kinds. `executor.observe` is the
first implemented handler; it persists the exact result in a local SQLite
outbox before signed delivery and safely replays it after interruption. Its
capability digest must match the control-plane executor record; agent
observations never mutate scheduling capability authority. WebSocket resume
hints come from persisted acceptance and result acknowledgements, while HTTPS
sequence replay remains authoritative.

The command lifecycle is `accepted -> running -> succeeded|failed|rejected`.
Unknown handlers and payload schemas must produce a durable `rejected` result,
not stop the inbox. Bounded local handler failures must produce `failed`
without including filesystem paths, credentials, or unbounded error text.
Inspect command progress through `executor commands`; its bounded projection
contains identities, state, timing, outcome, result schema, and stable error
code, but never command payloads, result bodies, or their content digests.

Generation revocation must leave D1 identity and key state revoked and close
the matching live WebSocket. A DO close failure is an incomplete operator
mutation, not evidence that revocation did not persist; verify both D1 and a
reconnect rejection before closure.

A local Hawk materializer enters the executor registry through
`intent_kind=executor.register_hawk`. The strict payload freezes its executor
identity, home failure domain, capability-set digest, and exact agent release.
Submission creates only a deterministic plan. Apply it with
`intent apply-hawk-registration`, then use the returned facts to request the
ordinary one-time enrollment grant. This path never provisions Hawk, never
writes D1 directly, and never gives the resulting identity R2 deletion
authority.

A source catalog enters production through `intent_kind=catalog.bootstrap`.
Its strict plan binds the source identity, complete S3 LIST semantics, exact
scope digest, D1 catalog generation, and one already planned regional staging
pool. Apply it with `intent apply-catalog-bootstrap`. The atomic apply activates
only that matching pool and creates the source, dataset, and catalog; it does
not run a scan. A separately published automation preset supplies the reviewed
scanner digest and bounded cadence.

Change an active source catalog's listing or authentication policy through
`intent_kind=catalog.policy_update`. The strict payload binds the catalog,
current policy generation, old and new source-scope digests, and complete
replacement sync policy. Applying the frozen plan performs a compare-and-swap
on the dataset policy plus catalog generation and scope digest, and refuses to
proceed while an unfinished scan exists. Never repair requester-pays or
signed-listing configuration with direct D1 writes.

A disposable real-source acceptance campaign is submitted as an intent with
`intent_kind=test.sample_campaign` and `intent_schema=1`. Its strict payload
pins the test environment, source and Region, smallest suitable Lightsail
shape, release digests, representative selection-manifest digest, finite byte
and runtime budgets, acceptance evidence, maximum lifetime, and maximum cost.
Submission deterministically records a frozen non-executable plan and digest in
the intent decision; it does not create an instance. A separate explicit
promotion must preserve that digest and pass through the ordinary
provider-operation approval, claim, provisioning, enrollment, finite task,
verification, and exact-resource retirement contracts.

The promotion document contains the exact `plan_digest_hex`, a bounded
`ttl_seconds`, and an `audit_reason`. Promotion creates only an immutable
`planned` sample-campaign provider operation. Its expiry is capped by the
campaign's absolute deletion deadline, and its cost ceiling and Lightsail
operation bytes are copied from the frozen campaign decision. Promotion does
not approve, claim, provision, enroll, or execute anything.
The returned `scpo_...` identifier uses the normal
`executor-provider-operation get`, `approve`, and `claim` CLI commands. Hawk's
Lightsail adapter accepts both persistent-pool `epo_...` and disposable-sample
`scpo_...` plan identities, but revalidates the same exact operation digest,
shape, artifact, expiry, and dispatch lease before any provider call.
The normal `executor-provider-operation result` command also accepts
`scpo_...`. Success requires the reserved executor generation to be ready and
exact self-delete lifecycle evidence; it activates the resource and lifecycle.
Failure records the terminal dispatch and retires/revokes the unused
reservations. An expired or ambiguous dispatch is never silently replayed.
After success, `compile-sample-task` deterministically creates the frozen finite
task and exact placement only when the executor is ready and its enrolled work
kind covers schema one. It never substitutes another executor or invents a
capability. The ordinary signed task lease gates still require a fresh
observation, matching generation, placement digest, and unexpired deadline.

An independent subsystem release is submitted as
`intent_kind=release.deploy`. The strict
`carrack-release-deployment/v2` payload names exactly one deployment unit,
current and desired digests, environment, and availability stage; its restart
set must contain only that unit. The control plane deterministically compiles a
content-addressed v2 plan before execution authority exists. A pre-GA test or
production recorder deployment must bind one active executor generation, a
maximum interruption no greater than 24 hours, explicit data-loss acceptance,
mandatory retained gap evidence, and a bounded reason. GA recorder deployments
are rejected while the redundant overlap-and-handoff protocol is
unimplemented. Control-plane, UI, relay, telemetry, Hawk, and processor
deployments reject interruption declarations and must leave active recorder
generations untouched. Agent deployments require a separate exact target
executor identity and generation; the claim fails unless that generation is
still ready or draining and its signing key remains active. A draining target
is allowed only for agent maintenance needed to finish safe retirement; it
remains ineligible for new task placement.

Release approval binds the exact compiled plan digest, named external approval,
operator identity, audit reason, and expiry. A claim grants only `hawk` one
short lease capped by both approval expiry and the planned maximum gap. It
returns the frozen plan and never contains credentials. A successful result
must report the desired release digest, ordered stop/start times, the exact
ceil-rounded gap duration, and a retained evidence SHA-256; the gap must remain
within the frozen maximum. A failed result retains a bounded stable error code
and evidence summary. Both outcomes are terminal and idempotent. Never retry a
failed deployment under the old dispatch; submit a new release intent.

Before replacing an executor binary, inspect the merged systemd unit and
resolve the exact `ExecStart` executable path. Verify the current digest at
that path against the frozen plan, install the desired digest atomically at the
same path, restart only the planned unit set, and verify both the post-start
digest and a fresh process-owned readiness event. Never infer the runtime
artifact from a conventional `/usr/local/bin` path, a similarly named copy, or
a successful file transfer. If earlier release evidence inspected the wrong
path, retain it and submit a new corrective release whose current digest is the
actually executed artifact.

If a command is not yet implemented, report that boundary and work in the
repository to add the typed API/CLI contract. Do not bypass it.

Executor commands are authoritative only in D1. The signed command-page route
must return an adjacent sequence and a valid deterministic page root. An agent
must commit the exact envelope and payload digest to its SQLite inbox before
calling the signed `:accept` route. Acceptance may be replayed after a lost
response, but a gap, generation mismatch, payload conflict, or changed
acceptance must stop execution. WebSocket delivery is only a wake-up hint for
this HTTPS recovery loop.
The hibernatable per-executor Durable Object accepts only a generation-bound
signed WebSocket upgrade and sends coalescible sequence hints. Treat `hello`
and `commands_available` as wake-ups only; always fetch and validate the
adjacent HTTPS command page before changing local execution state.
The supervised command inbox reconnects this socket with bounded backoff and
retains periodic HTTPS polling. A socket error is not a command failure; inspect
the subsequent signed page synchronization before diagnosing executor health.

Retirement readiness is a read-only drain-to-revoke gate. It requires the exact
generation to remain draining, no live task lease, no unfinished command, and a
fresh final draining observation, no older than five minutes, with empty
telemetry spool and receipt outbox. A ready result permits only the separately
audited identity-revocation step; it never authorizes provider deletion or R2
retirement.
Normal `executor revoke` uses drained mode and re-evaluates the gate atomically
before applying the revocation. Use `--emergency` only for urgent credential
isolation; it permanently records an emergency tombstone and quarantines live
work rather than claiming a clean retirement.
`plan-retirement` is the next non-destructive boundary. It freezes the exact
revoked generation, revocation tombstone, provider, and provider resource
identity into an immutable digest. It grants no AWS authority, performs no
deletion, and cannot mark a resource retired without later deletion and
independent inventory receipts.
Approval binds the exact operation digest, external approval reference, audit
reason, and bounded expiry. Claim creates one short Hawk lease and returns only
the frozen target identity; neither transition contains AWS credentials or
constitutes deletion evidence.
A deletion result must match the dispatch, operation digest, and exact provider
resource identity. It advances only to `deleted` (or `failed`); the response
explicitly keeps `inventory_reconciled=false`, and the provider resource is not
marked retired until a later complete inventory proves absence.
The Hawk Lightsail adapter decodes the strict claim response, requires a live
lease claimed by `hawk`, derives account, Region, and instance name from the
frozen resource identity, and verifies the observed ARN before calling
`delete-instance`. It writes a private result file for the separate
`retirement-result` transition; it never reports inventory reconciliation.
The separate Lightsail inventory adapter is read-only and may run after the
mutation lease expires. It checks the exact instance plus attached disks,
instance snapshots, static addresses, and add-ons, and writes a private
inventory file. The control plane accepts only a fresh complete-absence
inventory whose operation digest and resource identity match the frozen plan.
That receipt marks the provider resource retired, removes draining pool
membership, and tombstones the revoked executor. If a successful deletion
result was lost, the same complete independent inventory may recover the
ambiguous dispatch as `already_absent`; an expired result alone is never
accepted.
Submit every read-only result through `observe-retirement-inventory` first,
including observations that contain residual resources. This stores immutable
evidence but never advances authority. Submit the same complete-absence file
through `reconcile-retirement-inventory` only when the observation is complete.
Cron opens retirement alerts for failed deletion, an expired ambiguous
dispatch, overdue independent inventory, or observed residual resources. These
alerts resolve when the plan reconciles; they never retry deletion or grant
provider authority.
Recovery planning is a separate non-executable boundary. A
`reobserve_inventory` plan freezes the exact retirement plan and optional
observation for another read-only check. A `retry_delete` plan is accepted only
for a failed deletion or an expired ambiguous dispatch and only when a fresh
independent observation proves the exact instance still exists. A deleted plan,
absence evidence, stale evidence, or mismatched identity fails closed. Recovery
planning grants no AWS authority; retry approval, dispatch, execution, and
result reporting are separate transitions. Only `retry_delete` accepts an
external approval. A read-only `reobserve_inventory` can be claimed directly
by Hawk; attempting to approve it fails closed. Every claim returns the frozen
target and a short lease without provider credentials. A reobservation result
must reference a matching immutable inventory observation created after the
recovery plan. A delete-retry result is stored separately from the original
retirement result and never overwrites failure evidence. Successful deletion
advances the parent only to `deleted`; independent complete-absence inventory
is still required before reconciliation and resource retirement.
The Hawk Lightsail recovery adapters consume only the exact recovery claim
response. `retry-retirement-recovery-lightsail` requires the live
`retry_delete` lease, reobserves and validates the exact instance ARN, then
performs at most that one deletion. `reobserve-retirement-recovery-lightsail`
accepts only `reobserve_inventory`, performs no mutation, and writes both the
ordinary immutable inventory observation and a recovery result that references
its deterministic observation ID. Submit the inventory through
`observe-retirement-inventory` before submitting the recovery result. Both
adapters reject embedded provider credentials and create rather than overwrite
private result files.
The `run-retirement-*-lightsail` commands are resumable Hawk orchestrators over
the same typed transitions. They claim through the control API, persist the
exact dispatch and one atomic execution bundle in a mode-0700 state directory,
then replay stable observation and result submissions. The reobserve workflow
always submits the ordinary inventory observation before its recovery result.
A retry after interruption reuses persisted evidence; if interruption occurred
after provider deletion but before the execution bundle was durable, the exact
adapter reobserves absence and reports `already_absent`. Use a distinct stable
idempotency prefix and state directory per recovery plan. The orchestrator does
not approve recovery, choose an action, renew an expired lease, or reconcile
complete absence. Resume remains bounded by the original live dispatch lease
and inventory freshness window; after either expires, preserve the local
evidence and create a new control-plane recovery decision rather than extending
authority locally.
Cloudflare Cron converts bounded pages of expired planned, approved, or
dispatched recovery authority to immutable `expired` state. A dispatched
attempt also closes its claim as `expired`; it never changes the parent
retirement outcome. The latest expired attempt raises
`executor_retirement_recovery_expired` with the required next action. A new
recovery decision is allowed only after the prior active attempt has reached a
terminal state, and its creation resolves the superseded-attempt alert on the
next sweep.

Lifecycle monitor policy updates contain `warning_before_ms`,
`critical_before_ms`, `expected_revision`, and `audit_reason`. Read the current
policy first. The critical window must be at least five minutes and strictly
shorter than the warning window; the warning window is capped at seven days.
Updates use revision compare-and-swap and bind the winning idempotency key into
the policy row, idempotency record, and audit event.

The Access-protected GUI may acknowledge an active alert or submit the same
revisioned policy update. Acknowledgement means an identified operator has seen
the condition; it does not resolve, suppress, or authorize remediation. The
lifecycle sweep preserves that state while the exact deduplicated condition
remains active and resolves it when the condition clears.
The GUI presents the durable alert resource kind, generation, policy revision,
and observation interval. Friendly labels are presentation only; severity and
state remain Worker-owned facts.

Access admission alone grants read-only inspection. Browser mutation also
requires the exact JWT subject in the configured operator allowlist. Treat a
missing or malformed allowlist as an intentional fail-closed state; do not
bypass it with the Hawk bearer in browser storage.

After a GUI mutation, confirm the refreshed HTTPS snapshot and its recent
activity entry. The activity projection is supporting evidence, not a
substitute for the durable D1 audit event or the resulting policy/alert state.
Hawk uses `alerts list --state active` to confirm current state and `alerts
activity` to confirm the bounded audit projection.
For `executor_retirement_recovery_expired`, use
`alerts diagnose-retirement-recovery`. It reads the exact alert, immutable
expired recovery plan, and parent retirement plan, then emits a safe read-only
reobservation request template. Diagnosis grants no provider authority and
never selects delete retry; that path still requires fresh presence evidence,
a new recovery digest, and separate external approval.
The GUI refreshes its HTTPS snapshot every minute and when the tab becomes
visible. A refresh error leaves the last successful snapshot on screen and must
not be interpreted as a new executor failure.

External alert delivery is optional and generic. D1 triggers freeze immutable
opened, reopened, severity-changed, and resolved events in an outbox. The
Worker sends at most eight due events per Cron tick to the configured HTTPS
sink with a stable idempotency key. Failed delivery never changes alert state
or blocks collectors; inspect dead letters before changing sink configuration.

Catalog runner callbacks stage recovery artifacts but do not advance source
authority. Commit only a reviewed safe candidate through the typed catalog
commit API, pinning its generation, adjacent sequence, state root, and audit
reason. A stale head or quarantined deletion transition must fail closed; never
work around it with direct D1 updates.

On Hawk, use `carrack-catalog-replica bootstrap` only for a complete committed
snapshot and `apply` only for the exact adjacent committed delta. Both commands
verify compressed SHA-256 and the complete result root. A failure preserves the
previous accepted SQLite state; inspect it with `state` and retry the same
control-plane plan instead of editing catalog rows manually.

Fetch catalog recovery through the typed consumer `:sync-plan` route. Use the
exact ordered artifacts it returns; do not construct R2 keys or skip a delta.
These routes are executor-signed, not operator-bearer routes, and the signed
executor identity must exactly match the catalog consumer ID.
Submit `:accept` only after the CLI reports the same generation, sequence,
object count, and state root and the SQLite file has been durably synchronized.
An acceptance is progress evidence only and never authorizes staged-data
retirement.
The supervised Hawk daemon emits `catalog_sync_recovered_acceptance` when a
crash occurred after the durable SQLite commit but before D1 receipt. This is a
safe receipt replay, not a second data transition. A generation change must be
represented by a snapshot plan; never force an old-generation delta locally.

Executor-health alerts derive only from the latest signed observation in D1:
observation age, spool usage, receipt outbox age, and explicit degraded state.
Inspect the versioned defaults with `alerts health-policy-get`. These signals
indicate telemetry transport or executor-health risk; they do not prove a
market-data gap. The GUI health evidence table is the bounded latest-observation
projection, not telemetry history; use the direct-to-R2 metrics and logs for
historical diagnosis.
The GUI telemetry-delivery projection aggregates metadata receipts by regional
pool and signal and compares them with the accepted Hawk watermark. D1 and the
browser never receive OTLP bodies or R2 object keys. Pending batch counts mean
Hawk has not yet acknowledged import; they do not prove loss or authorize R2
cleanup.

Health-policy updates contain all six thresholds, `expected_revision`, and
`audit_reason`. Read the current policy first; updates use revision
compare-and-swap and the same idempotency/audit contract as lifecycle policy.
The Access-protected GUI exposes that same complete policy and mutation
contract. It must never describe these risk indicators as proof of source-data
loss.

## Enrollment acceptance

Confirm all of the following:

- exact approved provider resource and executor generation;
- short expiry and unused grant before delivery;
- bootstrap secret absent from argv, user-data, logs, D1 plaintext, and reports;
- expected agent release digest and role match;
- generated device key is active only for the expected generation;
- grant is consumed once;
- provider inventory independently matches the planned instance;
- clock, disk, cgroup, network, telemetry, and local-spool preflight passes;
- signed HTTPS succeeds before task eligibility;
- WebSocket reconnect does not create or change durable work.

The GUI fleet inventory is a bounded projection of durable executor identity,
generation, provider, failure domain, status, and registered work kinds. It
includes inactive tombstones; only the separate ready/draining health
projection represents currently eligible health evidence.
The GUI identity projection is keyed by exact executor generation and shows the
latest enrollment state, generation-key state, revocation tombstone, and
connection observations. It omits connect paths, bootstrap material, public
keys, and credential digests. WebSocket presence remains observation only and
cannot activate an identity.
The executor-pool projection presents versioned desired count, minimum failure
domains, normalized provider preference, and observed membership counts.
Shortfall display is evidence for reconciliation, never browser authority to
resize or provision.
The GUI infrastructure-operation projection combines immutable executor
provider plans and lifecycle renewal plans while retaining their distinct
operation class. It shows frozen cost estimate, approval ceiling, plan expiry,
and dispatch lease evidence. An expired dispatched lease is uncertain and does
not authorize replay; the browser cannot claim or execute a provider operation.

## Revocation acceptance

Confirm the persisted control-plane validation and operation first, then verify:

- executor desired state is revoked or retiring;
- active and unused enrollment grants are revoked;
- the exact generation key cannot authenticate;
- its Durable Object socket is closed or rejected on its next signed action;
- no new lease can be issued;
- existing leases are quarantined or reconciled by control-plane policy;
- scoped source/R2 credentials expire or are revoked;
- final telemetry, allowance observations, and tombstone are retained;
- provider deletion targets the exact resource identity only.

## Executor provisioning

Use a typed provider-neutral plan containing provider, account, Region, resource
shape, image, IP requirements, lifetime, release digest, role, disk/network
limits, allowance or quota pool, and maximum cost. Codex chooses and submits the
desired plan through the CLI. The control plane validates, freezes, and records
it; the selected provider adapter performs the infrastructure API call from the
executor that owns the required authenticated session. For AWS Lightsail today,
that executor is Hawk. Deliver bootstrap material over
the approved SSH/stdin mechanism into a root-only file and remove it after
successful consumption. Never place secrets in cloud-init or instance tags.

A compiled provider operation is not executable while it is merely `planned`.
Approval binds its exact digest, an opaque external approval reference, and a
cost ceiling at least as large as the frozen estimate. Hawk then claims one
bounded dispatch lease. For provision and replacement, claim atomically
reserves the deterministic executor ID, generation, pool membership, and exact
provider resource identity before any provider mutation. The adapter reports
only a bounded non-secret result summary; it never uploads provider or SSH
credentials.

`bootstrap-lightsail` accepts only a claimed `adopt` operation and does not
create an instance. The immutable plan binds a fresh read-only AWS observation
of the exact instance name and ARN. The adapter independently checks the AWS
caller account and exact existing instance shape and ARN, obtains temporary SSH
access details from Lightsail, verifies every returned host key against its
AWS-provided SHA-256 fingerprint, and uses strict known-host checking. Its
remote command allowlist can only create the temporary bootstrap directory,
install the approved agent/config from stdin, invoke `carrack-agent bootstrap`,
and remove those temporary files.

`provision-lightsail` is the paid mutation path and rejects `adopt`
dispatches. It requires the same claimed,
approved, cost-bounded operation, proves the deterministic instance name is
absent, verifies that a root-only Hawk private key matches the exact Lightsail
key-pair name and provider-reported fingerprint frozen in the operation, then
creates exactly one dual-stack instance with that key pair and without user
data or a static IP. It observes its provider ARN and mints a temporary session whose inline
policy permits only `lightsail:DeleteInstance` on that ARN. The issuer profile
is separate because STS federation tokens require long-term IAM-user
credentials. The adapter installs and activates the local guard before the
agent. SSH verifies provider-reported host keys and uses only the plan-bound
private key; provisioning does not depend on Lightsail's temporary user
certificate. Any ambiguous create response, lease expiry, observation, STS, SSH,
guard, or bootstrap failure triggers deletion of the exact deterministic
instance name and waits until `NotFoundException`; failure to verify rollback
is returned as a high-severity error and must never be reported as success.

Agent and telemetry releases are independent from provisioning and from each
other. A ready executor is not telemetry-complete until its exact generation
has a succeeded telemetry release and both signal watermarks advance. For an
instance created with an imported Lightsail key pair, pass the same root-only
private key to release execution. The adapter verifies it against the live
instance key-pair name and provider fingerprint before SSH; omitting it selects
Lightsail temporary-certificate access and must not be retried indefinitely.

Lifecycle renewal is a separate paid operation, not a task lease or provider
provision replay. Initial provider success atomically records the actual
Lightsail ARN, active slot, rolling deadline, credential expiry, absolute
deadline, and revision. A renewal plan is derived from that state and freezes
the previous revision/slot/deadline, requested later deadline, absolute cap,
and incremental cost ceiling. Claim rechecks that the executor is ready and
the lifecycle row still exactly matches.

Hawk independently observes the instance ARN, mints a new exact-resource
credential, verifies the remote active-slot marker, installs and starts the new
timer, verifies it active, atomically moves the marker, and only then disables
the old timer. Result acceptance advances D1 with a compare-and-swap on the
previous revision. Failure leaves the old deadline authoritative. A crash after
the new timer is active but before the old timer is disabled can cause early
retirement, but cannot remove the cost ceiling.

An expired dispatch lease is `uncertain`, not permission to retry the mutation.
Use `reconcile-lightsail` with the original dispatch. It performs read-only AWS
and SSH observations, requires the exact instance ARN, expected deterministic
slot, root-only non-secret slot metadata, and active timer, then writes a normal
result file for the existing idempotent `result` endpoint. Missing or conflicting
evidence remains uncertain and requires operator investigation.

## Task and data checks

- The GUI operator-intent projection shows bounded audited request identity,
  kind, schema, state, submitter, and reason without payload or decision JSON.
  Operator intents are not versioned presets or schedule cursors and must not
  be inferred as recurring work.
- Preset publication is immutable and revisioned. Activation requires the exact
  active predecessor and initializes durable cursors for enabled schedules.
  The Worker advances each due slot by one exact interval into a deterministic
  preset-pinned planned run, with a bounded backlog per Cron tick. It never
  skips directly to wall-clock time. `executor.reconcile` freezes at most 32
  active pool targets and creates deterministic reconciliation proposals with
  resumable output links. It does not apply membership or invoke a provider.
  An executable `catalog.scan` requires typed catalog generation, scanner
  release, deadline, listing, artifact, and network bounds. Legacy unconfigured
  schema-one schedules remain replayable but block without inferring work. The
  typed form compiles one immutable scan task with a Region-near storage pool
  but does not select or start a Container.
`retention.evaluate` remains inert until Phase 2 backup evidence exists.
`telemetry.reconcile` is active: each scheduled run persists one bounded
aggregate of active pools, imported receipts, and pending receipts without
advancing Hawk watermarks or deleting telemetry objects.
- An expired raw-transfer task that never leased may receive one deterministic
  successor. If that successor leased and failed, Cron permits exactly one
  final successor only after its allowance reservation is no longer active and
  a later successful `agent` release is bound to the same executor generation.
  Sequence two is terminal: another failure requires a new catalog plan rather
  than an automatic retry loop.
- On an enrolled executor, `carrack-agent lease-task` performs the signed lease
  request and atomically creates a root-only handoff document. The lease token
  is never printed; stdout contains only task ID, attempt, expiry, and the local
  handoff path. Existing handoff files are never overwritten. A separate typed
  runner must consume the document before execution; obtaining a lease alone
  does not start a recorder.
- A Hyperliquid finite realtime runner must pass both the canonical
  provider-owned selection manifest embedded in the task and its expected
  digest to the recorder. It must verify the recorder executable and embedded
  recorder-spec digest, pass the frozen rotation, maximum runtime, and
  forced-reconnect settings, renew the lease every two minutes, and stop on
  renewal, deadline, or spool-ceiling failure. The recorder verifies exact
  market/feed/stratum membership against the observed catalog before
  connecting, seals and exits at the finite boundary, but continues to
  preserve received WebSocket application bytes without parsing their schema.
  Its root-only completion evidence and the runner result remain local until a
  relay has uploaded every accepted segment and produced the receipt digest
  required by the signed generic `:result` endpoint. Recorder completion alone
  must never be submitted as `succeeded`; never bypass the relay or write D1
  directly. The terminal endpoint binds the active attempt, generation, bearer,
  deadline, outcome, receipt, and bounded secret-free report. Success advances
  only to `output_uploaded`; later verification and acceptance remain
  control-plane decisions. The finite runner retains the root-only lease
  handoff through the recorder-to-relay boundary, resumes idempotent relay
  receipts after interruption, and deletes the handoff only after the terminal
  result is accepted.
- A successful finite relay seals one immutable, content-addressed
  `carrack-segment-upload-set/v1` manifest and submits its exact bucket, key,
  byte count, and SHA-256 in the bounded task result. Hawk materialization must
  consume this exact set through `carrack-segment-materialize`; it must never
  infer task membership by listing an R2 prefix. A resumed run may adopt a
  final local segment only after full size and SHA-256 verification. The local
  materialization receipt is submitted with `carrack-agent
  report-materialization` using Hawk's generation-bound private key. A matching
  retry is idempotent. Control acceptance advances only to `verified`; the
  receipt is not authority to retire staging objects.
- Hawk claims materialization through the signed
  `/executors/{hawk}/materializations:claim` endpoint. D1 returns the oldest
  eligible upload set under one exclusive, expiring bearer. The daemon persists
  that bearer mode `0600` before invoking the materializer and resumes it after
  interruption. Report acceptance requires the same unexpired claim. A claim
  expiry permits re-assignment but does not discard verified local bytes.
- The GUI catalog projection shows dataset policy, committed catalog head, and
  latest persisted discovery/delta state. It does not list per-object metadata,
  recompute state roots, commit a catalog version, or create a transfer task.
- The GUI task queue is a bounded read-only projection of D1 task authority.
  It may display placement and lease facts but must not derive placement,
  dispatch work, or treat WebSocket presence as task state.
  Aggregate state counts cover the full table; displayed rows remain bounded.
  Deadline and lease labels use the Worker snapshot time, not browser time.
- The GUI storage-pool projection shows regional routing preferences and
  aggregate artifact-copy, verification, byte, and deletion-receipt evidence.
  It does not expose object keys or credentials. A pending or verified deletion
  count is evidence only; retirement remains a control-plane decision and this
  projection must never call R2 deletion APIs.
- The GUI allowance projection shows persisted Lightsail pool limits, safety
  reserve, active reservations, and the latest network or billing observation.
  Partial, missing, or stale observations remain visibly incomplete. Browser
  presentation cannot reserve allowance, unfreeze a pool, or authorize
  placement.
- The GUI retirement projection shows persisted staging verification, accepted
  Hawk materialization, independent backup/readback counts, active copy leases,
  and the latest saved control-plane decision. Missing policy or decision is
  `unevaluated`, never implicit eligibility. The browser does not rerun the
  retirement evaluator or submit deletion.
- A lease requires selected placement, exact executor generation, fresh
  capabilities, active allowance reservation, open pool, satisfied dependencies,
  and unexpired task/plan deadlines.
- A transfer is not complete until exact object membership and bytes are
  verified and its receipt is accepted by the control plane.
- R2 raw staging retirement additionally requires Hawk acceptance, required
  independent backups/readback, no leases/holds, fresh generation observation,
  and safety delay. Explain-only means do not delete.

A pre-control-plane legacy R2 bucket may be retired only through the separately
bound `carrack-legacy-r2-retirement/v1` contract. The request freezes the exact
bucket, complete preflight object and byte totals, latest allowed upload time,
preflight inventory digest, and accepted Hawk member-set digest. Cloudflare
Cron must first list the complete bucket and reject any key outside the frozen
`sources/` and `_control/` namespaces, any object newer than the cutoff, or any
total mismatch. Only then may it delete bounded pages through the exact legacy
binding. The transition is resumable and must reach the frozen deleted object
and byte totals before recording `empty`. Removing the now-empty bucket is a
separate provider-inventory cleanup; it must never be inferred from a partial
delete count.

## Incident handling

Inspect durable HTTPS/D1 state first, then WebSocket presence, executor local
state, metrics, logs, provider inventory, allowance observations, and R2/Hawk
receipts. WebSocket loss alone is not task loss. Control-plane loss must not stop
already accepted collectors. R2 loss should trigger bounded local spooling and
an alert without unbounded disk or recovery bandwidth.
