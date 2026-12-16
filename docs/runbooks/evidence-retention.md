---
description: "Consult immutable synchronization evidence retention rules before archiving or compacting campaign reports."
---

# Raw synchronization evidence retention

> **Report evolution:** Existing campaign evidence remains immutable. The
> Cloudflare control plane composes source-observation, transfer,
> materialization, backup, retirement, and generation reports asynchronously so
> Hawk outages do not block collection or S3-to-R2 transfer. See
> [`../cloudflare-control-plane-design.md`](../cloudflare-control-plane-design.md).

## Purpose

Retain enough immutable evidence from the historical backfill and recurring
increments to reconstruct correctness, cost, throughput, failures, recovery,
and controller decisions after the implementation has been replaced. Raw event
streams stay in gitignored local state. Small reports and catalog commits refer
to them through a secret-safe content-addressed index.

An evidence index proves which exact files were retained. It does not prove that
their producer was correct; schema validation, replay, boundary diffs, and final
body verification remain separate gates.

## Task raw-retention backlog diagnosis

Use `carrack control task raw-retention` on Hawk. `queue_summary` includes
accepted materializations that have no retirement decision yet, grouped by
bucket and state. `awaiting_evaluation` does not imply deletion eligibility:
policy, safety delay, active claims, and holds still apply. The byte total is
the materialized logical size, not compressed R2 occupancy. Measure R2 storage
separately. The bounded `decisions` page contains existing unresolved decisions;
its length is not the total backlog.

## Evidence matrix

| Stage | Required retained evidence | Primary current location |
|---|---|---|
| Source observation | listing interval, page count, exact source identities, canonical manifest and roots, delta classification | `runs/inventory/` and the Git-backed snapshot catalog |
| Planning | finite time bounds, manifest digest, deterministic shard manifests, exact totals and ceilings | `runs/inventory/*/windows/` |
| Queue | immutable binding, referenced-input digests, one event per invocation, stdout/stderr, blocker and transition | `runs/queues/<queue>/` |
| Allowance | pool configuration, AWS metric ranges, reservations, releases, freezes, billing observations and hash chain | configured accounting run root |
| Deployment | preparation, staging, start, binary digest, unit digest, source-scope digest, per-job network baseline and lifecycle receipt | `runs/<window>/` excluding `private/` |
| Worker | per-object source identity, destination identity/action, sizes, MD5, SHA-256, attempted bytes, timestamps, retries and terminal error | window checkpoints, verified ledger, and future worker event stream |
| R2 reconciliation | complete LIST inventory, membership/set diff, independent body checks, fleet root and completion receipt | `runs/<window>/verification/` |
| Kyle/DO | discovered pool revision, shard health, selection, colo, attempt duration, response class, retry and control-window decision | materializer event stream |
| Hawk | full/range response receipts, partial cleanup, promotion, complete local path set, size and full SHA-256 rehash | materializer state outside the OpenZFS raw tree |
| Cost | logical/attempted/retry bytes, request counts, instance seconds, network metrics, R2 operations, delayed billed values and provenance | accounting events and campaign report |
| Infrastructure | reviewed OpenTofu configuration, apply receipt, instance identity, bundle, Region and final retain/retire receipt | non-secret run receipts and versioned `infra/opentofu/` source |

The OpenZFS raw hierarchy contains final raw bodies only. Evidence, partials,
manifests, events, indexes, credentials, and infrastructure state remain on the
Hawk system disk and are backed up independently.

## Secret boundary

Never index, copy, commit, or report:

- `private/`, `secrets/`, or `credentials/` subtrees;
- environment files, SSH keys, PEM files, source sessions, access details,
  signed URLs, authorization headers, or API tokens;
- OpenTofu state or plan files that may embed provider values;
- private approvals or their metadata.

`carrack-evidence-index` rejects those path classes, all symbolic links,
paths outside the declared root, unsupported file types, and files whose size or
modification timestamp changes while being hashed. Inputs must be completed
immutable files or directories; never index the active queue event directory or
an active materializer event stream.

## Seal one completed Lightsail window

Build the indexer and bind the index to the exact binary rather than an
uncommitted working-tree description:

```bash
nix develop -c cargo build --release -p carrack-transfer \
  --bin carrack-evidence-index
indexer=target/release/carrack-evidence-index
indexer_identity="sha256:$(sha256sum "$indexer" | awk '{print $1}')"
```

Then index only the completed non-secret receipts and event trees. For example:

```bash
window=runs/example-window-002
output=runs/evidence/example-window-002/index.json

"$indexer" create \
  --root "$PWD" \
  --input "$window/prepared.json" \
  --input "$window/staged.json" \
  --input "$window/deployed.json" \
  --input "$window/started-shard-0.json" \
  --input "$window/started-shard-1.json" \
  --input "$window/started-shard-2.json" \
  --input "$window/progress" \
  --input "$window/verification" \
  --indexer-identity "$indexer_identity" \
  --output "$output"

"$indexer" verify --root "$PWD" --index "$output"
```

The output records every relative path, file size, file SHA-256, aggregate byte
count, and a domain-separated `carrack-evidence-set/v1` root. New evidence
creates a new index; never edit an old index to absorb it.

## Final campaign seal

After the final window and Hawk materialization complete:

1. Stop only the campaign queue timer after it reports terminal completion; do
   not stop retained worker lifecycle or billing audits accidentally.
2. Wait for the controller, materializer, and delayed audit writers to close.
3. Verify every window index and create a separate queue/accounting/materializer
   index from their now-immutable roots.
4. Run the source-neutral S3/R2/Hawk auditor against one frozen observation.
5. Rebuild all performance and cost rollups from events without contacting the
   data endpoints.
6. Create a small final report containing schema identities, source and
   destination roots, evidence-index roots, code/binary identities, pricing
   observation, measured/estimated/unknown cost provenance, and acceptance
   state.
7. Commit only the small report and catalog observation. Keep high-volume
   evidence local and backed up; keep all secrets outside both.

R2 may be deleted only after the full Hawk tree, end-to-end auditor, evidence
indexes, and independent backup of the retained evidence all pass.

## Current gaps to close in the Rust migration

- Queue waiting outcomes and events carry a stable blocker code, observation
  time, optional deadline, and the exact missing evidence path. New waiting
  states must preserve that typed contract rather than relying on log prose.
- Network and billing audits currently embed some multi-line text. Replace them
  with checked numeric fields while retaining parsers for historical evidence.
- The Rust finite worker now keeps a mode-`0600`, fsync-backed
  `events.jsonl` beside its ledger. It records adjacent invocation attempts,
  hashed source identities, per-object start/completion, monotonic duration,
  conservative byte counters, and a stable bounded terminal error category.
  It never records credentials or raw source keys. Each ledger checkpoint also
  publishes the synchronized event stream to the exact sibling
  `events.jsonl` key, and the terminal event is published once more before the
  worker exits. The worker exposes this as the static `worker-events-v1`
  capability, which the immutable preparation receipt freezes. Hawk
  reconciliation requires, schema-validates, hashes, and retains every event
  sidecar only when that capability was declared; legacy finite windows explicitly
  declare no event capability. A completed Rust window index must include both
  shard sidecars; checkpoint publication alone does not seal the campaign
  evidence set.
- Shell staging and reconciliation logs do not uniformly include code revision,
  binary digest, configuration digest, monotonic duration, or exit category.
- Kyle pool health and request performance exist in materializer events but are
  not yet joined automatically into a campaign report.
- Cost reports do not yet join every R2 operation, Kyle Worker/Durable Object
  request, local disk write, and delayed provider bill. Unknown components must
  remain explicitly unknown rather than silently zero.
- Rolling historical full-body scrubs and their coverage ledger are designed but
  not yet scheduled.
- Completed R2 windows after window 0 are not yet continuously materialized and
  sealed on Hawk.

## Residual inventory

Capture a bounded inventory for each pool, retaining the exact page sequence,
object identities, sizes, checksums and inventory digest. Keep inventory and
execution results separate. Recheck controller eligibility, claims, holds and
matching object identity before any cleanup. Preserve per-object outcomes
and block on inconsistent or missing evidence.

## Explicit retry of a blocked raw task

Use `carrack control task raw-retention-retry TASK_ID --audit-reason REASON
--idempotency-key KEY` to request a fresh controller evaluation. This does not
reset or erase the previous blocker. The active policy generation, accepted
Hawk manifest, safety delay, task state, claims and holds are checked again.
Present objects additionally require matching R2 digest metadata; size alone
is insufficient. Successful admission resumes the existing bounded minute
retirement worker.

`--reconcile-all-absent` additionally permits a task whose **entire** frozen
body set is already absent. The accepted manifest and receipt evidence must
still validate. Mixed missing/present bodies and digest/size disagreements
remain blocked. The normal automatic admission policy is unchanged. This
explicit mode records the previous blocker and the all-absent observation,
then lets the standard absence checkpoints and receipt cleanup complete.
