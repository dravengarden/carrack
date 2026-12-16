---
description: "Read the deletion authority and evidence requirements before considering removal of any staged or local data."
---

# Carrack deletion policy

## Principle

Deletion is a control-plane decision over a named copy generation. It is never
an executor convenience, an upload side effect, or an inference from age alone.
Every destructive action is idempotent, independently confirmed, auditable,
and subordinate to active holds.

Deleting a Lightsail instance, an R2 body, a Hawk file, a backup pack, derived
output, telemetry, and D1 metadata are different operations with different
evidence gates. No generic cascading delete spans these classes.

## Authority

| Data class | Decision authority | Executor permission |
|---|---|---|
| Collector raw spool | Control policy embedded in signed recorder spec | Recorder may retire only a specifically accepted segment |
| R2 staged raw | Cloudflare retention controller | Collectors and Hawk have no delete credential |
| Hawk raw | Explicit control-plane policy plus Hawk execution | Hawk cannot decide eligibility itself |
| Cloud-drive raw backup | Explicit control-plane backup policy | Adapter deletes only a named immutable pack generation |
| Derived data | Versioned generation policy | Processor may create, never silently replace or prune |
| Telemetry and logs | Bounded lossy telemetry policy | Agent may evict oldest sealed batches under its configured ceiling |
| D1 control metadata | Versioned Cloudflare cleanup policy | Agents cannot delete control rows |
| Ephemeral paid compute instance | Fleet controller | Instance self-delete credential is exact-instance and deadline scoped |
| Persistent paid compute instance | Fleet controller | No local delete timer; deletion requires an approved retirement plan |

Codex on Hawk may submit an operator intent with a reason. It does not acquire a
different deletion authority and cannot bypass the relevant gate.

## Global preconditions

Every destructive workflow requires:

- an exact resource identity and generation, never a prefix or mutable alias;
- a policy revision and explainable eligibility decision;
- no applicable dataset, task, incident, billing, legal, or operator hold;
- no active lease that can still reference the copy;
- all prerequisite reports committed rather than provisional;
- a safety delay measured from the last prerequisite acceptance;
- an idempotency key and durable `delete_requested` record; and
- an independent post-delete observation before `deletion_verified`.

An ambiguous response remains retryable. It is not success. A changed ETag,
version, size, digest, path mapping, executor generation, or policy blocks the
operation rather than retargeting it.

## Collector raw spool

The recorder seals immutable segments and never deletes an open segment. A
sealed raw segment becomes locally retireable only after the control plane has
accepted independent R2 body verification for the exact uncompressed and stored
digests. An HTTP upload success or `reported` artifact copy is insufficient.

Production raw capture must not evict unverified raw to satisfy a disk ceiling.
If R2 remains unavailable and the protected spool approaches its hard reserve,
the recorder raises escalating alerts and eventually fails closed according to
the signed policy; it does not silently create an unknown gap. Pre-GA test
collectors may use an explicitly lossy policy, recorded as such.

After R2 verification, the recorder may retain a short local recovery grace
window. Capacity pressure may shorten only this already-verified grace set,
oldest first. The deletion event retains segment identity and accepted receipt.

## R2 staged raw

R2 is temporary availability staging. An exact copy is eligible only when:

```text
R2 body verification committed
AND exact Hawk final path and full-body digest verified
AND raw backup policy satisfied by remotely verified replicas
AND no active materialization or backup lease references the copy
AND no hold applies
AND safety delay elapsed
```

Processor success is not required. Schema failures must not increase R2 cost
after raw bytes are safe on Hawk and backup.

The Worker checks object generation immediately before deletion, writes
`delete_requested`, invokes its exclusive binding, then confirms absence in a
later invocation. Catalog identity, copy tombstone, checksums, receipts,
lineage, and the deletion decision remain.

The first implementation is intentionally explain-only. It persists the R2
generation, accepted Hawk receipt, backup policy and replicas, explicit copy
leases, holds, and immutable retirement evaluations, but exposes no R2 delete
binding. Enabling deletion is a separate production gate after evaluator replay
tests and restore drills.

## Hawk raw and cloud-drive backup

Hawk raw is a materialized working copy, not permanent recovery authority. A
capacity policy may propose deletion only for an exact immutable generation
whose D1 recovery head and required cloud-drive replicas have passed a
clean-machine complete-generation restore. The drill must begin without Hawk
state or the source ZFS snapshot and must reproduce the exact namespace root,
member count, and logical bytes. A selective sample is insufficient. Deletion
still requires a separate operator-visible exact-path plan before execution.

Cloud-drive raw backup packs are likewise permanent by default. Repacking does
not authorize deletion of old packs until the replacement manifest verifies,
required providers confirm remote reads, a restore test passes, the overlap
delay expires, and no hold or restore references the old pack.

At least one verified Hawk or independently restorable raw copy must remain
outside the destination being deleted. A destination can never prove its own
sole surviving backup.

## Derived generations

Derived output is more disposable than raw but is still immutable. Superseded
generations may be pruned only if their exact raw input set remains available,
the processor revision and configuration are reproducible, no consumer pin or
hold references the generation, and its manifest and lineage are retained.
Deletion does not rewrite the current-generation pointer retroactively.

## Telemetry and logs

Telemetry is explicitly lossy and has separate buckets, credentials, quotas,
and retention. Agents upload sealed batches at a limited rate and delete a
local batch after R2 acceptance. During a long R2 outage they enforce their
configured disk ceiling by deleting the oldest telemetry batches and emitting
a durable gap counter. Telemetry pressure must never consume the raw spool
reserve or recorder CPU, memory, disk I/O, or network budget.

R2 telemetry lifecycle rules may age out uploaded batches after Hawk import and
a short diagnostic window. Hawk-imported metrics may be downsampled; logs may
expire by severity and age. Neither is accepted as raw-data correctness proof.

## D1 metadata

Permanent decision evidence includes:

- executor tombstones;
- terminal tasks, frozen member roots, and attempt identities;
- placement plans and their input digests;
- transfer estimates and allowance reservations;
- accepted materialization and backup receipts;
- R2 retirement decisions and tombstones;
- audit events, holds, report roots, and rollup roots.

The normalized D1 VFS JSON used by the Files UI is high-volume, rebuildable
projection data rather than recovery membership. Migration 0094 retains 30
full-readback-verified browse projections per stable archive, while migration
0095 stores immutable recovery generations and a monotonic archive head outside
that projection-retirement path. An older
projection may be deleted only after an immutable receipt binds its exact VFS
roots and row counts and proves the required newer unretired generations. Cron
deletes bounded artifact and empty evidence-page batches and can resume after
any statement. It never deletes the recovery generation or archive head,
logical or replica roots, remote-object authority, or cloud-resident namespace
artifacts, so projection compaction cannot change complete restore results.

Other high-volume detail may be rolled up and then deleted only when the owning task
or billing period is final, the summary is content-rooted and independently
backed up, no foreign reference remains, no hold matches, and the policy is
explicitly enabled. Replay nonces and abandoned connection state may use a
shorter safety window.

Idempotency rows remain until each endpoint proves late replay from its durable
resource identity. A TTL by itself is not sufficient. Cleanup runs are bounded,
resumable, and produce their own audit record. All destructive cleanup policies
start disabled.

## Paid instance retirement

Instance deletion is not data deletion. The fleet controller first drains new
leases, waits for the current finite task or deadline, reconciles the durable
outbox, freezes final metrics and allowance observations, records the executor
tombstone, and only then issues exact-instance deletion. Forced deadline
retirement records incomplete evidence and leaves affected tasks retryable.

The executor row and historical foreign keys survive instance destruction.

## Initial production defaults

- Unverified collector raw: never automatically delete.
- Verified collector raw: grace-retain, then permit exact segment retirement.
- R2 staged raw: delete only through the full Hawk plus backup gate.
- Hawk raw: no automatic deletion.
- Cloud-drive raw backup: no automatic deletion.
- Derived generations: explain-only pruning.
- Telemetry/logs: bounded lossy retention enabled independently of raw.
- D1 destructive cleanup: disabled until each record-class proof and restore
  test is accepted.
- Executor compute: delete after drain and final evidence capture; retain its
  permanent tombstone.
