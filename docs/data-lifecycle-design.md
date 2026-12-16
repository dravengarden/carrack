---
description: "Consult the raw-data lifecycle design before changing preservation, processing, materialization or retirement."
---

# Carrack raw data lifecycle

## Purpose

This document defines the path after a recorder or historical transfer places
an immutable body in R2: cataloging, Hawk materialization, redundant capture
handling, processing, cloud-drive backup, and safe R2 retirement.

> Raw acceptance is independent of decoding. Parser, schema, and derived-data
> failures can delay derived output but cannot invalidate accepted raw bytes.

R2 is a temporary availability and catalog-handoff buffer. D1 is the durable
catalog-version and lifecycle authority; it does not store per-object source
metadata. Hawk is an intermittently available materialization, processing, and
backup node.

R2 staging is a set of region-specific storage pools, not one global bucket.
Tokyo collectors initially prefer a dedicated APAC-hinted bucket and Virginia
workers a dedicated Eastern North America-hinted bucket. Location hints are
best effort; measured latency, throughput, and failure observations decide
placement and fallback. Artifact identity remains independent of the bucket.

## Identity and D1 lifecycle catalog

An `artifact` is an immutable logical raw object. Its identity pins source,
logical dataset path, acquisition kind, byte length, digest algorithm, and
full-body digest. An `artifact_copy` records one physical observation or
replica, including collector, capture session, time bounds, location, stored
encoding, length, checksum, and verification state.

Equal bytes may share an artifact while retaining multiple copy and capture
observations. Unequal bytes never become the same artifact merely because a
timestamp, instrument, or apparent event type matches.

D1 stores compact relational facts, never payloads or backup packs:

| Table | Purpose |
|---|---|
| `artifacts` | Immutable raw identities and dataset membership |
| `artifact_copies` | R2, Hawk, and backup replica facts |
| `capture_observations` | Collector provenance for raw records or ranges |
| `materializations` | Frozen Hawk jobs, attempts, and verification receipts |
| `processing_runs` | Versioned transforms, input roots, outputs, and failures |
| `event_observations` | Raw observations supporting a canonical event |
| `backup_sets` | Immutable Hawk snapshot and pack-manifest roots |
| `backup_replicas` | Remote receipts and verification state |
| `retention_holds` | Operator, incident, legal, and recovery holds |
| `retirement_decisions` | Explainable two-phase R2 deletion decisions |

Large memberships use canonical paged rows and content roots rather than JSON
blobs. Mutable projections must be rebuildable from reports and audit events.

## Lifecycle

```text
captured -> sealed_local -> staged_r2 -> hawk_scheduled -> hawk_verified
                                                               |
                              +--------------------------------+---> processing
                              |
                              +-> backup_pending -> backup_verified

hawk_verified + backup policy + delay + no hold
    -> delete_eligible -> delete_requested -> deletion_verified
```

These are projections, not one mutable enum. Processing may fail or be replayed
while backup and R2 retirement continue. After retirement D1 retains identity,
copy tombstones, lineage, reports, and audit facts.

## Hawk materialization

The control plane creates `r2.hawk.materialize` work from a frozen copy
membership root. Hawk downloads each body to a private partial path and:

1. verifies R2 identity, expected encoding, and compressed length;
2. streams download and decompression through fixed reusable buffers;
3. verifies the uncompressed digest and segment frame checksums;
4. fsyncs, atomically renames into the raw tree, and fsyncs the directory; and
5. reopens and independently rehashes the final path before issuing a receipt.

On restart Hawk adopts an existing final only after the same rehash. Large
historical objects may resume by verified immutable ranges; small recorder
segments restart from zero. A partial file is never dataset membership.

The Hawk agent keeps an fsync-backed SQLite inbox/outbox and resubmits results
idempotently after host or connection outages. Hawk can read staged R2 bodies
but cannot delete them.

## Redundancy and deduplication

Carrack preserves every accepted recorder stream as raw evidence. Segments from
different collectors are not expected to be byte-identical because receive
times, connection events, and rotation boundaries differ.

Deduplication runs in a provider-owned Hawk processor, never in the recorder or
relay. It prefers an upstream stable event identity. When none exists, a
versioned provider rule may derive a canonical key from decoded semantic fields
and the exact payload digest. Time proximity, instrument, sequence proximity,
or payload similarity alone is heuristic and cannot authorize deletion or
silent merging.

One canonical event can reference many `event_observations`, each retaining its
collector, connection, segment, frame offset, receive time, source time, and
payload digest. The same upstream identity with unequal payloads creates a
conflict instead of choosing a winner. Raw backup covers the complete accepted
raw set, not only deduplicated derived events.

## Processing and replay

A processing run pins its input membership root, provider processor revision,
configuration digest, schema identity, and output roots. Its states are
`pending`, `running`, `succeeded`, `failed`, `retrying`, or `quarantined`.

Derived output is immutable. A corrected processor creates a new run and new
generation. Decode errors, unknown variants, invariant violations, and
suspected gaps emit bounded logs, metrics, and alert candidates but never
reject a verified raw body.

## Backup and verification

Hawk creates an immutable ZFS snapshot and canonical backup-set manifest.
Source-neutral packs are consumed by separate adapters for Aliyun Drive,
Tianyi Cloud, China Mobile Cloud, or future destinations.

Aliyun is the current compiled and canary-proven adapter. China Mobile and
Tianyi are represented as fail-closed `requires_canary` driver descriptors;
official product access, live capability evidence, route evidence, and a clean
restore drill are required before activation. The common driver, connector,
pool, composition, and admission model is defined in
[`transfer-platform.md`](transfer-platform.md).

The provider-neutral contracts, Hawk execution boundary, Aliyun first adapter,
credential posture, verification levels, and phased retention activation are
defined in [`cloud-drive-backup-design.md`](cloud-drive-backup-design.md).

An upload response alone is not a verified backup. Each replica receipt pins:

- ZFS dataset, snapshot name, and GUID;
- artifact-membership and pack-manifest roots;
- pack identities, lengths, and full checksums;
- provider, account class, remote object IDs and paths; and
- remote metadata, required readback, and optional restore-test evidence.

Backup policy declares replica count, failure-domain diversity, verification
level, and receipt freshness. It is data rather than provider-specific core
logic. Periodic restore drills append evidence without rewriting old receipts.

## Safe R2 retirement

Processing success is deliberately **not** a retirement prerequisite. A staged
body may retire once its exact raw bytes verify on Hawk and the configured raw
backup policy is satisfied.

Only the Cloudflare Worker retention binding may delete production raw. For an
exact R2 generation it requires:

```text
staging verification committed
AND Hawk final-path verification committed
AND required backup replicas verified
AND no active retention hold
AND safety delay elapsed
AND no active materialization lease references the copy
```

The controller records all supporting receipts and the policy revision,
performs a pre-delete identity check, records `delete_requested`, deletes the
exact object, then independently confirms absence before recording
`deletion_verified`. Replacement, changed identity, ambiguous response, or R2
outage leaves the action retryable and cannot authorize deleting another body.

Retirement removes only staged bytes. D1 facts, Hawk raw data, backups,
processor lineage, and the deletion tombstone remain.

## Work placement and control surface

Lifecycle work remains capability-placed:

```text
r2.hawk.materialize       hawk.raw.verify
hawk.snapshot.create      hawk.process.raw
hawk.backup.publish       hawk.backup.verify
r2.retention.evaluate     r2.retention.delete
```

The web UI and Rust CLI expose the same evidence:

```text
carrackctl artifact get|copies|lineage
carrackctl materialization status|verify|retry
carrackctl processing status|failures|replay
carrackctl backup sets|replicas|verify|restore-test
carrackctl retention explain|hold|release|status
```

`retention explain` names every satisfied and unsatisfied predicate and its
receipt or hold. Manual approval cannot bypass missing integrity, Hawk, backup,
lease, or object-generation checks.

## Delivery order

1. Add artifact, copy, materialization, backup, hold, and retirement D1 schema.
2. Make relay acceptance create immutable R2 copy receipts.
3. Connect the existing Hawk materializer to frozen D1 membership and receipts.
4. Phase 2: add ZFS backup sets and one adapter with remote verification.
5. Phase 2: run retention evaluation in explain-only mode, then enable deletion behind
   policy and a safety delay.
6. Add provider processors, event observations, conflicts, and replay without
   changing recorder acceptance.
7. Add more backup adapters and scheduled restore drills.
