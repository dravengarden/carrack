---
description: "Consult this superseded Git-backed catalog design only when interpreting historical bootstrap snapshots."
---

# Source snapshot catalog

> Historical bootstrap design. The production control plane supersedes this
> Git-backed catalog with the D1 version chain and bounded R2 snapshot/delta
> protocol in [Source catalog snapshot and delta design](catalog-sync-design.md).
> Existing Git history remains immutable evidence; new production catalog
> versions must not be committed through this workflow.

The recurring raw synchronization controller uses a separate Git repository,
`carrack-catalog`, as its small, reviewable record of source observations
and accepted end-to-end results. Raw bodies, credentials, request traces,
OpenTofu state, and large worker ledgers never enter that repository.

## Why Git is the catalog

A Hydromancer inventory observed on 2026-07-17 contained 131,596 objects. Its
raw observation JSONL was 35,107,904 bytes. Removing observation-only fields
and serializing canonical records produced 30,238,852 bytes. Two observations
with identical source contents produced the same canonical SHA-256, and a
two-commit test repository occupied 3,916,904 bytes after `git gc`. Git's text
delta compression was slightly smaller than independently compressing the
manifest with gzip and, unlike pre-compressed blobs, retains useful diffs.

The catalog therefore stores the current canonical manifest as text. A repeat
listing with no content change adds only an observation descriptor. Git history
retains earlier manifests without requiring a custom delta chain.

## Repository layout

```text
datasets/
  <dataset>/
    objects.jsonl
    state.json
observations/
  <dataset>/<YYYY>/<MM>/<timestamp>-<observation-id>.json
reports/
  <campaign-id>/
    discovery.json
    s3-to-r2.json
    r2-to-hawk.json
    completion.json
schemas/
README.md
```

`objects.jsonl` is a complete canonical snapshot sorted by bucket and key. It
contains bucket, exact key, size, normalized ETag, last-modified, and version ID
when available. It deliberately excludes observation time. The same bucket and
key may appear only once in one snapshot.

`state.json` has separate `latest_observation` and `committed_observation`
pointers. The former may advance after a complete listing. The latter advances
only after S3-to-R2 verification, R2-to-hawk materialization, exact local-tree
verification, cost gates, and delayed billing requirements all pass. Pointers
are caches: Git history and immutable observation files can rebuild them.

## Roots and transition rules

Every observation records three independent digests and their canonical
encoding schemas:

- `manifest_schema=carrack-source-manifest/v1` and
  `canonical_manifest_sha256` identify the exact canonical JSONL committed to
  Git;
- `object_set_schema=carrack-source-object-set/v1` and
  `object_set_sha256` cover bucket, key, unsigned 64-bit size, normalized ETag,
  and version ID;
- `metadata_schema=carrack-source-metadata-set/v1` and
  `metadata_sha256` additionally cover last-modified.

Both set roots are domain-separated, key-sorted binary encodings. Strings use
unsigned 64-bit big-endian length prefixes, and size uses an unsigned 64-bit
big-endian integer. The observation descriptor is
`carrack-source-observation/v2`. Digests are never compared without their
schema identity.

This distinguishes a transfer-relevant change from a metadata-only change.
Snapshot comparison produces one of:

- `identical`: no manifest change;
- `metadata_only`: no transfer identity changed;
- `append_only`: only new keys appeared and the exact added JSONL may be
  dispatched;
- `non_append`: a key disappeared or its transfer identity changed. Automatic
  dispatch stops and requires a source-specific decision. Existing raw files
  are never overwritten or deleted.

The derived delta is a scheduling cache, not authoritative history. It is
always reproducible from two complete Git snapshots. Long chains of deltas are
not required for restore.

## Durability and ownership

The catalog is a distinct repository because it has a different lifecycle from
Carrack code. A private remote supplies the second copy and reviewable
history. Application-level SHA-256 remains authoritative even though Git also
checks its own object graph.

The OpenZFS hierarchy documented in [Local raw data layout](local-raw-layout.md)
is reserved for final raw bodies. Catalog working data, worker ledgers, event
logs, and OpenTofu state live on the hawk system disk.
Large local run evidence stays under Carrack's ignored runtime state;
only its digest and final structured report enter the catalog.

The catalog must never contain credentials, signed requests, private cloud
approvals, public IP access details, or raw provider payloads.

## Request-cost decision

Source snapshots are retained for correctness and history, not to avoid LIST
cost. At the prices observed on 2026-07-18:

- Tokyo S3 Standard LIST is USD 0.0047 per 1,000 requests. Listing 131,596
  objects uses about 132 requests and costs about USD 0.0006204. Doing that once
  daily is about USD 0.0186 per 30-day month.
- R2 Standard LIST is a Class A operation at USD 4.50 per million requests,
  before its monthly free tier. The same listing is about USD 0.000594.
- A per-object HEAD sweep is Class B/Tier 2. For 131,596 objects it is roughly
  USD 0.047 to 0.049 before free allowances and has much higher latency.

Even one million objects cost only about USD 0.0045 to 0.0047 per complete
LIST. The controller may therefore perform a complete daily listing. It should
reuse catalog snapshots to avoid unnecessary per-object HEAD and body reads,
not weaken discovery to save fractions of a cent.

Amazon S3 Inventory is not the primary mechanism because these public source
buckets are not controlled by this project and cannot be configured to emit an
inventory for us. It also introduces daily or weekly publication delay.

Pricing references:

- <https://developers.cloudflare.com/r2/pricing/>
- <https://aws.amazon.com/s3/pricing/>
- <https://docs.aws.amazon.com/AmazonS3/latest/userguide/storage-inventory.html>

## Tooling

`carrack-snapshot seal` converts a complete raw inventory into canonical
`objects.jsonl` plus an immutable observation descriptor. It rejects incomplete
listings, duplicate keys, mixed buckets, and keys outside the declared prefix.

`carrack-snapshot diff` compares two complete canonical manifests,
produces a structured transition report, and writes the exact added-object
manifest consumed by the hawk scheduler. A worker never performs this diff.

`carrack-snapshot verify` independently rebuilds every observation claim
from `objects.jsonl`. It rejects non-canonical JSON serialization, missing final
newlines, blank lines, unsorted or duplicate keys, unnormalized optional
fields, scope mismatches, unsupported schemas, and any count, byte, or digest
drift. The catalog controller must run this gate immediately before every
observation or committed-state Git commit; Git object integrity alone is not a
substitute for application-level verification.
