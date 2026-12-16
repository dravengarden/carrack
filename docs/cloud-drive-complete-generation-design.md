---
description: "Read the complete generation and VFS design when planning recovery from D1 and a cloud-drive replica without Hawk."
---

# Complete cloud-drive generation, recovery, and VFS design

## Status

This document defines the target correctness boundary for Carrack cloud-drive
backup. It supersedes any earlier assumption that Hawk is an irreplaceable
copy, that a selective restore drill proves a complete backup, or that
provider-specific layout fields define backup membership.

The current branch implements the portable VFS, complete-generation traversal,
planner-v5 empty-member placement, versioned driver registry, D1 recovery-head
discovery and export, D1 browse projection, and durable resumable restore.
Migrations 0094 and 0095 split rebuildable browse JSON from an immutable
provider-neutral recovery catalog. This is implementation evidence, not
production acceptance. Hawk deletion remains disabled until the migrations are
deployed and a clean machine restores a real accepted Aliyun generation from
exported D1 authority and cloud objects alone.

The existing version-one logical and replica roots remain importable evidence.
They do not authorize deletion of their Hawk source until the complete
generation, recovery-head, clean-machine restore, and VFS requirements below
are implemented and accepted for that exact generation.

Carrack owns its cloud-drive control plane and small-file pack format,
with authenticated namespace roots, disposable local catalogs, bounded
traversal, framed encryption, and fail-closed recovery.

## Required outcome

For every accepted archive generation, the combination of an exported D1
recovery catalog, one accepted cloud-drive replica, the Carrack release named
by the recovery head, and fresh credentials for those two systems must be
sufficient to do all of the following on a machine with no Hawk state:

1. discover the archive and its current accepted generation;
2. enumerate every logical path without provider or dataset knowledge;
3. resolve every logical member to immutable cloud-drive bytes;
4. restore every file and verify its exact length and plaintext SHA-256;
5. recompute the complete namespace root and match the D1 recovery head; and
6. publish the restored tree atomically with a durable receipt.

SQLite databases, local manifests, ZFS snapshots, pack journals, provider
layout registries, and cached credentials on Hawk are disposable accelerators.
None may be an unrecorded input to correctness.

Every byte of archive-specific key material or metadata required to reconstruct
content must be present in the authenticated D1 export (`archive_encryption_keys`)
and replicated in at least two simple offline keyring export copies
(`carrack-keyring-export/v1`) outside Cloudflare and Hawk (attested by
`key_backup_verified_receipt`). Fresh credentials are needed to authorize reads,
but no Worker secret, Hawk-only file, password, or hardware token may become an
undocumented third recovery dependency. Production generations continue using `plaintext/v1` until Phase 2 wires the
authenticated D1 keyring export, scheduled external `key_id_set_digest` audit,
`key_backup_verified_receipt` admission gate, and clean-machine `aead-framed/v1`
(`CARRENC1`) restore verification.

## Authority graph

```text
D1 archive recovery head
  -> accepted namespace root
       -> directory manifest roots
            -> bounded page-list objects
                 -> bounded directory-entry pages
                      -> every file path, member ID, length, plaintext SHA-256
  -> accepted replica root for the same namespace root
       -> bounded location pages
            -> every member ID mapped to standalone, pack, or ordered extents
  -> complete remote-object authority
       -> immutable driver identity, object locator, version, bytes, digest
  -> codec binding
       -> plaintext/v1, or a D1-contained framed-encryption recovery epoch
```

Every arrow is authenticated by canonical bytes and a content digest. D1
stores the small current head, the complete canonical VFS root, bounded receipt
authority, and a page-oriented browse projection. The cloud drive stores the
logical and replica index hierarchy beside payload objects; those immutable
indexes are sufficient to rebuild the exact VFS root even after its disposable
D1 browse pages retire.

D1 is the bootstrap authority, not the only copy of the namespace. A D1 export
can be archived independently and replayed into a new D1 database. Losing both
D1 and every exported recovery catalog is outside the single-replica recovery
contract even if opaque provider objects still exist.

## Provider-neutral namespace

### Membership record

The portable membership record contains only:

- a safe NFC-normalized relative path;
- a stable opaque member ID;
- the exact plaintext byte length;
- the lowercase SHA-256 of the exact plaintext bytes; and
- an optional portable metadata root under a separately versioned schema.

It contains no exchange, dataset, market, time range, source schema, cloud
provider, pack placement, encryption, or access-index field. Source adapters
may derive the record from richer accepted evidence, but recovery never needs
those source fields.

### Directory tree

Carrack represents the namespace as a canonical case-sensitive tree. A file
entry commits to name, member ID, bytes, plaintext digest, and metadata root. A
directory entry commits to name, stable directory ID, child manifest digest,
and recursive totals. Entries are strictly ordered by canonical UTF-8 name;
duplicates and non-NFC alternatives are rejected.

Directory entries are stored in bounded immutable pages. Bounded page-list
objects describe those pages, and one bounded directory manifest describes the
page lists. This extra level keeps both a directory with one million entries
and a tree with many small directories directly traversable without an
unbounded root object. The archive root commits to the root directory manifest
and exact recursive file, directory, and logical-byte totals.

A directory manifest is valid only when all referenced pages have contiguous
sequences, nonoverlapping ordered name ranges, exact counts and byte totals,
and no unreachable or multiply-parented child. Complete-generation validation
must prove the graph is one tree rooted at the advertised root.

### Access indexes are optional sidecars

Provider or dataset extensions may publish access indexes keyed by member ID.
They may improve selective lookup, batching, or pack locality, but they are not
membership authority. Missing, stale, corrupt, unknown, or unsupported access
indexes fall back to complete namespace traversal. Adding a new data pattern
therefore changes an optional extension, not backup, restore, VFS, or driver
logic.

## Physical objects and small files

The physical layer maps opaque member bytes to three generic placements:

- one standalone immutable object;
- one exact range inside an immutable pack; or
- ordered extents across immutable objects.

The default planner needs only member size, stable order, destination limits,
and measured request/throughput parameters. It groups small files by bounded
target bytes and object count, keeps large files standalone, and never parses a
body. Optional access hints may constrain co-location or prefer standalone
placement, but the planner remains correct when no hints exist.

Packing policy is a performance generation, not membership identity. Changing
provider APIs, upload part limits, or measured optimal pack size creates a new
replica plan for the same namespace root. It does not create a new logical
archive generation.

Restore planning accounts for index pages, codec frames, exact driver Range
limits, coalescing gaps, and fetched-byte amplification. Memory and open file
descriptors for payload transfer are bounded by configured in-flight bytes and
concurrency. The current complete-generation join and namespace builder retain
metadata proportional to member count; the explicit million-entry gate bounds
and measures that cost. Range completion state and restored payloads use an
owner-private SQLite journal and disk staging rather than proportional open
files or in-memory bodies.

## Cloud-drive driver SPI

The portable correctness core depends only on a complete-object driver trait.
The trait uses provider-neutral request and evidence types and exposes:

```text
descriptor()              -> kind, revision, capability generation and limits
prepare(exact object)     -> existing exact object or resumable write session
inspect(session)          -> authoritative completed-unit state
write_unit(session, unit) -> durable bounded receipt
complete(session)         -> immutable opaque object identity
stat(object)              -> exact immutable identity or explicit mismatch
read_range(object, range) -> exact bytes plus complete-object length/version
abort(session)            -> idempotent best-effort cleanup, when supported
```

Configuration parsing, credentials, OAuth renewal, API URLs, redirects,
provider error bodies, signed URLs, multipart vocabulary, proxy suppression,
and API-version compatibility belong to an adapter crate. Opaque object and
session identities must not contain credentials or expiring URLs.

The agent owns one closed registry that turns a strict driver configuration
and secret references into `dyn CloudDriveAdapter`. Upload, verification,
restore, namespace, pack, and D1 code receive only that trait. Adding China
Mobile Cloud Drive or Tianyi Cloud therefore adds an adapter and one registry
registration plus conformance fixtures. It must not edit portable roots,
physical planning, transfer orchestration, recovery, D1 VFS schemas, or UI.

An adapter API revision changes its adapter revision and, when behavior or
limits change, its capability generation. Existing recovery heads retain the
old revision until a compatible reader is available or a separately verified
replica migration advances the head. Server data can select compiled code but
can never provide executable driver logic.

## D1 recovery catalog

D1 stores one stable archive identity and append-only generation records.
Migration 0095 backfills immutable 0094 finalizations even if their destination
lifecycle has since changed, then copies each new generation from the recursive
live-authority view only at the final VFS admission boundary into
`backup_recovery_generations`. All recovery APIs then read that immutable table,
never current destination status, credentials, or Hawk liveness. Quarantine,
supersession, or credential expiry can block new publication without erasing an
already admitted restore. One accepted recovery head binds:

- archive and generation identities;
- the exact replica contract digest, whose incremental form binds its accepted
  predecessor plan and roots;
- canonical namespace root JSON and digest, file count, directory count, and
  logical bytes;
- replica root digest and complete remote-object totals;
- backup destination identity, driver kind, adapter revision, capability
  generation, and capability digest;
- codec suite and key epoch;
- exact production publication and restore-authority identities;
- full-readback verification state.

The database advances the per-archive head atomically along accepted lineage
only after the exact immutable generation has materialized. Initial admission
selects a head only when the archive has one unique lineage terminal. Every
automatic update must name the current head as its exact accepted direct
predecessor and increment the head revision once. Verification/finalization
times and plan-ID ordering never order recovery authority: a late upload of an
old snapshot, an independent full generation, or a branch remains an immutable
plan-addressable restore but cannot replace the head. A future deliberate
rebaseline needs its own audited compare-and-swap promotion contract; migration
0095 does not infer one. Older generations and receipts are immutable. There is
no inferred "latest successful task" recovery path and no query-time join to a
destination's current lifecycle state.

Migration 0095 does not invent a clean-machine restore receipt. Until a later
typed task and acceptance migration records one, the browser reports
`clean_restore_state=not_recorded` and Hawk deletion remains ineligible. Driver
generation state and latest exact-generation credential health are live UI
observations only; they can block new work but never erase or redefine this
immutable recovery head.

The D1 VFS projection is page-oriented rather than one row per source object:
one row per directory, page list, and bounded canonical entry page. It is
derived from the accepted namespace artifacts and must reproduce the same root.
The agent submits four content-addressed evidence pages concurrently; each page
remains one atomic, idempotent D1 batch, and finalization requires the complete
contiguous set. This avoids serial control-plane latency without creating an
unbounded D1 write fanout.
The control web reads revision-pinned pages through a read-only API. Corrupt or
incomplete projection rows make that generation unavailable in the UI and
rebuildable from the immutable cloud metadata; they never alter recovery
membership.

Full browse projections are deliberately bounded to 30 verified generations
per stable archive. Migration 0094 requires an immutable retirement receipt
that binds the exact projection roots and counts and proves 30 newer verified,
unretired projections before a bounded Cron may delete normalized JSON and its
transport pages. Migration 0095 keeps the compact recovery generation and
lineage-monotonic archive head outside that retirement path. The logical and
replica roots, complete remote-object authority, and cloud-resident namespace
artifacts are likewise never deleted by this projection policy. UI history is
therefore bounded without turning disposable D1 browse rows into a recovery
dependency.

The bootstrap API lists current archive heads through a strict archive-ID
keyset cursor and exports one bounded authority header plus numbered receipt
pages. The header includes a canonical recovery-generation object containing
the complete retained VFS root. The operator CLI follows every page, rejects
duplicate or out-of-order archive IDs, and retains a one-million-archive safety
bound. A caller needs an archive ID, not an internal task or replica-plan ID.
Export validates the immutable recovery generation and its content-addressed
authority pages before returning any page.

## Empty-machine restore

A complete restore performs these phases:

1. authenticate to the control plane and fetch one immutable recovery head;
2. open the exact compiled driver revision using fresh local credentials;
3. export and validate all D1 authority pages plus the canonical recovery
   generation into a private recovery spool;
4. download and validate the namespace and replica roots;
5. traverse every reachable namespace and location page, regardless of any
   data-specific partition or access index;
6. build a disposable on-disk join from member ID to path and placement;
7. download content under bounded byte, request, file, and FD concurrency;
8. authenticate codec frames when enabled, then verify every plaintext file;
9. after every file digest passes, recompute the complete directory tree and
   namespace root and match the immutable D1 recovery generation; and
10. fsync and atomically publish the output tree and compact restore receipt.

Restore uses a deterministic sibling staging directory and a private SQLite
journal with full durability. It syncs restored data before checkpointing at
most every 32 ranges or 256 MiB, binds each marker to the exact remote identity
and range, and invalidates missing or truncated output before resume. Every
file is rehashed after assembly; one bounded repair read is allowed before the
attempt fails. The report distinguishes planned, newly downloaded, resumed,
and repair requests and bytes. No report file is injected into the restored
namespace: the exact verified data directory is atomically published and the
report remains control evidence outside it.

Selective restore remains an optimization over the same roots. It cannot
produce a complete-generation receipt or satisfy a deletion gate.

## VFS and control web

The control web exposes a read-only Files view over the current accepted
namespace generation. It provides:

- archive and generation selection with an explicit keyset-paginated older
  generation loader rather than a silent fixed-row cutoff;
- breadcrumbs and directory navigation;
- revision-pinned, bounded entry pagination;
- file and child-directory names;
- immediate and recursive file/directory counts;
- logical plaintext bytes, stored replica bytes, and pack amplification;
- exact replica driver identity, live generation/credential health, and an
  explicit complete-restore acceptance state; and
- codec suite and key-recovery posture.

It does not expose provider object keys, tokens, credentials, source-specific
annotations, or file contents. Dataset-aware query pages may link to VFS member
IDs, but the Files view never imports their schemas.

## Optional encryption (`CARRENC1` / `aead-framed/v1`)

Carrack accepts two explicit codec suites:

- `plaintext/v1`; and
- `aead-framed/v1` (`CARRENC1`, normative specification in
  [`architecture-v2-spec.md`](architecture-v2-spec.md) Section 2.4).

Plaintext is a real suite, not an absent field. Namespace identity always uses
plaintext length and digest, so the same logical generation can have plaintext
and encrypted replicas.

`CARRENC1` (`aead-framed/v1`) blinds cloud-drive vendors to both file content
and filenames using exact `1 MiB` (`1,048,576 B`) AES-256-GCM ciphertext frames
(`1,048,560 B` plaintext + `16 B` tag), a fixed 64-byte header, deterministic
plaintext-bound HKDF/HMAC salt and opaque filenames (preserving cross-sink
byte-identical ciphertext and idempotent retry adoption across Google One and
Aliyun Drive), and `O(1)` Range decryption decoupled from sink wire Range
ceilings. Bit-for-bit Rust and Cloudflare Workers `WebCrypto` parity is pinned
by `contracts/backup/carrenc1-golden-vectors-v1.json`.

Archive master keys live in D1's append-only `archive_encryption_keys` table
(guarded by three SQLite abort triggers and a CI post-0111 DDL guard) and are
backed up in at least two simple offline `carrack-keyring-export/v1` copies in
independent failure domains outside Cloudflare and Hawk (attested by
`key_backup_verified_receipt`). Keys are zeroized in memory and never enter
driver requests, logs, journals, or VFS projections. Sans-IO `CARRPKV2` header,
trailer, and streaming-footer verification in `carrack-backup-pack` compiles
under `wasm32-unknown-unknown --no-default-features` alongside `CARRENC1`.

The framed encryption benchmark processed 1 GiB per frame-size sample at
2.28-2.32 GiB/s for encryption and decryption. Cipher strength is not the
measured bottleneck and must not be reduced for throughput; Phase 1 delivers the `CARRENC1` wire codec, golden vectors, `WITHOUT ROWID`
append-only D1 keyring table/triggers, and offline `carrack-keyring-export/v1`
verifier; encrypted production admission remains disabled until Phase 2 wires
the Worker keyring export endpoint, scheduled off-D1 `key_id_set_digest`
comparison, `key_backup_verified_receipt` enforcement, and clean-machine
restore acceptance.

## Fail-closed corner cases

The accepted version-one namespace contains at least one file and positive
aggregate logical bytes. It preserves zero-byte files with an explicit empty
placement that requires no remote payload request, including mixed generations,
but it does not claim empty-directory or POSIX-metadata preservation. Those
features require a future namespace revision and acceptance gate rather than an
implicit filesystem walk.

The deterministic gate must cover at least:

- zero-byte files, deep trees, very wide directories, and maximum canonical
  names;
- unsafe, non-NFC, duplicate, case-distinct, and prefix-conflicting paths;
- input order independence and deterministic page boundaries;
- unknown schemas, drivers, codec suites, capability generations, and object
  versions;
- missing, duplicate, reordered, truncated, oversized, trailing, unreachable,
  or multiply-parented pages and nodes;
- member-count, byte-total, plaintext digest, encoded digest, and root drift;
- a Range response that is short, long, shifted, from another version, or a
  correct prefix of a larger object;
- corrupted D1 projection, local cache, spool record, receipt, pack footer,
  ciphertext frame, and restored file;
- ambiguous multipart completion, expired sessions, stale credentials,
  provider collision, throttling, and retry exhaustion;
- concurrent namespace publication, recovery-head CAS, output publication,
  and two restores targeting the same destination;
- cancellation and restart at every durable boundary;
- bounded memory, file descriptors, request count, and spool size at 100,000
  files, plus an explicit million-entry namespace acceptance; and
- loss of all Hawk state followed by a complete restore using only exported D1
  authority, fresh driver credentials, cloud objects, and any declared
  recovery key.

An optional cache or index may fail or disappear without changing the result.
Its failure must take the ordinary authenticated traversal path.

## Hawk deletion authority

No Hawk raw path is deletion-eligible merely because upload, full readback, or
a selective sample succeeded. For the exact accepted namespace generation,
the control plane must retain all of the following:

```text
complete namespace root and totals accepted
AND complete replica root and remote-object authority accepted
AND every required cloud object full-readback verified
AND D1 recovery head exported and independently validated
AND clean-machine complete-generation restore succeeded
AND restored namespace root, member count, and logical bytes exactly match
AND fresh driver credentials can read the replica without hidden recovery state
AND no hold or active restore references the Hawk generation
AND deletion plan names exact paths and an overlap delay has elapsed
```

The drill must start with an empty Carrack state directory and no source ZFS
snapshot. Running it on Hawk against existing local manifests is not evidence.
Deletion is separately planned and auditable; backup code never deletes its
source as a side effect.

## Migration

1. Add complete-generation selection to the existing restore engine and remove
   file-count-proportional open descriptors.
2. Introduce the provider-neutral namespace/VFS root and conformance core.
3. Retain the canonical namespace root in D1 and make the cloud logical and
   replica indexes sufficient to reconstruct it without Hawk.
4. Add D1 page-oriented VFS projections in migration 0094 and immutable archive
   recovery generations plus direct-successor heads in migration 0095, with
   bootstrap export APIs.
5. Move Aliyun construction behind the agent driver registry; prove the same
   restore engine with an in-memory conformance driver.
6. Rebuild restore planning on private spools and add crash-resume receipts.
7. Run a clean-machine complete restore for a bounded real generation, then a
   complete Hyperliquid generation.
8. Only after those receipts exist, add a Hawk deletion policy generation.
9. Implement framed encryption separately only if D1-contained key escrow,
   threat model, and Range-amplification gates are accepted.

Existing sample plans remain sample evidence. They may be imported into the
new VFS for UI demonstration, but they cannot be labeled complete and cannot
advance an archive recovery head for the full Hawk dataset.
