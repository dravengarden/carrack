---
description: "Consult the backup authority and incremental publication design before planning cloud-drive backup or selective restoration."
---

# Cloud-drive backup design

> **Superseded as normative authority:** consult [backup authority and retention](../specs/domains/backup/authority-and-retention.md) and the [Living Specs index](../specs/README.md).
> This document remains available for design context and historical detail.

## Status and scope

This document defines Carrack Phase 2 cloud-drive backup. The first
adapter targets Aliyun Drive Open API. Future
adapters may target China Mobile Cloud Drive, Tianyi Cloud, or another
consumer cloud-drive provider without changing the backup-set, task, receipt,
or retention contracts.

[`cloud-drive-complete-generation-design.md`](cloud-drive-complete-generation-design.md)
defines the stronger current recovery target and supersedes this document where
it previously treated Hawk as an irreplaceable copy, a selective restore as
complete evidence, or provider layout as required recovery metadata.

The current pre-GA Phase 1 retention policy remains active while production
publication is proven. Migration 0086 adds a separate `publication_only`
policy purpose so a real Aliyun replica can be admitted and verified without
granting any R2-retirement authority. Cloud-drive evidence can affect R2
retirement only after a distinct `retention` policy generation passes the
acceptance gates in this document.

Migration 0087 adds exact append-only replica succession. A version-2 plan
names one accepted predecessor, uploads only the successor's new data and
changed index objects, and still publishes complete logical and replica roots.
D1 retains a flattened current data-object authority so restore cost and
validity do not depend on replaying an unbounded predecessor chain.

Migration 0094 adds the provider-neutral namespace/VFS projection and browse
APIs. Migration 0095 materializes immutable recovery generations and
lineage-monotonic archive heads, and widens every D1 driver identity constraint
from an Aliyun allowlist to a bounded provider-neutral identity. Recovery
authority and browse authority are intentionally separate: cloud-resident
logical and replica indexes plus durable D1 roots restore data, while normalized
D1 JSON is a rebuildable UI projection retained for 30 verified generations per
archive.

## Design goals

- Preserve every accepted raw artifact in independently restorable immutable
  backup sets.
- Keep provider protocols behind one source-neutral Rust boundary.
- Keep long-lived cloud-drive credentials on Hawk, outside Cloudflare, D1,
  command payloads, logs, and Git.
- Make every external side effect restartable and safe after an ambiguous
  response.
- Verify remote bytes rather than interpreting an upload response as backup.
- Keep D1 recovery authority bounded by backup sets, content objects, replicas,
  attempts, receipts, and compact roots. Bound the higher-volume namespace
  browse projection by immutable retirement policy rather than retaining one
  unbounded history row per source object.
- Let the control plane remain the sole task, acceptance, policy, and deletion
  authority while Hawk performs credential-bearing data-plane work.
- Isolate backup CPU, memory, disk I/O, and network use from materialization,
  recording, and interactive Hawk workloads.
- Add providers through statically compiled adapters rather than a runtime
  plugin system.

## Non-goals

- Mounting a cloud drive as a filesystem.
- General-purpose file synchronization or bidirectional reconciliation.
- Sharing links, media indexing, provider search, or provider-native dedup.
- Treating provider-native listings as the authoritative Carrack catalog.
- Letting upload or a selective restore alone delete Hawk raw data.
- Enabling cloud-drive deletion in the first release.

Client-side encryption is an optional codec policy. The initial complete
recovery generation uses the explicit `plaintext/v1` suite. Framed encryption
requires a new replica format, key epoch, and policy generation and must not
reinterpret an existing replica.

## Authority and component boundaries

```text
Cloudflare Worker + D1
  backup policy, finite tasks, leases, acceptance, alerts, retention decisions
                       |
                       | signed finite task / bounded receipt
                       v
Hawk backup agent ---- Hawk credential broker
  SQLite journal       provider refresh token (root-only)
       |
       +---- deterministic packer ---- ZFS snapshot (read-only)
       |
       +---- cloud-drive adapter registry
                  |
                  +---- aliyun-drive-open + frozen capability generation
                  +---- china-mobile-drive/<future-version>
                  +---- tianyi-cloud/<future-version>
```

Cloudflare never relays pack bytes and never holds a provider refresh token.
Hawk cannot create its next backup window, accept its own receipt, activate a
retention policy, or delete R2. A provider adapter cannot read D1 or decide
which backup set to publish.

The initial implementation consists of independently deployable Rust units:

| Unit | Responsibility |
|---|---|
| `carrack-backup-contract` | Wasm-safe strict envelopes and decoder by default; Hawk-native full index/physical-plan compiler behind an explicit feature |
| `carrack-backup-layout` | Provider-owned usage-batch specs, typed annotations, and deterministic layout records |
| `carrack-backup-pack` | Deterministic streaming pack construction and local verification |
| `carrack-backup-index` | Portable logical and replica manifest hierarchy plus a disposable, transactionally rebuilt Hawk SQLite query projection |
| `carrack-cloud-drive` | Static adapter registry and provider-neutral transport state machine |
| `carrack-cloud-drive-aliyun` | Aliyun Open API transport, safe signed-URL use, stat, and exact range read |
| `carrack-backup-agent` | Hawk task inbox, SQLite recovery journal, resource-bounded execution |
| Control Worker modules | D1 policy, task planning, receipt validation, alerts, retention projection |

Provider crates depend on backup contracts, not on exchange providers,
Carrack source catalogs, R2, ZFS, or D1. The backup agent resolves an exact
kind/version pair through a static `CloudDriveDriver` registry. Unknown,
malformed, uncompiled, or duplicate driver identities fail closed.

### Canary and replica authority are disjoint

A cloud-drive canary proves only a bounded transport or capability fact. It
uses synthetic bytes, has no backup-set identity, and runs as
`hawk.backup.canary`. Its object and verification rows are observations. They
can activate or quarantine a destination capability generation, but they can
never create a backup replica, a production content receipt, or retention
evidence.

Production publication runs as `hawk.backup.publish` and accepts only a
control-plane-accepted replica content plan derived from an authoritative
backup set. Task kind, schema, D1 tables, and Rust types are intentionally
different from the canary path. A canary result cannot deserialize as a
production result, and copying canary fields into a production request does
not confer authority.

The authoritative production chain is:

```text
accepted task_materialization_receipt on the current task path
  -> signed Hawk source report for the exact ZFS snapshot GUID
  -> accepted generation or raw-membership manifest
  -> provider layout extension and frozen layout-registry root
  -> exact layout records and semantic batch segments
  -> destination-independent logical index
  -> destination capability-bound physical plan
  -> locally sealed exact content-object manifest
  -> remote content receipts and independent verification
  -> replica location index and remote-identity root
  -> accepted replica receipt
  -> retention projection
```

The source report cannot create a task or policy. Before signing it, Hawk
confirms the source root is inside the named ZFS snapshot, reads the live
snapshot GUID, decodes the sealed bundle and portable logical index, and
rehashes every explicitly indexed logical member. D1 then requires exact task,
attempt, dataset, member root, member count, bytes, materialization receipt,
and ready Hawk generation agreement. The retired legacy
`hawk_materialization_receipts` artifact-copy shape is preserved for history
but has no route into a new source manifest or replica plan.

Destination identity has a separate two-party transition. Hawk resolves a
statically compiled cloud-drive factory from one strict generic runtime file,
performs a read-only authenticated provider probe, and derives redacted account
and root identity. The signed v2 observation separately binds the complete
generic endpoint (driver descriptor, capability generation, storage pool,
namespace, route, and recovery profile) and the current credential-envelope
revision. An authenticated operator may activate only that observation,
supplying a failure domain and an exact compare-and-swap generation to
supersede. The operator cannot type account, drive, root, or capability
identity into authority. Subsequent signed probes append fresh credential
health only when every immutable active-generation identity still matches.

Each transition pins its input root, output root, exact counts and byte totals,
and compiler or writer revision. A later stage cannot replace an earlier root
with a caller-supplied value. Provider extensions decide primary partitions,
executable secondary access keys, usage batches, pack affinity, ordering, and
semantic standalone hints from typed accepted member metadata. The generic
physical planner alone decides destination-specific standalone, extent, and
pack boundaries. The executable contract tests this split directly: separate
usage batches may share a pack only inside explicit provider affinity and a
frozen exact-Range destination capability; the fetch planner then applies
request-size, gap, and real selected-byte amplification bounds.

## Backup identity

### Backup set

A backup set freezes one accepted Hawk raw view:

- exact ZFS dataset, snapshot name, and snapshot GUID;
- source dataset and materialization receipt identities;
- canonical artifact-membership root;
- layout specification and logical-index root;
- total logical bytes and artifacts; and
- creation time and predecessor backup-set identity when incremental.

Each destination replica separately freezes its destination capability
generation, physical plan, pack format and packer revision,
physical-location and remote-identity roots, and stored byte and content-object
totals. Different cloud drives may use different physical plans while proving
the same backup-set artifact-membership root.

The ZFS snapshot is read-only input evidence. Snapshot names are not identity;
the GUID is mandatory. Reusing a name with a different GUID creates a different
backup set and cannot resume an earlier task.

### Pack

Cloud drives perform poorly with millions of small objects, but a universal
pack would make native large files and partial restore unnecessarily
expensive. Carrack uses a hybrid layout: large or natively seekable files stay
byte-identical standalone, while small files enter deterministic,
affinity-bounded, range-readable packs without body recompression. These are
rolling sealed physical objects: an uploaded pack is never reopened, and later
members create a new pack plus a new immutable index root that reuses all
earlier verified objects.

The packer consumes a frozen physical layout plan. Provider-owned, versioned
layout specifications supply per-dataset index partitions, usage batches,
allowed pack affinity, and ordering metadata but do not see cloud credentials
or implement transport. A semantic usage batch is not a physical pack: the
generic planner may split one batch across bounded packs, while co-packing
several batches requires an explicitly compatible affinity and verified exact
Range behavior. The generic packer does not parse source bodies. Optional
content-derived annotations are produced by a separate provider task, and
row-level indexes remain derived data rather than backup authority.

The portable index has a destination-independent logical branch and one
replica-location branch per cloud drive. The logical branch holds provider
layout fields, evaluated access keys, and exact members; the replica branch maps member IDs to
standalone objects, exact pack ranges, or ordered extents. Hawk joins both in a
disposable SQLite projection with generic access-key and event-window indexes;
D1 stores bounded recovery roots, totals, and receipts plus the separately
retained page-oriented Files projection. Pack recovery footers can reconstruct
locations but are not the normal query path.

There is no fixed repository-wide pack size. The initial Hyperliquid Aliyun
profile keeps native daily fills and candles standalone and packs only small
order-book members within `(provider, dataset, schema, UTC day)`, targeting
768 MiB with a 1 GiB hard ceiling. The provider day affinity is an earlier
semantic seal boundary: the measured 2026H1 order-book days contain 154–195
members and produce 22.5–58.9 MiB packs, so one day uploads in two or three
ordered 20 MiB parts and one market/day remains one exact Range. Official
archive `l2Book` input is hourly rather than daily: its provider extension
retains the same market/day index and affinity while ordering the hourly LZ4
fragments for one market contiguously. The generic planner may split a large
official day at the destination object bound without changing those semantic
batches. Crossing days would save only remote object metadata while enlarging
retry, unresumable multipart, signed-URL-expiry, and restore blast radius. The
measured Hydromancer generation therefore produces 180 daily order-book packs
and 540 standalone objects from 34,020 source members. Destination capabilities
may lower the bounds before the plan is frozen. No runtime failure may silently
split, merge, or reinterpret a frozen plan.

The physical-plan policy is schema-versioned and binds the driver capability
generation and complete driver-descriptor digest, including exact object and
Range limits. Endpoint generation separately identifies account/root/pool
placement, and credential revision remains live evidence. Replanning against a
different driver projection is therefore different authority even when the
endpoint generation label or resulting object shapes happen to match.

Pack and extent write evidence is constructor-owned by the pack crate rather
than caller-assembled metadata. A pack receipt binds the exact pack-plan digest.
An extent receipt binds the exact extent-plan identity, source member, offset,
length, complete source digest, stored digest, and written bytes. The writer
streams the complete ordered extent set and rehashes its logical source once,
so corruption outside any selected range cannot be hidden and a large member is
not reread once per extent.

Download planning is separate from placement. A selected replica location set
is grouped by immutable content object, split at the verified destination
Range maximum, and coalesced only while frozen gap and fetched-byte
amplification limits hold. Every coalesced response carries exact slices back
to member and extent offsets. The 2026H1 workload calibration gives one Range
request for every entity/day order-book lookup and 1.00x byte amplification for
both entity-major and time-major day windows.

The complete format, index, fetch, incremental-maintenance, and provider
extension contracts are defined in
[`cloud-drive-pack-index-design.md`](cloud-drive-pack-index-design.md).

## Provider-neutral adapter contract

The implemented static transport boundary exposes these operations:

```text
capabilities() -> frozen live-canary generation
prepare(upload_plan) -> new session or exact-key candidate
inspect_session(upload_plan, session) -> bounded authoritative observation
upload_part(upload_plan, session, exact_range) -> part receipt
complete(upload_plan, session, ordered_part_receipts) -> immutable remote identity
stat_exact_key(upload_plan) -> absent, present, or mismatch
read_range(remote_identity, range) -> exact bytes and response identity
```

Authorization, account continuity, quota observation, inventory, and deletion
are separate credential or administrative contracts. They are deliberately not
methods on the byte transport trait. In particular, there is no delete method
an uploader can accidentally gain by implementing ordinary backup I/O.

The contract also declares capabilities rather than assuming them:

- maximum object and part count;
- minimum and maximum part size;
- resumable multipart posture;
- exact range-read support;
- provider strong-checksum posture;
- stable object-ID posture;
- conflict/no-replace behavior;
- quota observability; and
- credential refresh and expiry posture; and
- payload transport route: `local_only`, `direct_no_ambient_proxy`, or an
  explicitly reviewed proxy environment.

Provider-specific metadata is retained in a bounded receipt payload, but core
acceptance uses only the normalized identity, exact bytes, hashes, verification
level, and destination failure domain.

The process-facing SPI is also provider-neutral. Every command accepts one
`--cloud-drive-config`; a closed factory registry selects the exact compiled
driver kind and revision, and only that factory decodes its
`provider_configuration`. The generic registry derives
`carrack-transfer-endpoint-binding/v1`, while the backup compiler combines the
Hawk ZFS source endpoint, backup connector, destination endpoint, and route into
`carrack-transfer-binding/v1`. Core publication, restore, observer, pack, VFS,
and D1 code never accepts provider-specific flags or types.

## Aliyun Drive adapter

The first adapter kind is `aliyun-drive-open`; its immutable capability
generation is versioned separately. It uses official HTTPS Open API endpoints
and an approved managed refresh issuer. It must not scrape the web client,
call private consumer endpoints, or depend on an OpenList, AList, or other
token-broker process; only the bounded `openlist-online/v1` renewal endpoint
below is an approved issuer.

All Aliyun control-plane and signed data-plane HTTP clients explicitly disable
ambient proxy discovery. `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, and their
lowercase variants must never add an application proxy hop. Hawk's independent
network policy must route `alipan.com`, `aliyundrive.net`, and
`aliyundrive.cloud` through its physical `direct` outbound. Both guards are
required: client proxy suppression does not bypass a transparent TUN, and a
TUN direct rule does not prevent an application-configured HTTP proxy.
`direct_no_ambient_proxy` is included in the normalized capability digest, so a
route-posture change creates different destination authority and cannot happen
as a runtime fallback.

Future Tianyi Cloud and China Mobile Cloud adapters inherit the same contract.
Their live canaries must freeze every control, upload, and download data host
before activation; the corresponding provider-owned suffixes must already be
present in the direct-route allowlist. Unknown redirected hosts fail the
adapter allowlist instead of silently falling back to the default proxy route.

### Configuration

Non-secret configuration contains:

- approved API origin;
- OAuth client identity reference, never the secret value;
- drive selector (`resource` initially);
- exact root folder ID;
- upload part size, initially 20 MiB;
- maximum in-flight parts, initially one;
- API and data timeout policy;
- destination failure-domain identity; and
- configured verification policy.

The adapter resolves and records the provider drive ID. A changed account,
drive ID, or root folder ID is a new destination identity, not credential
rotation.

### Credentials

Two managed refresh issuers are compiled in; a destination pins one issuer
in its configuration:

- `native-oauth/v1`: interactive native-application OAuth through an approved
  application (`carrack cloud-drive authorize aliyun`). It cannot be frozen
  until the disposable live canary establishes the exact consumer Open API
  authorization and callback contract.
- `openlist-online/v1`: QR-bootstrapped refresh credentials renewed through
  the bounded OpenList online renewal endpoint
  (`https://api.oplist.org/alicloud/renewapi`, compatible request shape). `OpenList` is never linked, launched, or routed payloads through;
  only the renewal endpoint is called. The stored refresh credential must be
  a JWT whose `sub`/`aud` identity is preserved by every renewal; a changed
  identity is `reauth_required`, never silent rotation. Renewal responses are
  bounded and transient failures stay retryable.

The implemented pre-canary bootstrap surface accepts an already-issued refresh
credential only through non-terminal stdin:

```text
approved-secret-source | carrack cloud-drive credential aliyun initialize \
  --state /var/lib/carrack-cloud-drive/aliyun.credential.json \
  --key-file /run/credentials/carrack-cloud-drive.service/aliyun-vault-key \
  --destination-id aliyun-primary \
  --destination-generation canary-v1

carrack cloud-drive credential aliyun inspect \
  --state /var/lib/carrack-cloud-drive/aliyun.credential.json \
  --key-file /run/credentials/carrack-cloud-drive.service/aliyun-vault-key \
  --destination-id aliyun-primary \
  --destination-generation canary-v1
```

The CLI refuses terminal input so that a token is not echoed or retained in
shell history. The 32-byte binary vault key comes from
`LoadCredentialEncrypted`; the refresh credential lives in an AES-256-GCM
authenticated envelope inside the service's private state directory. The
service does not run as root and receives neither a plaintext long-lived
credential file nor a token on argv. Access tokens exist only in zeroizing
memory and are never written to task state or the vault.

The credential source serializes refreshes, reuses an unexpired in-memory
access token, and atomically stages a returned refresh token. A successful
token response is insufficient proof: the candidate is promoted only after an
authenticated Aliyun API request succeeds. The old active value then becomes
the single bounded previous slot. State replacement uses a private lock,
authenticated identity and generation as AEAD associated data, temporary-file
`fsync`, atomic rename, and parent-directory `fsync`. Provider rejection clears
only the access-token cache and preserves the encrypted refresh recovery slots.

Only bounded metadata leaves Hawk:

- destination ID and destination generation;
- authorization state;
- access-token refresh time;
- refresh-credential expiry or reauthorization horizon when the provider
  exposes it;
- last successful API probe and failure class; and
- credential revision digest.

Account-identity digest, drive continuity, and root continuity remain live
canary outputs; the local vault does not fabricate them.

Alerts cover `refresh_due`, `reauthorization_required`, `account_changed`, and
`credential_probe_failed`. Tokens, authorization codes, client secrets, and
download or upload URLs never enter logs, metrics, D1, argv, or receipts.

Official endpoint shapes, token lifetime, scope requirements, maximum part
count, rapid-upload behavior, and range semantics must be captured by a live
canary before production enablement because the public documentation surface
can change independently of Carrack.

### Remote namespace

Remote names are deterministic, bounded, and content-addressed:

```text
Carrack/
  destinations/<destination-id>/
    objects/
      standalone/<body-sha256>
      extents/<extent-plan-digest>-<body-sha256>
      packs/<pack-sha256>.carpack
    plans/
      physical/<physical-plan-sha256>.json
    indexes/
      logical/manifests/<manifest-sha256>.jsonl.zst
      logical/lists/<manifest-list-sha256>.json
      locations/<replica-id>/manifests/<manifest-sha256>.jsonl.zst
      locations/<replica-id>/lists/<manifest-list-sha256>.json
    backup-sets/<backup-set-id>/
      logical-root-<logical-root-sha256>.json
      replicas/<replica-id>/root-<replica-root-sha256>.json
    receipts/<replica-receipt-sha256>.json
```

Folder and file creation uses provider refusal/no-replace semantics. If create
returns a conflict or an earlier response was ambiguous, the adapter resolves
the exact path and adopts it only after stable provider ID, type, size, and
required readback match. A same-name mismatch is a permanent collision and
never authorizes overwrite or automatic rename.

### Upload recovery

The SQLite journal persists before and after every external side effect:

```text
planned -> remote_prepared -> parts_uploading -> completion_uncertain
        -> remote_complete -> verifying -> verified -> receipt_pending
        -> accepted
```

Within `parts_uploading`, every external part operation is bracketed by two
append-only revisions. The first persists `active_part_number`; the second
atomically stores the immutable part receipt and clears that marker. A restart
with an active marker therefore means the provider side effect is ambiguous,
not that the part was never attempted. Non-idempotent retry is allowed only
after authoritative listing proves the part absent. If an authoritative
provider SHA-256 exists, Hawk first rehashes the exact local range before
adopting the observed part.

Each row pins destination generation, backup set, content-object digest,
storage kind, remote key, provider file ID, upload ID, part size, ordered
completed-part receipts, attempt, and last safe transition. The journal is
WAL-backed with `synchronous=FULL`; canonical state bodies form an append-only
SHA-256 chain. On every open, Carrack verifies the initial state, every legal
transition, every receipt-to-state revision binding, and exact plan identity
before returning a recovery snapshot. Provider IDs and upload IDs are bounded
native identities; tokens and signed URLs are rejected from durable adapter
evidence.

After an ambiguous part upload, the adapter retries only when the provider
contract makes the exact part operation idempotent. After ambiguous complete,
it performs `stat` and readback before attempting another completion. If the
official API cannot resume an expired multipart session, the attempt becomes
`abandoned_remote_session`; the adapter starts a new attempt only through a
control-plane retry and preserves bounded orphan evidence for later exact-ID
cleanup. It never deletes or guesses by prefix.

Version 1 uploads one part at a time from a bounded asynchronous reader. The
adapter streams the reader into the HTTP body while counting and hashing exact
bytes; it does not allocate another part-sized buffer. Concurrency may increase
only after a measured canary shows provider stability and Hawk resource
headroom.

## Object verification and restore proof

Upload completion and backup verification are separate states:

| Level | Evidence | Use |
|---|---|---|
| `provider_stat` | Stable object ID, exact size, provider metadata | Upload completion only |
| `deterministic_ranges` | Header, footer, and digest-seeded range leaves match | Routine corruption detection |
| `full_readback` | Every remote content object rehashed to its SHA-256 | Verified backup replica |

`restore_drill` is deliberately not an object-verification level. It is a
replica-level proof that selected logical members can be reconstructed through
the logical index, physical plan, packs/extents, and remote identities. The
frozen verification policy therefore has two independent fields:
`content_level` and `restore_drill_required`. An object receipt can never
masquerade as a logical restore receipt.

The first Aliyun canary requires full readback for every standalone object,
pack, and portable-index object. Initial production requires the same evidence
before its replica is `verified`. Only after measured cost and reliability
evidence may a new policy generation use deterministic ranges for routine
uploads plus scheduled full restore drills. Existing receipts retain their
original verification level.

Range sampling is deterministic from the content-object SHA-256 and policy
revision. For packs it always covers the header, trailer, recovery-footer
boundaries, and a fixed amount of digest-selected body data. It is evidence of
sampled integrity, not proof of the unread bytes, and therefore cannot
masquerade as `full_readback`.

Provider hashes are advisory unless their algorithm and exact byte scope are
documented and verified. Carrack's content-object and original-member SHA-256
values remain authoritative.

## Task lifecycle

Canary work is planned independently as `hawk.backup.canary`. Its task freezes
the destination generation, exact synthetic object shapes, verification probe,
resource budgets, and deadline. It does not name a backup set or carry logical,
physical, location, or replica roots.

Production publication has two control-plane-accepted boundaries. First, a
finite preparation operation consumes an accepted backup set and:

1. resolves the provider-owned layout extension for every exact dataset and
   source schema in the accepted member manifest;
2. freezes typed layout records and semantic batch segments;
3. builds the destination-independent logical index;
4. combines those records with the exact destination capability generation to
   build the physical plan; and
5. seals and hashes every new standalone, extent, pack, logical-index, and
   physical-plan object into an exact content-object manifest.

The logical-index builder receives the compiled `LayoutRegistry`, not a
caller-provided registry-root string. For every group it resolves the exact
provider/dataset/source-schema extension and re-evaluates the byte-pinned
members, requiring the complete frozen plan to match before deriving the
set-specific registry root and index. The root contains exactly the registered
specifications used by this backup set; adding an unrelated compiled provider
extension does not perturb it. A self-consistent plan from an unregistered or
different revision therefore cannot enter the index.

The complete compiler runs on Hawk, where the compressed logical shards and
sealed local data objects exist. The Worker-Wasm build includes only the strict
canonical envelope decoder and bounded D1 acceptance checks; it does not gain
zstd, raw-member I/O, or filesystem discovery through Cargo feature unification.

The control plane accepts that preparation only when every root, count, byte
total, provider layout revision, generic planner revision, packer revision, and
destination capability digest is bound to its predecessor authority. Member
paths, sizes, counts, or roots cannot be supplied by an operator request and
cannot be rediscovered by walking the snapshot.

The compiler accepts either a self-contained version-1 plan or an append-only
version-2 successor. In both cases it reads the validated logical index,
recomputes the generic planner output, and requires the canonical physical-plan
bytes to match exactly. A successor additionally binds the accepted
predecessor plan, backup set, contract, publish result, logical root, replica
root, destination generation, remote-identity root, and complete totals. Its
local predecessor cache must reproduce that binding byte for byte.

The successor generation must be a strict append-only extension: every prior
member ID and byte identity remains unchanged, and at least one new member is
present. The logical index is complete for the current generation. The physical
planner receives only new members while preserving the predecessor's immutable
locations, so the current transfer manifest contains new data objects plus only
the current logical and physical index objects. Content-addressed index objects
that are unchanged may be adopted after exact remote identity, length, and byte
verification.

After upload, Hawk constructs a complete current replica index from predecessor
locations plus new locations. D1 accepts the successor only against the exact
terminal predecessor and stores one flattened authority for every data object
reachable from the current replica. Restore therefore reads the current logical
root, current replica root, and current flattened data authority directly; it
does not traverse lineage. Recursive D1 authority invalidates a successor when
any ancestor ceases to satisfy verified publication authority.

The control plane then creates finite `hawk.backup.publish` work only after:

- the Hawk materialization receipt is accepted;
- the ZFS snapshot GUID and backup-set membership manifest are frozen;
- the logical index, physical plan, and exact content-object manifest are
  accepted under the Rust production contract;
- destination policy and destination generation are active;
- no accepted replica already satisfies the same destination and set;
- destination credentials have a fresh metadata-only health observation;
- the expected bytes, runtime, local scratch, and network budgets fit; and
- no active task or hold conflicts with the exact set.

That authority is re-evaluated atomically when a task is leased or renewed,
not merely when it is planned. The exact policy and destination generation must
still be active, their identity and capability digests must still match the
accepted plan, and the latest credential observation must be healthy, within
the policy freshness bound, and unexpired. The database trigger enforces the
same typed-task boundary for callers that bypass the Worker repository.

The task pins the backup set, logical-index root, physical-plan digest, exact
content-object manifest root and entries, destination identity and capability
generation, adapter version, content-verification level, restore-drill
requirement, resource budgets, and deadline. It contains no provider token or
signed provider URL.

Neither a physical-location root nor a remote-identity root is a valid task
input: both depend on provider identities observed only after upload or exact
adoption. Hawk constructs the replica location index from the frozen physical
plan plus verified remote object identities. The resulting location root,
remote-identity root, and replica root are outputs that the Worker validates
against the exact planned objects before acceptance.

The Hawk agent claims one task, opens the local credential handle, resumes its
SQLite journal, and submits a signed bounded result. The Worker independently
validates task identity, executor generation, roots, totals, remote identity
digests, verification evidence, and receipt digest before accepting it.

Failure classes are stable and source-neutral:

- `credential_expired`
- `credential_reauthorization_required`
- `provider_rate_limited`
- `provider_unavailable`
- `local_snapshot_changed`
- `local_io_failed`
- `remote_collision`
- `multipart_session_lost`
- `remote_identity_changed`
- `remote_readback_failed`
- `remote_bytes_corrupt`
- `quota_insufficient`
- `resource_budget_exceeded`

Retryable failures retain the exact journal and receive a delayed successor
from the control plane. Permanent identity or integrity failures quarantine
the destination or replica and raise an alert.

## D1 model

The existing `backup_policies`, `backup_sets`, and `backup_set_members` tables
retain the legacy source-side retention vocabulary. New production publication
starts from current `task_materialization_receipts`, not the unreachable legacy
artifact-copy bootstrap. Legacy `backup_replicas` rows are retained as
historical evidence only and cease to carry retention authority after migration
0084. Migrations 0085 and 0086 keep live source, destination observation,
publication, and replica authority in disjoint table families:

- `backup_destinations`: adapter kind, generation, failure domain, account and
  root identity digests, capability digest, status;
- `backup_destination_contract_bindings`: immutable compiled adapter version
  and capability digest for one exact destination generation, accepted from
  one ready Hawk generation;
- `backup_destination_observations`: short-lived signed Hawk evidence for the
  exact account, drive, root, compiled capability, and credential revision;
- `backup_destination_observation_transfer_bindings`: immutable secret-free
  endpoint, driver, pool, capability-generation, and recovery-profile evidence
  carried by a signed v2 observation;
- `backup_destination_transfer_bindings`: the exact endpoint binding activated
  for one destination generation and failure domain;
- `backup_destination_activations`: idempotent operator decisions that derive
  provider identity only from one fresh observation and CAS-supersede an exact
  active generation;
- `backup_canary_tasks`, `backup_canary_attempts`, and
  `backup_canary_*_observations`: synthetic capability work with no retention
  authority;
- `backup_set_source_manifests`: Rust-verified finite source-manifest digest,
  membership root, count, and bytes required before production planning; the
  same content-addressed manifest digest may bind more than one backup-set
  identity, while D1 cannot substitute for decoding the exact manifest;
- `backup_set_materialization_sources`: immutable binding from one backup set
  to the exact current task materialization receipt, producer dataset/root,
  accepted attempt, and ready Hawk generation;
- `backup_set_logical_indexes`: one immutable destination-independent provider
  layout selection, logical-index root, logical-manifest root, sharding-policy
  digest, and index-writer revision per accepted backup set;
- `backup_replica_plans`: accepted backup-set, layout-registry, logical-index,
  physical-plan, exact content-manifest, destination, and revision bindings;
- `backup_replica_publish_tasks`: one finite task referencing one accepted
  replica plan rather than repeating caller-provided roots;
- `backup_replica_transfer_bindings`: complete connector/source/sink
  composition plus the endpoint digest and exact credential revision current
  at admission;
- `backup_replica_attempts`: Hawk executor generation, lease, outcome, and
  failure class;
- `backup_content_receipts`: bounded standalone, pack, and index object
  identity plus remote object identity, each bound to one accepted replica
  plan and destination generation; a content-addressed remote key may be
  adopted by a later plan only with the same provider object identity, while
  one provider object ID cannot alias two keys;
- `backup_verification_receipts`: exact publish task and attempt, Hawk verifier
  generation, object-verification level, verified bytes, sample count,
  evidence root, and accepted time;
- `backup_verified_replica_authority`: the sole retention projection, derived
  only from an active destination, accepted plan, verified publication, and
  complete still-verified object receipts; legacy replicas and canary rows have
  no join path into it;
- `backup_credential_observations`: metadata-only freshness and state, bound to
  the signed observing Hawk generation for new production authority;
- `backup_publication_policy_activations`: dataset-scoped idempotent
  `publication_only` policy generations that may admit full-readback
  publication, require an exact active-generation compare-and-swap on
  replacement, and cannot be selected by retirement evaluation;
- `backup_audit_events`: append-only decisions and exceptional operator
  intents.

Migration 0096 adds these three immutable generic-transfer tables and prevents
a v3/v4 publish task from existing without its complete transfer binding.
Destination binding v1 and content-plan v1/v2 remain decodeable for historical
restore; new activation and admission require destination v2 and content-plan
v3/v4.

Migration 0094 provides:

- immutable VFS directory manifests, page indexes, entry pages, transport
  evidence, and one root finalization for an exact publish task and attempt;
- a live complete-generation admission view, which adds the finalized VFS root
  to existing full-readback replica authority without making browse JSON a
  prerequisite for cloud-object verification;
- read-only archive and revision-pinned directory-page browser views with a
  verified-time/plan-ID keyset cursor; and
- immutable VFS projection retirement receipts that require 30 newer verified,
  unretired generations before bounded Cron deletes only redundant JSON rows.

Migration 0095 then provides:

- generic bounded driver kind/version identities across destinations,
  observations, bindings, plans, and canary tasks, with no provider allowlist;
- durable finalized-generation evidence for 0094 backfill plus
  `backup_live_recovery_generation_candidates`, used only for new one-way
  admission;
- immutable `backup_recovery_generations`, containing exact driver, codec,
  canonical VFS root, replica, receipt, remote-object, and byte-count bindings;
- lineage-monotonic `backup_archive_recovery_heads`, initialized only from a
  unique lineage terminal and advanced in the materialization transaction only
  when the generation's exact accepted predecessor is the current head; and
- recovery-head discovery with strict archive-ID keyset pagination, plus VFS
  API projections over the durable catalog, so superseding or quarantining a
  destination never removes a previously admitted restore.

Migration 0084 deliberately creates no production `backup_restore_drills`
authority. The pre-existing synthetic table is renamed into the canary family.
A later migration may add production restore evidence only together with its
typed task, independent attempt, and Rust/Wasm acceptance path.

High-volume recovery detail lives in the canonical portable manifest hierarchy
stored in the remote backup set; Hawk copies are disposable. D1 stores its
digests, roots, totals, bounded content-object acceptance rows, and a bounded
page-oriented Files projection. Projection compaction preserves finalization
roots and cloud recovery authority. D1 never stores multipart URLs, access
tokens, raw paths outside logical identity, or provider response bodies.

The SQL boundary also fails closed. A plan can move from `prepared` to
`accepted` only when object sequences are contiguous, exact row/byte totals
match, required logical/physical authority objects are present, and its source,
destination, and policy bindings are still accepted. Plan objects become
immutable at acceptance. Publish tasks must carry the exact contract digest;
receipt keys are derived from planned role and content digest; a receipt cannot
become `verified` without the policy-required object evidence; and a replica
publication cannot become `verified` until every planned object has passed full
readback. Plans requesting deterministic-range verification or a restore drill
are rejected at D1 acceptance until their typed execution paths exist. Rust
still recomputes the canonical JSON and Merkle-style roots that SQLite cannot
hash.

Schema changes must preserve existing Phase 1 rows. The Phase 2 backup policy
is activated only after all required destinations and receipt validators are
deployed.

## Retention integration

An uploaded or merely reported replica never satisfies retention. A replica
counts only when:

- its exact backup set is `verified`;
- its accepted production replica plan binds the same source-membership,
  layout-registry, logical-index, physical-plan, content-manifest, destination,
  and capability roots;
- every frozen content and portable-index object has accepted required
  verification evidence;
- its accepted replica root was derived from verified remote identities rather
  than supplied to the publish task;
- the replica destination generation is still active;
- the replica is not quarantined or retired;
- failure-domain requirements are satisfied by distinct configured domains;
  and
- the active backup policy accepts its object-verification level, independent
  restore-drill result when required, and freshness.

The retention controller consumes only
`backup_verified_replica_authority`. It does not call Aliyun during an R2
deletion decision. Provider observations and restore drills enter beforehand
as bounded receipts. Quarantining a destination, superseding a plan, retiring
a publication, or rejecting a previously verified object immediately removes
the row from this projection without deleting its durable evidence.

Phase 2 retention activation is a new `retention` policy generation. A
`publication_only` policy is structurally excluded from the Rust and legacy
TypeScript retirement queries even after a real replica becomes verified.
Migration 0084 retires legacy `backup_replicas` rows from retention authority,
so any retention policy requiring a backup replica fails closed until a
verified production publication exists. Missing or stale backup evidence
blocks R2 retirement; it never deletes the backup or Hawk raw copy.

Canary observations are excluded structurally, not by convention: the
retention query has no join path to canary tables. A test, mock, or synthetic
transfer therefore remains unable to satisfy retention even if every byte was
read back successfully.

Cloud-drive deletion remains disabled. A later release requires exact remote
object identity, an independently restorable replacement, restore evidence,
overlap delay, no holds or leases, an explicit control-plane decision, and
post-delete absence confirmation.

## Resource isolation on Hawk

The backup agent runs independently from the materializer and recorder:

- separate systemd unit, user, state, credential, and scratch directories;
- `CPUWeight` and `IOWeight` below materialization and interactive work;
- explicit `MemoryHigh` and `MemoryMax` with one fixed multipart buffer;
- bounded `TasksMax`, file descriptors, SQLite, and local scratch bytes;
- upload bandwidth ceiling and token-bucket recovery after outages;
- independently bounded object-upload and Range-download concurrency;
- one in-flight part per unresumable multipart session, with concurrency across
  sealed content objects rather than speculative parallel mutation of one
  provider session;
- cached download authority reused for all ranges of one object, so read
  concurrency does not multiply `getDownloadUrl` calls;
- no recorder or materializer restart during backup deployment; and
- graceful stop that seals SQLite state without cancelling provider identity.

The initial production concurrency is selected by a real throughput sweep, not
copied from the sequential correctness canary. The scheduler may increase
parallel objects or ranges only inside fixed memory/file-descriptor budgets and
must reduce concurrency immediately on provider rate limits or recorder host
pressure. The service does not evict Hawk raw data, consume the raw filesystem
reserve, or accelerate merely to drain an outage backlog.

The 2026-08-10 real Hyperliquid bundle sweep selected four concurrent upload
objects and 16 concurrent restore Range reads as the initial Hawk defaults.
Four upload objects reduced a full upload-plus-readback publication from
249.3 s to 145.5 s. Sixteen reads had the best stable median in repeated
8/16/32-way selective-restore trials; 32 produced a faster single sample but
materially higher variance. Aliyun parent-folder resolution is serialized and
cached before body transfer so shared-prefix creation cannot race. Transient
read-only API and signed-Range failures use bounded backoff, including 429 and
5xx responses; mutation requests are never automatically replayed because an
unresumable provider side effect may already have occurred.

The finite physical plan must expose those upload lanes. Planner v5 retains
v4's calibration of only the preferred pack target and selects the smallest
target that yields one useful data object per lane without adding another
provider-object wave. It does not change provider affinity or semantic batches;
version five only adds explicit zero-byte-member coverage. Only objects larger
than half of one equal-share lane payload count as useful, so substantial
native standalone objects count while boundary tails do not. On the accepted
75,514,972-byte official L2 set, the prior 768 MiB ceiling produced one
75,588,920-byte pack; the calibrated 18,901,404-byte target produced four
18.7-19.0 MB packs while every one of 193 market/day restores remained one
Range at 1.00x amplification.

A second production materialization independently selected a 20,966,583-byte
target for 84,004,344 logical bytes and produced four 20.7-21.4 MB packs. D1
measured the complete upload, full readback, replica-index publication, and
result acceptance at 254.315 s for 84,283,579 stored bytes. The prior one-pack
production path took 403.252 s for 75,792,427 bytes, so normalized end-to-end
throughput improved by 76.328% despite the larger input. A two-member `SOL`
market/day restore then used one exact content Range and matched both snapshot
sources byte for byte. The complete authority and timing evidence is recorded
in the production pack-lane experiment.

## Observability and alerts

Structured logs carry task, backup-set, content-object, pack when applicable,
destination, attempt, and failure-class IDs. They never contain local physical
paths, provider URLs, or secrets.

Low-cardinality metrics include:

- queued, active, verified, and failed backup bytes;
- standalone planning, pack construction, and content-object upload throughput;
- part retry and ambiguous-completion counts;
- verification and restore throughput;
- credential horizon and last successful provider probe;
- local scratch and SQLite journal bytes;
- provider rate-limit delay;
- oldest unverified backup age; and
- R2 retention bytes blocked only by backup policy.

Durable alerts come from D1 state and accepted observations, not from log text.
Initial alerts cover stale credentials, no verified replica within objective,
repeated provider failure, remote collision, readback corruption, restore-drill
failure, journal pressure, and R2 retention blocked by backup.

## Recovery and restore

A restore never writes directly into the active raw tree. The implemented
operator recovery path lists a materialized archive recovery head or exports an
exact immutable recovery generation from D1. The control CLI downloads its
bounded content and replica-index receipt pages, recompiles their exact roots,
and atomically seals one local content-addressed authority directory. The Hawk
restore command accepts only that authority plus a canonical complete-generation
or provider-partition selection and explicit member, output-byte, network-byte,
Range-gap, amplification, and concurrency bounds.

Restore first verifies the logical and replica roots against the accepted
contract, downloads only manifest-list pages and compressed shards whose
provider-declared partition ranges intersect the selection, and joins logical
member digests and paths to exact remote locations. The common fetch planner
deduplicates physical aliases, splits reads at the verified Aliyun Range
maximum, and coalesces adjacent small members only within both gap and
amplification bounds. Hawk writes into a deterministic private staging tree
with a full-durability SQLite range journal. It checkpoints only after syncing
data, resumes exact verified ranges after interruption, verifies every restored
member SHA-256, allows one bounded repair read, and atomically publishes only
after the complete selected membership verifies. The report remains outside
the restored tree so the output contains exactly the accepted logical namespace.

This recovery path deliberately does not create accepted restore-drill
evidence. Migration 0084 still has no production restore-drill table or typed
`hawk.backup.restore` attempt acceptance route. A policy requiring restore
drills therefore fails at plan acceptance; neither an operator restore nor
synthetic canary evidence can fill that gap. A future typed restore task must
reuse the same sealed authority and selection contracts rather than introduce
directory listing or provider-side discovery.

Routine drills select deterministic samples from the artifact-membership root.
The first production gate requires a complete restore of the canary set. A
provider cannot validate its own sole surviving replica; Hawk provides the
independent read and hash boundary.

## Delivery plan

### Slice 1: contracts and local packer

1. Add `carrack-backup-contract` canonical manifests, pack identities, tasks,
   receipts, capability descriptors, and test vectors.
2. Add layout specs, the portable manifest hierarchy, and deterministic plan
   tests using existing Hyperliquid generation metadata.
3. Add the hybrid standalone/pack writer, exact range reader, and verifier with
   bounded-memory, crash, and corruption tests.
4. Add Hawk SQLite index and upload-journal schemas plus restart simulation
   without provider I/O.

The logical and replica index, provider-declared access-key SQLite projection,
Range-aware deterministic physical planner, bounded fetch planner, and
streaming `carrack-raw-pack/v2` writer are implemented. The writer uses
fixed-memory streaming I/O, preserves member bodies byte-for-byte, validates
exact source length and SHA-256, and emits a bounded self-recovering footer and
trailer. The provider-neutral adapter
contract, capability generation, pure recovery decisions, and Hawk-local
append-only upload journal are also implemented with restart, stale-CAS,
ambiguous-part, uncertain-complete, receipt-idempotency, corruption, and
illegal-transition tests. Slice 1 is complete at the local-contract level. The
   Slice 2 Aliyun transport adapter and live canary exist. The Rust control
   plane now has signed live destination observation, operator activation,
   current task-materialization source authority, and publication-only policy
   paths. A real verified production publication and retention policy are still
   separate acceptance boundaries.

The local journal fixture can be exercised without credentials or network I/O:

```bash
work_dir="$(mktemp -d)"
nix develop -c cargo run -p carrack-cloud-drive --features cli \
  --bin carrack-cloud-drive-journal -- create \
  --journal "$work_dir/upload.sqlite" \
  --plan crates/carrack-cloud-drive/tests/fixtures/upload-plan.json \
  --now-unix-ms 1784000000000
nix develop -c cargo run -p carrack-cloud-drive --features cli \
  --bin carrack-cloud-drive-journal -- inspect \
  --journal "$work_dir/upload.sqlite" \
  --attempt-id fixture-attempt-0001
```

### Slice 2: Aliyun canary adapter

1. Implement official OAuth authorization and root-only credential storage.
2. Implement drive identity, folder resolution, refuse-on-conflict upload,
   sequential multipart, stat, exact range read, and full readback.
3. Probe official limits and ambiguous-response recovery against a disposable
   canary folder with small representative raw data.
4. Record API behavior, throughput, memory, CPU, quota, and provider failure
   evidence in an experiment report.

The credential-free transport sub-slice is implemented and locally exercised
against a mock HTTP provider. It has a hard-coded production API origin,
per-request ephemeral access-token resolution, refusal-mode creation,
sequential planned parts, streaming SHA-256 and byte counting, exact-key stat,
strict `206 Content-Range` validation, a data-host suffix allowlist, and a
redirect-disabled HTTP client. Malformed successful mutation responses remain
ambiguous, and unproven multipart-resume capabilities fail closed. See
the 2026-08-03 Aliyun adapter local conformance report.

The local credential sub-slice is also implemented. It provides a generic
encrypted Hawk vault, non-terminal bootstrap CLI, serialized refresh and
access-token caching, candidate-before-promotion rotation, provider-acceptance
proof, redacted health observations, and restart, corruption, stale-CAS,
provider-failure, and cache-invalidation tests. See
the 2026-08-03 Aliyun credential vault local conformance report.

The live credential path is implemented end to end through the approved
`OpenList` online issuer: interactive vault bootstrap, serialized refresh,
candidate-before-promotion rotation with identity-continuity checks, and a
redacted health probe. A real disposable-folder canary has run against the
production Open API and passed: drive resolution, refuse-on-conflict create,
two-part sequential multipart upload of a deterministic 25 MiB object,
exact-key stat, and a full 4 MiB-chunk readback compared byte for byte
(7 chunks, including reads spanning the 20 MiB part boundary). See
the 2026-08-09 Aliyun live canary report.

The canary froze three capability facts that guesswork had wrong:

- upload data hosts are `*.aliyundrive.net` (pre-signed OSS-style PUT URLs,
  `cn-beijing-data.aliyundrive.net` in the canary region);
- download data hosts are `*.aliyundrive.cloud` (`dl1.aliyundrive.cloud`), a
  different domain from uploads — both suffixes are required in the adapter
  data-host allowlist;
- exact range reads are supported across part boundaries, and provider part
  ETags are 40-hex identities without OSS-style quotes; and
- the largest directly verified individual Range request is 4 MiB. The
  adapter's 16 MiB response-memory guard is not promoted into the capability
  artifact until a dedicated larger-range canary passes, and ordinary adapter
  reads reject any request above the frozen verified bound.

The agent runner performs a real bounded canary transfer through
`AliyunAdapter` against the vault credential and registered destination
drive/root folder. Content objects are synthetic and derived deterministically
from the canary spec digest — `seed = sha256(spec_digest_hex || u64be(index))`,
`content = repeat(seed)` padded to the object length — so the restore side can
reproduce every byte and digest without provider round trips. This deliberately
proves transport behavior only; it does not exercise provider layout,
logical-index, physical-plan, pack construction, or production replica
acceptance.
Verification executes at the frozen level (`provider_stat`,
`deterministic_ranges`, or `full_readback`), and the report carries real
provider identities and digests in the canary observation shape. A live run of the
integration probe (`cargo test -p carrack-agent -- --ignored
real_transfer_round_trip`) uploaded three derived objects to the canary
folder, read them back byte for byte, and confirmed the provider-reported
identities.

The independent synthetic readback side now closes the canary loop:
`carrack-agent backup-canary-restore-drill` (and the ignored probe
`real_restore_round_trip`)
reproduces every expected object from the frozen spec digest, stats each
key exactly, streams the full readback into a private staging tree while
hashing locally, and reports success only when every staged byte matches
the derived digest. The live drill restored the three transferred objects
byte for byte (10 000 bytes staged, all digests matched). Hawk, not the
provider, is the independent read and hash boundary.

The canary control loop was exercised end to end against a local TypeScript
shadow worker and the real Aliyun provider: plan → signed claim → lease → real
transfer with full readback → signed result → observation. The merged slice
incorrectly named this synthetic work `hawk.backup.publish`, accepted
caller-provided logical/physical/location roots, and wrote rows shaped like
production receipts. Migration 0084 reclassifies those rows into the
canary-only task and observation family and creates a separate production
authority family. The transitional TypeScript harness still speaks the legacy
canary shape, including meaningless root fields; it is local shadow tooling
only and must be replaced by the strict Rust `CanaryTaskSpec` before any canary
endpoint is production-exposed. The authoritative Worker implementation
remains Rust/Wasm. See
the 2026-08-09 Aliyun end-to-end loop report.

Resource behavior is now measured against the production API
(25/100/500 MiB objects): upload throughput 3.0–4.4 MiB/s on the home
link, peak RSS ≈ object size (so the 64 MiB shadow object budget stays,
and production sizes need streaming), and full readback verified at
25 MiB. The measurement exposed a read-back-specific provider rate limit:
each range read requested a fresh `getDownloadUrl`, and 25 rapid reads
tripped `ProviderRateLimited` (429). The adapter now caches each download
URL per file until its requested expiry (the URLs support Range requests
and expire after 60 s), reducing a 100 MiB readback from 25 API calls to
one; the cached readback completed byte-for-byte with no rate limit.
See
the 2026-08-09 Aliyun resource measurement report.

The production bundle, index, and selective-restore engines have also run as a
strictly non-authoritative real-data drill. One 337,569,678-byte Hyperliquid
day preserved three large native files standalone and packed 190 order-book
members into one 49,694,606-byte object. A fresh four-way upload published and
fully read back all 11 content/index objects in 145.5 s, then a 16-way restore
verified 64 members with 1.000x content amplification. The drill has no signer,
control endpoint, or D1 submission path and therefore does not advance
production replica or retention state. See
the 2026-08-09 Aliyun live canary report.

Slice 2 is complete except for direct quota-exhaustion behavior, which
cannot be exercised by a bounded canary and remains a production
observation gate.

### Slice 3: control-plane shadow mode

1. Migrate the synthetic runner to `hawk.backup.canary` and canary-only D1
   tables; remove every retention join path.
2. Add the Rust/Wasm replica-plan contract binding the provider layout output,
   logical index, destination physical plan, and exact content manifest.
3. Implement Rust control-plane planning and receipt acceptance; TypeScript may
   remain only as a non-authoritative local canary harness during removal.
4. Expose canary capability health separately from production backup progress
   and blockers.

### Slice 4: Phase 2 policy

1. Complete a full canary upload, independent full readback, and restore drill.
2. Replay retention evaluation with Aliyun unavailable, credentials expired,
   changed remote identity, and corrupt readback.

The live canary and its independent full readback are complete. Production
publication may now use an explicitly activated `publication_only` policy;
that purpose cannot affect raw retirement. Phase 2 retention remains blocked
until an accepted replica plan has been published, its resulting replica root
has been independently verified, and the Rust retention projection passes the
failure-mode replays under a separately reviewed `retention` policy.

3. Activate a new policy generation for one non-critical dataset.
4. Observe R2 retirement and restore evidence before expanding dataset scope.

### Slice 5: additional cloud drives

Add each provider as a new compiled adapter and destination generation. Reuse
the same standalone, pack, index, and receipt contracts, but require
provider-specific live canaries and independent failure-domain policy. Do not
generalize around undocumented similarities between Aliyun, China Mobile, and
Tianyi APIs.

## Acceptance gates

The Aliyun integration is not production-capable until all of these pass:

- a durably staged OAuth refresh survives Hawk and service restart without
  exposing secrets;
- account, drive, and root continuity checks reject changed authority;
- interrupted upload resumes safely or records an exact abandoned session;
- same-name unequal remote data blocks without overwrite;
- full readback detects injected corruption and short range responses;
- Hawk restart replays SQLite without duplicate accepted replicas;
- resource limits preserve materializer and recorder service objectives;
- upload-object and download-Range concurrency sweeps identify the highest
  stable throughput before rate-limit, memory, and recorder-pressure bounds;
- D1 rejects stale, conflicting, wrong-generation, and wrong-root receipts;
- one complete canary set restores from Aliyun into private staging;
- Phase 1 retention is unchanged before explicit Phase 2 activation; and
- R2 deletion remains solely controlled by the Cloudflare retention Worker.

## Retained design decisions

Carrack deliberately retains these proven ideas:

- statically compiled adapter kinds and explicit capabilities;
- strict root-confined, refuse-on-conflict remote paths;
- stable provider object IDs plus exact size checks;
- ordered 20 MiB parts within each unresumable multipart session, with bounded
  concurrency across independent sealed objects after throughput calibration;
- exact range response validation;
- full SHA-256 readback before claiming complete verification;
- zeroized access credentials; and
- no provider payload through a control plane.

Carrack owns its backup identities and control model. The `openlist-online/v1`
renewal endpoint is retained as an approved issuer because it is the only
production-proven path to Aliyun authority without an approved developer
application; it is a bounded remote endpoint, not a broker process or product
dependency.
