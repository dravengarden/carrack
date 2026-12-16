---
description: "Read the frozen Phase 1 interfaces before integrating generation, staging, scrub, retirement or budget work."
---

# V2 Phase 1 interface freeze

This is the Track A / Track B integration boundary for the planner-reviewed
Google-only canary design (Columbus Phase 1 plan v3.1, `33dbf820`, and the
subsequent B5 decision not to rebuild any V1 task authority object). It
specifies M1 interfaces, not a production authorization. M1 exposes the Rust
wire types and their encoders; the existing v2/v3 handlers still reject v4
inputs, and no scrub, generation commit, spending, or retirement authority is
opened. M2 implements the routes and migration below; M3 must review and
release the combined result. The Phase 1 budget is the later approved **soft**
target, not the earlier permanent budget-stop design.

The fixed Phase 1 dataset, archive, and physical root are all
`canary-v2-google-001`. The only sink is `gdrive-canary` (account
`gdrive-acct-1`, grant `gdrive-grant-1`, endpoint `gdrive-canary-eg1`). The
only temporary payload buckets are `carrack-example-v2-staging` and
`carrack-example-v2-ciphertext`. `R0` is the primary recovery pack. No
existing dataset is activated, cut over, or a source of deletion authority.

## 1. Wire formats and canonical identity (A, B1–B3)

- `PackMemberEncoding { codec, stored_bytes, stored_sha256: Option<String> }`:
  `stored_sha256` is lowercase SHA-256 of the bytes of one stored zstd frame;
  required for v4 zstd, absent for raw and for v3. Fields are serialized in
  declaration order, with `None` omitted. The encoding is no longer `Copy`.
- `FrozenPackManifest { wire_version: Option<u16>, expected_pack_bytes,
  expected_pack_sha256, members }`: `wire_version` is the first serialized
  field when present. v4 requires `Some(4)`, including an all-raw v4 pack.
  Absence retains the original v2/v3 inference and original canonical bytes.
  The wire version must agree with both header and trailer. Shared constants:
  `MEMBER_CODECS_V4_FORMAT_VERSION = 4`, `V4_PACK_FORMAT_REVISION =
  "carrack-raw-pack/v4"`, `V4_PACK_FOOTER_SCHEMA =
  "carrack-raw-pack-footer/v4"`, `MAX_V4_LOGICAL_PACK_BYTES = 16 GiB`.
  Existing v3 logical ceiling is 2 GiB; the physical/encoded ceiling stays
  bounded by the existing 1 GiB contracts. Manifest 15 MiB, request 16 MiB,
  footer 32 MiB, IDs 192 bytes and 65,536 members remain the M2 A6 bounds.
- `PackingPolicy.pack_format = Carrpkv2MemberCodecsV4` serializes as
  `carrpkv2_member_codecs_v4`. New fields `member_zstd_level: Option<u8>` and
  `extent_bytes: Option<u64>` are omitted when absent, including from the
  hard-policy digest projection. M2 requires both for a v4 policy (levels
  1 or 3, 64–512 MiB extents); canary uses 3 and 512 MiB. M1 rejects any
  explicit new packing control or v4 activation. Keep legacy policy digests,
  pack encoders, signed grant encodings, and CARRENC1 format unchanged.
- New v4 verification: Hawk natively verifies every decoded member and
  stored digest before staging; Crypto verifies the frozen whole-pack hash,
  header/trailer, and canonical footer against its frozen manifest, without
  zstd decode. M2 proves the v4 branch can build without `zstd-verify` and
  preserves v3's decoded verification. A4 extent identities, exact coverage
  and whole-file digest follow the reviewed plan; Track B owns their helpers.

Track B's shared `recovery_v2` types are the canonical encoders for the
checkpoint, object plan, inventory, replica manifest, commit attestation and
restore authority. Use compact UTF-8 JSON from the typed structs (field
order as declared; no pretty-printing, arbitrary map reserialization or
caller-supplied digest substitutions). Reject unknown fields. SHA-256
values below are lowercase 64-hex strings, byte counts and epoch ms are
checked unsigned integers in D1's exact integer range. Base64 carriers use
standard padded base64 of the exact canonical bytes (never base64 of
reformatted JSON). Use the shared Ed25519 signing/verification methods for
the canonical checkpoint and attestation; the schema identity is part of the
signed bytes. The key ID set digest uses existing
`key_id_set_digest_from_parts(archive_id, verifying_key, sorted_key_ids)`.

Object ordinals are canonical strings `D0`, `D1`, ... for data, and `R0`,
`R1`, ... for recovery, with contiguous numeric order within each role (no
leading zeroes). Canonical plans/manifests order data before recovery and
sort by numeric ordinal, not lexical sorting of the decimal suffix.
A data entry in `carrack-v2-data-object-plan/v1` uses these fields:

```text
ordinal, plaintext_sha256_hex, plaintext_bytes, wire_version,
member_range {first_member_ordinal, member_count, frozen_manifest_sha256_hex},
frame_manifest_digest_hex
```

`member_range` addresses the canonical generation member inventory (including
extents). Its manifest digest is SHA-256 of the compact typed
`FrozenPackManifest`. The full object plan in the freeze request is tagged
by `role: "data"` or `role: "recovery"`. The data entries carry the fields
above. Recovery entries carry `ordinal, plaintext_sha256_hex,
plaintext_bytes, wire_version, frozen_manifest_sha256_hex,
frame_manifest_digest_hex` (no data member range). Both kinds freeze the
frame-manifest digest because every subsequent seal grant must bind it.
`plan_binding_digest_hex` for an object is SHA-256 of that canonical full
plan entry, including its role. It is not an arbitrary caller identifier.

The prepared checkpoint (`carrack-v2-prepared-checkpoint/v1`) binds
`archive_id, dataset_id, generation_seq, predecessor_checkpoint_sha256,
logical_membership_root, namespace_root, physical_plan_root, key_ids,
key_id_set_digest, packer_revision, encoder_revision, native_verifier_revision`.
The first predecessor is 64 zeroes. Key IDs are sorted unique. The
membership root hashes the exact canonical frozen source manifest, the
namespace root hashes the canonical generation inventory JSONL (one compact
record followed by LF, including at EOF), and the physical plan root hashes
the canonical data-object-plan document reconstructed from the data entries
(no recovery entries or full-plan role tags). The signed checkpoint bytes
include the Ed25519 signature; `reserved_checkpoint_sha256` hashes those
exact signed bytes. Recovery packs contain the checkpoint, data object plan,
inventory, frozen source manifest, and native verification evidence, and
are built only after checkpoint signing. They do not occur in the checkpoint
that they contain.

## 2. HTTP conventions and generation routes (B4–B8, H)

In sections below `C` denotes `/api/v1/v2-cf-data-plane`, and `X` denotes
`/api/v1/executors/{executor_id}`. All `C` routes are Control operator-only
unless stated otherwise. Use the existing operator bearer injection per
call, never a token in arguments, a request document, or a log. Use the
existing executor signature/replay protocol for `X` routes. New operator
mutations accept `Idempotency-Key` and an `audit_reason` (8–512 printable
bytes); exact safe replay returns the original disposition, changed body
or incompatible live state fails with 409. All rows, scopes, ids, and
credential revisions are re-derived or checked by Control, not asserted
by the executor as authority. Unmatched ids or malformed JSON fail closed.
M2 must not create an alternate V1 dispatch or publication path.

| Route | Request body / query | Result and binding |
|---|---|---|
| `POST C/canary:bootstrap-identity` | `{dataset_id, audit_reason}`; exact configured canary only | `{source_id, dataset_id, catalog_id, archive_id, physical_root_slug, created}`. Idempotently create `src-canary-v2-google-001`, the dataset and `cat-canary-v2-google-001` from server-owned fixture shapes (`ai_tuning_routes.rs`). Reject differing preexisting rows. No V1 automation or task, backup set, or retention owner. |
| `GET C/google-migration-profile?sink_id=gdrive-canary` | Existing read-only route | Typed overrides: one required Google sink, one authoritative replica, approved lookup, permanent archive, deletion protection false, safety delay 60 s, warm TTL 0, 8 GiB staging, inventory 7 d and full scrub 30 d. This is not activation. |
| `POST C/generations:reserve-canary` | Existing `{dataset_id, generation_id, expected_activation_seq, expected_policy_digest_hex, reserved_checkpoint_sha256, namespace_root_sha256, logical_membership_root_sha256, key_backup_receipt_id, audit_reason}` | Existing response, `generation_seq=1`, `state=reserved`. Require the isolated canary capability (environment and D1 row) before first birth, plus active policy, exact key backup receipt and both failure domains, current clean keyring audit, active fresh sink, F2 admission. Missing capability returns 409 `canary_capability_required` without any durable generation, escrow or admission charge. The reservation trigger independently requires the capability row. No attempt or commit authority is manufactured. |
| `POST C/generations/{dataset_id}/{seq}:freeze-plan` | `{signed_checkpoint_b64, ed25519_verify_public_key_b64, object_plan, audit_reason}` | `{dataset_id, generation_seq, frozen_plan_digest_hex, object_count, estimated_cost_nano_usd}`. Verify the exact signed checkpoint bytes/digest, roots, Ed25519 signature and key-set digest against the reserved row, canonical data entries against the physical plan root, and all object bounds/ordinals. Store immutable complete plan and key in one D1 batch with the estimate. Re-freeze of a different plan refused. |
| `POST C/generations/{dataset_id}/{seq}:open-staging-task` | `{ordinals, audit_reason}` (ordered distinct plan ordinals, 1–25) | `{task_id, dataset_id, generation_seq, ordinals, deadline_ms, frozen_plan_digest_hex}`. Select only current ready `hawk` generation. One atomic task, matching selected placement and separate V2 spec (§3), 48 h deadline. No arbitrary caller executor/placement spec. |
| `POST C/generations/{dataset_id}/{seq}:commit` | `{replica_manifest_b64, commit_attestation_b64, commit_attestation_sig_b64, audit_reason}` | `{dataset_id, generation_seq, state, replica_root_sha256, counted_replica_set_digest, commit_attestation_sha256, committed_at_ms, proof_id}`. Verify all exact winners/evidence, byte-equal canonical manifest, signature with frozen key, and live D1 clock checks; commit and proof together. Identical attestation replay is idempotent. |
| `GET C/generations/{dataset_id}/{seq}/status` | No body; exact configured canary, seq 1 | Read-only, zero D1 writes: `generation` (reservation binding fields or null), `frozen_plan` (`frozen_plan_digest_hex`, `object_count`, `estimated_cost_nano_usd`, or null) and ordered `objects` with `active_attempts` (not `published`/`dead`), `open_staging_tasks` (not `committed`/`failed`/`cancelled`), `failed_staging_task_count`, `staging_winner`/`seal_winner` (published identity plus a live bare R2 HEAD only when no downstream winner exists) and `sink_winner` (the exact replica-manifest entry projection used at commit). Consumed by `v2-canary-run --resume`; never an attempt, grant or task. |
| `GET C/generations/{dataset_id}/{seq}/restore-authority` | No body | `carrack-v2-restore-authority/v1`: committed generation row, frozen verifying key/signer id, key IDs and digest, pinned sink/account/endpoint/drive/root/prefix, exact canonical replica manifest and commit attestation bytes (base64), signature and proof row. Never a token or key material. No authority is exported from an uncommitted generation. |

The preset is published/approved/activated through the existing
`dataset-policy-presets/v2-google-canary/revisions` and dataset policy APIs,
adding the explicit v4 packing policy. No V2 attempt before first-generation
reservation. All new attempt paths match the frozen object plan.

`carrack-v2-replica-manifest/v1` has one entry per plan ordinal in the same
order: `ordinal, role, plaintext_sha256_hex, plaintext_bytes, wire_version,
member_range_digest_hex` (SHA-256 of canonical member range for data; absent
for recovery), `key_id, provider_file_id, head_revision_id,
remote_object_name, encoded_bytes, cipher_sha256_hex,
frame_manifest_digest_hex, verification_mode, verified_at_ms`. For data,
the member-range digest commits the exact `FrozenPackManifest` digest in
that range. For recovery, the pinned whole-pack digest/length, frame
manifest, version, and member verification bind the recovery object. Names
are opaque, attempt-unique, and must match the configured prefix and parent;
filename matching alone is never recovery authority.

`carrack-v2-commit-attestation/v1` binds `archive_id, generation_seq,
predecessor_checkpoint_sha256, reserved_checkpoint_sha256,
replica_root_sha256, counted_replica_set_digest, committed_at_ms`.
`replica_root_sha256` = SHA-256 of canonical replica manifest bytes;
`counted_replica_set_digest` = SHA-256 of canonical sorted tuples
`[(sink_id, account_id, endpoint_generation, replica_root_sha256)]`.
Signer id is `ckpt-` plus the first 16 lowercase hex chars of SHA-256 of
raw Ed25519 public-key bytes. The proof uses `R0`'s provider file/revision,
cipher digest, bytes and the generation key; it uses the generation roots and
set digest, and **D1 live time** for `verified_at_ms`, not an old receipt time.
The attested commit time must be within 60 s of live D1 time, at or after
reservation and all original verification receipts. Keep original receipt
times in the manifest/evidence. Reject skew, root mismatch, missing or
extra ordinal evidence, and unverified first-generation claims. If the
existing 0116 proof guard does not admit the binding, stop rather than weaken
it. Cloud `.committed.enc` publication remains deferred; the separately
pinned offline exported authority is necessary for Phase 1 recovery.

### Generation and publication tables (0125)

These are additive; do not rewrite the existing generation, proof, winner,
keyring or retention-owner contracts. `G = (dataset_id, generation_seq)`;
`O = (G, ordinal)`. Existing attempts use `logical_object_id = ordinal` in
the canary, even though legacy non-canary fixtures use arbitrary logical
object IDs. Freeze `winner_scope_id = "staging"` for staging,
`"ciphertext"` for seal, exact `sink_id` for sink copy (`bucket` is sink
id for a sink attempt). This prevents parallel winner scopes for one object.

| Table | Key and permanent authority fields |
|---|---|
| `v2_generation_object_plan` | `O` PK; `role`, plaintext digest/bytes, wire version, frozen manifest digest, optional data member range and digest, frame-manifest digest, canonical plan-entry digest; exact generation FK. Immutable. |
| `v2_generation_signing_keys` | `G` PK; verifying key, signer id, signed checkpoint bytes/digest, physical plan root, complete frozen-plan digest. Immutable. |
| `v2_seal_publication_evidence` | `attempt_id` PK, exact `O`, key id, frame-manifest digest, plaintext digest/bytes, version, cipher digest/bytes, signed seal receipt digest, seal time. Immutable, same batch as published winner. |
| `v2_sink_publication_evidence` | `attempt_id` PK, exact `O`, sink/account/endpoint, grant revision, provider file id, head revision id, parent id, name, encoded bytes, cipher SHA-256, verification mode and original verified time, signed sink receipt digest. Immutable, same batch as published winner. |
| `v2_generation_commit_attestations` | `G` PK; canonical replica manifest and digest, canonical attestation and signature, signer id, counted set/root digests, exact proof binding. Immutable. |

No per-small-file rows belong in D1. Recovery inventory and native verification
evidence travel in the recovery packs. Use typed bounds for request/row size;
never shorten a manifest silently to make a commit fit.

## 3. B5 decision: separate V2 staging spec, existing lease mechanics

The approved B5 amendment is **not** a rebuild of `task_specs`. On the full
0124 SQLite schema, inserting a synthetic `tasks.task_kind='v2.stage'` row
and its selected `placement_plans` row succeeds; the normal leased and
renewed state transitions satisfy existing triggers without any V1 schema
change. These tables therefore remain shared, not a second general lease
engine. Reusing their lease lifetime/token hash and placement checks avoids
inventing an executor-controlled work authority.

`v2_stage_task_specs` (new 0125 table) has `task_id` PK/FK to `tasks`,
`dataset_id`, `generation_seq`, `executor_id`, `executor_generation`,
`deadline_ms`, `spec_kind='v2.stage'`, `spec_schema=1`, `spec_json`,
`spec_sha256_hex`, and `created_at_ms`. `spec_json` is the typed compact
object `{dataset_id, generation_seq, ordinals, plan_bindings}`;
`plan_bindings` is the ordered array of `{ordinal, plan_binding_digest_hex}`.
Its SHA-256 is the frozen task-plan digest and the placement input digest.
The side row is immutable and must bind the exact task, selected executor
and generation, plan ordinals and deadline; it cannot be altered to extend
a lease or select work. A V2 lease/renew checks the live task/placement,
executor generation and exact side spec. `tasks` and `task_attempts` retain
lease token hash, expiry and attempt authority. For any conflict, stop rather
than touch `task_specs` or its V1 dependents.

The external task protocol is unchanged:

- `POST X/tasks/{task_id}:lease`, `{lease_duration_ms}`; returns existing
  lease envelope with `task.spec` containing `{spec_kind:"v2.stage",
  spec_schema:1, spec:<typed spec>, spec_sha256_hex}`, `lease_token`,
  `attempt`, `server_now_ms`, `lease_expires_at_ms`, `frozen_plan_digest_hex`.
- `POST X/tasks/{task_id}:renew`, `{lease_duration_ms, lease_token}`;
  renew every 60 s and consume the returned live expiry, no extension beyond
  the task deadline. No lease token is persisted in plain text.
- Existing `:result` binds the attempt, lease and frozen plan to the terminal
  task report. A staging task is not acceptance of a pack/generation; only
  the server-side publication/commit routes do that.
- Default `:claim` never returns `v2.stage`; also reject this kind in legacy
  filtered claim paths (explicit lease by ID only). Other task kinds retain
  their original semantics and authority objects.

The `0084_backup_authority_split.sql:780-805` publication trigger and
`0095_generic_cloud_drive_recovery_catalog.sql:388-469,471-483` view and
lease trigger must stay byte-identical. SQLite's rename updates their table
references to the renamed table, so rename/create/copy/drop would break V1.
`ops/check-backup-authority-sqlite` now tests shared task/placement/lease
admission in a rolled-back local fixture, applies the Phase 1 migration to
a nonempty 0124 V1 fixture, compares all original `sqlite_master` definitions
(except additive columns on the V2-only cost rollup table) and every original
`task_specs` row, then runs positive and negative V1 publish and lease cases.
M2 adds the actual new side-spec/explicit lease/default-claim integration tests.

## 4. Staging, sealed grant, and copy interfaces (G2–G4, B6, H)

Existing `POST X/v2-write-attempts` uses the unchanged fields `attempt_id,
staging_pool_id, task_id, generation_seq, winner_scope_id, logical_object_id,
plan_binding_digest_hex, expected_dataset_id, dataset_policy_digest_hex,
object_name, incarnation_id, requested_upload_window_ms`. The canary supplies
both dataset/policy binding fields, `logical_object_id` is an ordinal in the
leased V2 spec, and the object plan dictates exact size/digest. Use pool
`apac-tokyo`, canonical attempt-only key and server-returned expiry.
`requested_upload_window_ms` is `clamp(ceil(bytes/C)*3, 15 min, 2 h)` in ms.
The attempt admission and occupancy charge are atomic with insert; caller
cannot choose another dataset or bucket. The server derives all late-write
and publication deadlines. Seal attempts use the reviewed 30-minute window.

| Route | Exact new or extended body/contract |
|---|---|
| `POST X/v2-write-attempts/{attempt_id}:register-upload-session` | `{upload_id, part_size_bytes, part_count}` immediately after the one CreateMultipartUpload, before part presign. Response `{attempt_id, upload_id, part_size_bytes, part_count, expected_plaintext_bytes}`. Exact active lease, immutable attempt/plan/key, 32–256 MiB reviewed geometry, ≤64 parts, exact tail. Identical registration may replay; another upload id or geometry is rejected. |
| `POST X/v2-write-attempts/{attempt_id}:presign` | Existing `{staging_pool_id, object_name, requested_ttl_ms?, operation}`. For canary `operation={kind:"upload_parts",upload_id,start_part,parts:[{part_number,content_length,sha256_hex,content_md5}]}`. `start_part` is the first requested number, 1–64; 1–8 contiguous parts, only actual final part shorter. `upload_part` and `complete_multipart` also check the registered session. `create_multipart` binds exact attempt key; `single_put` requires exact planned length and whole SHA-256. No extra/alternate session or unsigned key/header override. |
| Existing `:complete-upload`, `:abandon` | Unchanged bounded telemetry bodies. Not publication authority or occupancy release; even an ambiguous multipart completion retains all reservation bytes. |
| Existing `POST C/attempts` | Seal/sink attempts reuse the current typed body; exact ordinal, plan-entry digest, scope and generation are required. Crypto key is derived from configured bucket/canary slug, attempt and upload id. Sink key is an attempt-unique opaque name under `carrack-v2-canary-`, exact configured parent; no arbitrary caller bucket. Admission includes a copy's exact expected encoded bytes. |
| Existing `POST C/grants` with `operation:"crypto_seal_encrypt"` | Existing fields `attempt_id,archive_id,key_id,staging_bucket,staging_key,staging_etag,expected_plaintext_sha256_hex,expected_plaintext_bytes,expected_frame_manifest_digest_hex,ttl_ms?`; server binds each field to the plan/winner and supplies signed `expected_pack_wire_version=4`. Caller cannot choose an unsupported version or bypass the tracked grant. |
| Existing `POST C/grants` with `operation:"sink_copy_verify"` | Existing `{attempt_id,ciphertext_bucket,ciphertext_key,ciphertext_etag,cipher_sha256_hex,encoded_bytes,ttl_ms?}`. Bind exact canary seal winner and current sink grant revision, allow lookup only under frozen and current policy. |
| Existing Crypto `POST /api/v1/crypto/seal-encrypt` | Existing `{grant,object_kind?,frozen_manifest,frame_sha256s_hex,part_size_bytes?}`; signed version and manifest/header/trailer must match; exact signed 256 MiB profile. No unsigned profile upgrade. |
| Existing Byte-Mover `POST /api/v1/byte-mover/copy-and-verify` | Existing `{grant}` with signed sink scope; no local endpoint or credential override in production, 64 MiB Google chunks, pinned revision verification. |
| Existing `POST C/attempts/{attempt_id}:publish` | `{cipher_sha256_hex,encoded_bytes,crypto_seal_receipt?,sink_verification?,wall_ms?}`. Staging bytes/digest are the planned plaintext values and must be independently verified by Control via checksum or bounded full stream hash before a winner exists. Seal/sink require the verified digest-bearing signed receipt and store the exact B6 evidence in the same publication batch. |

Existing presign envelope fields and S3 create-only signing are unchanged.
Use registered geometry and renewed lease when clamping URL expiry to at
most now + 600 s; a wave is not implicitly final when it is only the current
batch's last part. The upload-session table `v2_staging_upload_sessions`
(`attempt_id` PK, exact bucket/key/incarnation, upload id, part size/count,
plaintext bytes/digest, registration time) is immutable; no new session may
replace it. M2 permits server-side streaming verification up to 1 GiB only
on the canary; legacy limits continue to fail closed. No staging winner
from client completion alone.

### Signed grant extension (M1 code)

`AttemptGrantPayload::CryptoSealEncrypt.expected_pack_wire_version: Option<u16>`
is omitted for legacy JSON and legacy signed bytes. When present, it requires
a tracked v2 envelope, one of wire versions 2–4, and appends to the existing
canonical v2 seal fields `LP("expected_pack_wire_version") || u16be(version)`.
`LP` = `u32be(UTF-8 byte length) || UTF-8 bytes`. The existing `None`
encoding adds **no** bytes, including no option-presence byte. M1 Crypto and
its Keyring DO deny an explicit version until M2 wires the verifier.

M3's config may enable only the exact canary-scoped `CARRACK_V2_CANARY_DATASET_ID`,
`CARRACK_V2_CANARY_TRACKED_GRANTS_ENABLED`, 256 MiB signed streaming profile
and 1 GiB verify cap in Control. Both global Tier-1 capability environment
flags stay false; the isolated M4 capability record is separate. Crypto accepts elevated parts only from
the reviewed Control-signed tracked v2 path. The existing global legacy
limits and all V1 contracts remain intact.

## 5. Keyring audit, Google enrollment, and scrub (C2, D2, D4, D6)

| Route | Body / exact scope |
|---|---|
| `GET C/keyring-cutover/attested-keys?archive_id=<id>` | `{archive_id,mode,cutover_epoch,keys}` with complete sorted metadata rows `{key_id,status,created_at_ms,attested_at_ms,issuer_pubkey_hex}` (not just active keys or counts). No legacy key rows, wrapped material, transport keys, tokens or plaintext keyring. |
| `POST C/keyring-audits` | `{archive_id, anchor, anchor_sha256_hex, control_key_id_set_digest_hex, crypto_drift_result, status, observed_at_ms, audit_reason}`. `anchor` is the externally byte-matched canonical C1 metadata object `{archive_id,key_ids,key_id_set_digest,ed25519_verify_public_key_b64,export_sha256_hex,anchor_seq}`. `crypto_drift_result` is the existing metadata-only `KeyringDriftReport` (null if transport/verification failed); status `clean|failed`. Control recomputes the complete attested ID set and digest, checks the current pinned issuer, exact escrow anchor/receipt and monotonic anchor sequence, and records freshness. Failed/absent/stale audit opens recoverable hold, critical alert. |
| `POST /api/v1/sink-accounts/google_drive/gdrive-acct-1/bootstrap` | Existing Byte-Mover admin route. Exact D2 body listed below, sealed credential fields only. |
| Existing `POST /api/v1/sink-accounts/google_drive/gdrive-acct-1:refresh` | `{refresh_op_id}` on the existing admin/interlock path, advances grant revision and hold epoch. Call before copy/scrub mint if token missing or <10 min remaining; no refresh during retirement committed/started states or pending fence transitions. The account's durable exclusive activity is reserved atomically with refresh intent before any network call and held through terminal K4 disposition. Reconcile exact terminal Control dispositions before any fresh provider probe; unresolved dispatched/expired operations require the recovery lane below. Never repeat an unknown provider exchange. Observe the current revision in the sink inventory/credential health API. |
| `POST /api/v1/sink-accounts/google_drive/gdrive-acct-1:recover-refresh` | Admin-only exact fresh consent for a dispatched operation lacking a candidate or an expired unresolved staged/promoted candidate. Body and sealing contract below. No OAuth refresh exchange in this route; resume the original K4 operation. Durable local recovery audit + existing signed Control transitions. |
| `GET C/scrubs?dataset_id=<id>&generation_seq=<seq>` | Per-object pinned revision, last lookup/full verification times and outcomes, due flags. No tokens or arbitrary provider listings. |
| `POST C/scrubs:issue` | `{dataset_id,generation_seq,ordinal,mode,ttl_ms?,audit_reason}`, mode `lookup|full`. Response `{scrub_id,grant,expires_at_ms}`. Dedicated read-only issuance from exact committed sink evidence, fresh account/revision and pinned verifier; ≤1 h TTL. Persist grant digest/identity before returning. Not a copy or repair attempt and not blocked by a budget hold. |
| `POST /api/v1/byte-mover/scrub-verify` | `{grant}`; routine Byte-Mover bearer. `SinkScrubVerify` only. DO `/do/gdrive/scrub-readback` validates signed grant, account/credential revision, exact folder and file/revision, and obtains the same exclusive account activity as copy and refresh (409 busy); lookup verifies metadata, full verifies pinned revision by native 4 MiB BYOB length/SHA. Returns `{receipt: SignedSinkScrubReceipt}`. No upload journal, writes, or credential export. |
| `POST C/scrubs/{scrub_id}:result` | `{receipt: SignedSinkScrubReceipt}`. Verify pinned verifier, exact issued grant and timestamp, current relevant sink/commit identity; store result and update the per-object schedule. Exact replay allowed, differing replay denied. Non-`ok` or inconclusive freshness keeps copies and opens `scrub_failure` hold. |

D2 production bootstrap body is strictly the existing closed shape:

```json
{
  "sink_id": "gdrive-canary",
  "grant_id": "gdrive-grant-1",
  "grant_revision": 1,
  "endpoint_generation": "gdrive-canary-eg1",
  "drive_id": "my_drive",
  "root_folder_id": "<created-canary-folder-id>",
  "oauth_issuer_kind": "native_oauth",
  "oauth_token_endpoint": "https://oauth2.googleapis.com/token",
  "oauth_client_id": "<enrolled-desktop-client-id>",
  "sealed_credentials_b64": "<sealed-refresh-token-and-client-secret>",
  "sealed_credentials_nonce_b64": "<random-12-byte-nonce>"
}
```

Provider/account come from the path. Do not include `provider_kind`,
`account_id`, `access_token`, `refresh_token`, `oauth_client_secret`, a test
API base URL, or any plaintext secret. The AAD is
`carrack-sink-bootstrap-v1:google_drive:gdrive-acct-1:gdrive-grant-1:1`;
encrypt exactly the DO's approved plaintext credential shape with its existing
AES-256-GCM wrapping key. Metadata and `drive.file` scope are pinned to the
canary folder and explicit prefix. Restore/bench use separate online consent
and never revoke the shared app grant. Exceptional full reads stay inside
the existing account credential boundary; no OAuth bearer is sent to a
stateless payload Worker.

### Scrub grant and receipt (M1 code)

`AttemptGrantPayload::SinkScrubVerify` is tagged `operation="sink_scrub_verify"`.
The v2 canonical domain and times are the existing grant prefix. Payload in
canonical order (strings LP, integers u64be):

```text
LP("sink_scrub_verify"), scrub_id, dataset_id, generation_seq, ordinal,
account_id, sink_id, endpoint_generation, grant_id, grant_revision,
provider_file_id, head_revision_id, remote_parent_id, encoded_bytes,
cipher_sha256_hex, mode
```

`SinkScrubMode` is `lookup|full`. Issued and expiry times are signed; TTL at
most `MAX_SINK_SCRUB_GRANT_TTL_MS = 3600000`. Scrub must not be consumed as a
tracked write grant by a copy, seal or unwrap endpoint. It always binds its
receipt to the exact signed grant digest. `SignedSinkScrubReceipt` is a
separate domain `carrack.cf-data-plane.sink-scrub-receipt.v1\0` with LP scrub
id, LP signed-grant digest, LP mode, LP `ok|missing|mismatch|inconclusive`,
`verified_at_ms` u64be, and the existing P-256 verifier pubkey/signature
fields in the JSON envelope. Verification requires exact grant digest,
scrub id/mode, issuer pin and receipt timestamp in the grant lifetime. No
successful scrub can substitute for a publication receipt. M2 stores the
exact outcome; a full read uses the pinned revision rather than an unrelated
current head. Weekly lookup, 30-day full ciphertext verification, quarterly
authenticated-decrypt offline drill: this is the approved Phase 1 cadence.

New tables: `v2_keyring_audits` (immutable archive/anchor seq+digest, observed
and expected set digests, drift outcome, verifier metadata/time, audit actor;
index for latest clean/failed per archive); `v2_replica_scrub_schedule` per
`(G,ordinal,sink_id,endpoint_generation)` with exact file/revision, next due,
last lookup/full receipt digests, times and outcomes; `v2_scrub_executions`
(scrub id PK, exact signed grant, digest, pinned verifier, mode, issuance /
expiry, nullable one-time result receipt digest/outcome/time). No scrub row
creates a cloud object or a generation proof. Clean audit freshness <36 h;
sink observation and credential health <24 h. The existing escrow receipt
and pinned-key fence remain required for encryption.

## 6. Temporary-copy retirement and fence (E2–E5)

No change to existing 0124 retention decisions; the source-retired query is
extended only for exact canary attempt fences.
The new, independent temporary-copy state machine is restricted to the
exact two V2 buckets and the armed canary. It does not authorize retirement
of Hawk sources, Google objects, or any V1/retention-owner change.

- `v2_temp_copy_retirements`: attempt PK, dataset/generation/ordinal,
  `class=staging|ciphertext|dead_orphan` (see E6 finding below), bucket, key,
  incarnation, exact ETag and bytes, bound hold/policy epochs, decision
  digest, nullable fence sequence until start, state, and transition times.
  Published identities bind 0124's immutable identity and the exact winner.
  Dead orphans bind a never-winning attempt and the exact post-window HEAD
  identity (absent HEAD is not a delete capability). Transition
  `candidate → retire_committed → delete_started → absent_confirmed`;
  pre-start `retire_committed → quarantined` or audited `:unretire`
  `retire_committed → candidate`. A started decision is irreversible; it
  cannot be unretired or have its pinned credential changed. Only the
  audited expired-token abandonment described below can close a started
  decision while retaining the object. Its externally acknowledged outcome
  allows a fresh candidate for a different decision, not a reversal of
  the recorded start. Keep occupancy for retained originals. Block new pins
  in committed/started/absent and for every previously logged start, and
  reject commit with live pins; extend `source_retired()` without removing
  its 0124 fence.
- `v2_temp_retirement_fence_log`: append-only `fence_seq` PK, unique
  `(attempt_id, decision_digest_hex)`, `event_kind=delete_start|abandon_started`,
  `prev_chain`, `chain_hash`, `created_at_ms`. An abandonment references
  the original start sequence exactly once and records the SHA-256 of its
  complete immutable retain observation as the decision digest. Both
  events are permanent. No append on pre-start unretire or quarantine.
  Sequence zero is the external empty
  log sentinel (zero hash, no D1 row). Chain hash is SHA-256 of the two
  concatenated raw 32-byte digests (previous chain hash and decision
  digest), encoded as lowercase hex.
- `v2_temp_retirement_authority`: singleton current epoch, nonce digest
  (not secret plaintext), audit metadata. Control env epoch/nonce must
  match it; the external live allowlist is an independently checked env var.
  `v2_temp_retirement_executor_lock`: singleton lease holder, expiry and
  durable last release/free time, CAS acquisition, 120 s maximum TTL. One
  worker advances a fence sequence at a time, at most four objects per tick,
  5 s bounded R2/D1 operations.

Phase 1 candidate eligibility is **after generation recovery proven**, with
committed generation plus live qualifying proof (both restore receipts
unexpired), every sink evidence, full scrub <24 h before retirement commit,
and fresh lookup of every exact pinned revision after the 660 s drain and
<30 min before delete start. Recheck complete existing hold/reference/lease
matcher, deletion protection, sink/keyring health, exact identity, no pins,
late-write window, and 60 s ciphertext safety delay. Wrong identity
quarantines before start, non-`ok`/stale/missing proof holds. Rebind changed
epochs only after the full eligibility check and no K4 interlock, restart
drain. `after_sink_copy_verified` is implemented and tested in M2 but
must stay disabled until Phase 2 approval and pinned immutable source.

`control/v2-fence.json` in the ciphertext bucket holds
`{state:"armed"|"disarmed",epoch,fence_seq,chain_hash}`. Initialize once
create-only (`If-None-Match: *`); every subsequent mutation is conditional on
its observed ETag. For a delete start, D1 appends one decision and advances
its row in the same batch, then the external fence PUT must succeed before
DELETE. Reconcile precisely one pending D1 append; mismatched/rewound log,
chain, epoch, or more than one unacknowledged append opens a fence hold.
After start only the exact object may be retried with complete live
eligibility and a valid pinned token; independently HEAD 404
before recording `absent_confirmed`. Never infer absence from a lost delete
response. No bucket list of arbitrary payload keys.

| Route | Body / result |
|---|---|
| `GET C/temp-retirement/status` | Read-only live fence contents and ETag, current D1 epoch/log seq+chain match, enabled dataset ids, executor lock/free time, state counts (including `delete_started`), outstanding holds; no nonce value. Bounded decision arrays: `pre_start_decisions` (attempt, decision digest, token expiry), `started_decisions` (also fence sequence, class, bucket/key, token revision and live/lookup-token-live flags), `quarantined_decisions` (`attempt_id,decision_digest_hex,bucket,physical_key`), `abandoned_started_decisions` (original decision/start sequence, abandonment sequence, previous token revision and completion time). Each array is limited to 49 entries; completion must use exact counts and reconcile further entries as necessary. |
| `POST C/temp-retirement:initialize` | `{epoch,audit_reason}`; only exact empty authority/log and empty configured dataset list, matching epoch/nonce bindings, create-only initial fence. Audited. |
| `POST C/temp-retirement:disarm` | `{expected_epoch,expected_fence_seq,expected_chain_hash,audit_reason}`; conditional PUT of disarmed live fence with same head, no new delete start. Operator must also overwrite env DATASETS=`[]`, EPOCH=`0`, disable old external GC and delete only the new nonce secret during the approved disarm procedure; wait for status gate. |
| `POST C/temp-retirement/status:reconcile` | `{audit_reason}`; completes exact pending external fence transitions, reconciles exact started decisions by confirmed HEAD absence; allowed while disarmed, never issues a delete or new start. |
| `POST C/temp-retirements/{attempt_id}:unretire` | `{expected_decision_digest_hex,audit_reason}`; only from `retire_committed`, drops the pre-start fence, no log append. Historical logged-start pin/source fences remain. Refuse after `delete_started`. |
| `POST C/temp-retirements/{attempt_id}:abandon-started` | `{expected_decision_digest_hex,expected_start_fence_seq,audit_reason}` and stable Idempotency-Key. Require the exact disarmed, reconciled fence; empty allowlist, disabled legacy GC, 120 s drained lock. For present objects require an exact original HEAD and either a published staging/ciphertext started row whose pinned token is expired or has ≤10 min lifetime, or an exact dead, non-winning orphan with no token pin. The retain event records the class and exact original identity (null token fields for dead orphans). Append a retain event and durable disarmed transition together, CAS the external fence, then atomically close the old start (candidate for a new decision, occupancy retained). Result `{fence,...,abandonment:{attempt_id,outcome,started_fence_seq,started_decision_digest_hex,abandonment_fence_seq,abandonment_digest_hex,deleted:0}}`. If already HEAD absent, use the original absence reconciliation and return `{attempt_id,outcome:"absent_confirmed",deleted:0,fence}` without a fabricated retain event. An abandonment outcome is `retained` or `absent_confirmed`. A changed identity refuses recovery. |
| `POST C/temp-retirement:rearm` | **Forward recovery only.** `{previous_epoch,epoch,expected_fence_seq,expected_chain_hash,audit_reason}`; require the exact disarmed live head (or its single reconcilable start append), no pending transition, empty allowlist, lock free ≥120 s, new matching epoch/nonce. Conditional PUT with durable transition; existing started decisions may survive forward rearm, with all live checks still required before physical deletion. Do not rearm a rewound or mismatched log. Zero started decisions is required for rollback/Time Travel, **not** for forward rearm. |

M3 initializes with dataset allowlist empty. M7 arms only the canary by
setting the allowlist, after the two offline drills and full Google scrub;
no production operation is authorized at M1/M2. Disarm and confirm the full
status gate before any rollback beneath the new issuer or D1 Time Travel.

### E6 GC finding (M1)

The existing GC planner (`cf_data_plane_gc_reconciler.rs:151-290`, migration
`0117_v2_cf_data_plane_attempts_and_gc.sql:523-625`) requires dead, unpinned,
unreferenced, non-winning attempts with complete holds checked; it does
**not** require a retention owner. However, its execution uses the general
`resolve_bound_r2_bucket` (`cf_data_plane_attempts_routes.rs:216-260,
3681-3705`), which can resolve other explicitly configured V2 regional
staging buckets, and the existing authorize/execute routes have no exact
canary dataset + canonical Tokyo-key allowlist. They are not an exact E1
fence. Under the plan's E6 conditional branch, implement **`dead_orphan`**
in the new retirement mechanism rather than enabling that broader GC lane
for Phase 1. Keep the old external GC fence disabled for this rollout;
no winner or unrelated bucket can qualify. A dead orphan requires expired
late-write window plus drain, exact attempt key, no winner/pin/reference or
applicable hold, exact post-window object identity and the same external
fence protocol, and releases occupancy only under F5's confirmed absence
and one-day multipart lifecycle rule. This is not retirement of an
unproven published generation. M2 tests wrong-bucket/noncanonical/winner
rejection and interrupted-decision reconciliation.

## 7. Budget and occupancy (F2–F5)

The soft rollout target is approximately USD 1, with new admission stopped
at measured/estimated spend plus outstanding estimate **≥ USD 0.80**;
canary stop threshold USD 0.05. Critical alert + recoverable scoped hold,
not an irreversible billing fence. Small overruns are accepted by the
reviewed plan. Never write `v2_rollout_budget_stop`. No invoice-rounding
proof or one-use execution-slot mechanism is required. Keep cleanup,
scrub results, receipt and reconciliation lanes open under budget holds.

`v2_spend_ledger` is the durable operation estimate and reconciliation log:
unique entry id, scope/dataset/generation, operation/attempt or scrub id,
UTC day, entry kind (generation estimate, operation estimate, daily actual),
integral meter document, tariff id, checked integer nano-USD, observation
or issue time and source sample digest where applicable. Freeze-plan stores
the conservative complete-plan estimate with 2% retry reserve, full
readback fallback, ledger writes and 7 days at the generation occupancy
ceiling `min(8 GiB, 2*stored+1 GiB)`. Operation estimates consume outstanding
projection rather than double-counting the initial generation estimate;
reconcile each day with max(estimate, attributable actual), no negative
credits, drift >25% alerts. Shared Control/D1 usage is estimated, not
attributed from undifferentiated V1 traffic. Retain source sample digest;
missing measurements are not zeroes. All 17 existing price-meter names:

```text
r2_class_a_ops, r2_class_b_ops, r2_standard_daily_peak_byte_days,
worker_cpu_ms, worker_requests, do_requests, do_duration_gb_ms,
d1_rows_read, d1_rows_written, d1_storage_byte_months, do_rows_read,
do_rows_written, do_storage_byte_months, log_ingested_bytes,
log_retained_byte_days, queue_ops, r2_egress_bytes
```

`v2_admission_holds`: hold id PK, scope `global|dataset`, nullable dataset
for global only, `kind=budget|keyring_audit|sink_health|scrub_failure|
v1_regression|retirement_fence`, reason, opened/cleared time and actor.
At most one active hold for a kind/scope; audited opening/clearing, critical
alert plus `alert_delivery_outbox`. Clearing a hold alone does not bypass
live admission conditions. Cron applies the same threshold/freshness
checks. `v2_occupancy`: one row per attempt, exact bucket/key/incarnation,
dataset/generation/ordinal, reserved bytes (plaintext for staging, full
CARRENC1 encoded bytes for ciphertext), state, reservation/release time
and absence evidence. D1 atomic charge, no oversubscription at 8 GiB,
retaining both copies while required. Use the smaller generation ceiling
above when applicable. Never debit external Google payload against R2
occupancy; it does not free an R2 reservation either.

| Route | Body / result |
|---|---|
| `GET C/rollout-budget` | Existing report extended with tariff/baseline and daily/all-time attributed spend, outstanding estimates, all meter totals, canary subtotal, holds, admission disposition and occupancy. |
| `POST C/rollout-budget:reconcile` | `{utc_day,observed_at_ms,source_sample_sha256_hex,baseline_sha256_hex,actual_meters,audit_reason}`. `actual_meters` uses the 17 names above, attributable observations only (omit unavailable values); never replace shared estimate by an unobserved zero. Idempotent on exact day/sample, append new observation on changed sample. Returns updated daily/max spend and holds/drift. |
| `POST C/admission-holds:open` | `{kind,scope,dataset_id?,reason,audit_reason}`; audited exact recoverable hold id/disposition. |
| `POST C/admission-holds:clear` | `{hold_id,audit_reason}`; recheck the condition, audited closure, no authority for other scope. |

F2 admission applies to reserve, freeze, open-staging-task, exact staging
attempt creation **and presign**, seal/sink creation and grants. Only fixed
canary, no blocking holds, current complete keyring audit <36 h and sink
health <24 h; budget below both stops. Bind every admission to the live
state inside the relevant write precondition. Unsupported legacy production
dispatch remains closed. Cleanup/verification evidence is not blocked by
budget. A published staging reservation releases only on exact absent HEAD,
ended late-write window and empty `ListMultipartUploads` for the exact key
(using existing staging parent credential, not new ciphertext S3 credentials).
Published ciphertext uses the seal receipt's completed session plus HEAD
404. Failed/dead/abandoned or unregistered sessions release only after HEAD
404 and late-write end plus one day. Lost Complete is not a release. Keep
all reservations on unknown or mismatched observations.

## 8. V1 protection and integration gates (G5–G6)

`GET X/v1-health` is executor-signed and read-only, no operator bearer. It
returns `server_now_ms`, `reconcile_telemetry_age_ms` (null means missing),
`v1_automation_failures_2h`, `oldest_queued_v1_task_age_ms` (zero if none),
and `v1_deadline_at_risk_count`. Count only V1 work; do not count normal
running automation as failure. Both queue signals count only unleased
queued V1 tasks (`pending`, `retry_wait`): the age of the oldest eligible
one, and those whose deadline is within 1 h or already passed. Parked
`blocked`, resting `verified`/`output_uploaded` and leased/running tasks
are not starved work. The client applies G5: stale telemetry
>15 min, oldest queued V1 task >30 min, deadline at risk, local PSI/free
space bound ⇒ pause; five clear minutes to resume; actual V1 failure ⇒
cancel V2 uploads within 5 s, abandon and open a recoverable regression
hold. Existing V1 jobs/leases are not changed or restarted. Capture G6
historical identity/digests, head revision and accepted lineage; permit
valid monotonic V1 advancement, reject regression. Compare baseline
`task_specs` row bytes across migration, with the schema preservation gate
in §3. New canary objects never confer retention ownership.

M1 acceptance: legacy v2/v3 wire and signed bytes remain unchanged, all
consumers compile and legacy fixtures pass, unsupported new wire and policy
variants fail closed, shared staging task/placement contract and exact V1
schema upgrade/regression tests pass. M2 must implement the review plan's
memory, geometry, plan binding, escrow, commit, scrub, hold, retirement,
budget and restore tests. `nix develop -c just verify-compact` must be green
on the integrated main revision before release. Do not run executor-owned
reviews, deploy, change bucket lifecycle or start the canary in M1/M2.

## 9. Track A implementation and local acceptance

Migration 0125 extends only V2 authority. The migration test upgrades a
nonempty production-shaped 0124 SQLite database, compares existing V1
schema SQL and `task_specs` rows, and exercises existing V1 publication
and lease transitions again. The separate V2 staging specification needs
no rebuild of the existing task specification table, view, or trigger.
The production-shaped synthetic canary check additionally exercises the
frozen plan projection, a live Hawk lease and renewal between multipart
waves, CAS budget admission, occupancy reservation and lost completion,
publication evidence, a delayed 0116 proof using the live D1 clock,
scrub result projection, holds/pins, drain epochs and irreversible delete
start. These are local fixtures, not custody or production restore
evidence.

`ops/check-v2-phase1-fence-worker` runs the actual Rust Wasm executor with
local Workerd, D1 and R2. Its cases cover exact-key identity quarantine,
D1 rewind, create-only fence initialization, conditional fencing,
disarm, first physical delete, an interrupted D1 append one ahead of the
external head, and HEAD-only reconciliation after an interrupted delete.
Sentinels in both local buckets prove that an unrelated object is not
touched. The execution route never lists a whole bucket. The one permitted
inventory operation is a server-only exact-key multipart prefix check in
the staging bucket; it is fail-closed on truncated or unknown responses.

The recovery-proven retirement mode is the sole Phase 1 mode. The
early-mode predicate additionally requires an exact immutable source pin
retained through commit and drills; no Phase 1 route or environment value
selects that mode. Every published staging winner must reach confirmed
absence and release its occupancy before a ciphertext winner is eligible.
The pre-existing 0124 committed-delete executor retains
its authority and is not repurposed. A dead orphan is never a publication
winner and releases occupancy only after exact absence and its additional
one-day lifecycle drain.

The budget projection and the append-only daily observation ledger use
integer nanodollars. Clearing a hold is an audited conditional mutation;
a concurrent budget/health/scrub change or a changed retirement decision
cannot return a successful stale mutation. No new permanent-stop record
is written. SinkAccountDO retains the OAuth boundary and allows only
one canary copy or pinned revision scrub at a time, with structured quota
failures and a conservative daily 300-create/700-GiB limit. The full
scrub uses a bounded native 4 MiB BYOB digest stream; lookup never treats
an absent SHA-256 or revision as success.

These local checks do not arm retirement, change bucket lifecycle rules,
activate credentials or policy, or authorize canary admission in a live
environment. Actual key custody, Google enrollment, production placement
measurement, generation backup, offline drills and temporary-copy
retirement remain the ordered M3--M7 milestones.

### A6 measured local memory gate

The edf1977 shared v4 writer/verifier and Track A Crypto wiring were tested
with the actual largest writer-admitted manifests, not reduced stand-ins.
The complete request wrapper passed the separate 16 MiB bound. With local
Workerd V8 old-space 48 MiB, semi-space 4 MiB, sampled allocated JS heap +
backing storage + embedder heap never exceeded 82,569,674 bytes (78.75 MiB).
Each seal streamed two full 256 MiB parts and one final short part, including
the ETag-pinned complete ciphertext readback. Both the default legacy-
compatible build and the build without `zstd-verify` reproduced the native
reference ciphertext digest exactly.

| Distribution | Members | Canonical manifest bytes | CARRENC1 bytes | Default peak bytes | No-zstd peak bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| 192-byte IDs, all zstd | 29,732 | 15,728,380 | 626,665,842 | 80,996,661 | 81,258,656 |
| Shortest IDs, mixed raw/zstd | 52,764 | 15,728,600 | 666,019,834 | 81,125,472 | 82,569,674 |

The repeated runs measured full request wrappers of 15,769,796 and
15,772,562 bytes, respectively. All eight seals reproduced the same two
native reference ciphertext digests. The observed local process CPU
range was 1,560--1,660 ms per synthetic pack.

These are local isolated memory measurements, not Cloudflare billed CPU or
Tokyo placement results. The process RSS includes emulator/runtime overhead
and is reported separately. No 8 MiB fallback is needed. The 15 MiB shared
bound and v2/v3 compatibility remain unchanged. Run
`nix develop -c ops/check-crypto-v4-memory EVIDENCE_DIRECTORY` to repeat.
The exact canonical Control route harness
`ops/check-v2-phase1-generation-worker` uses the same shared signature and
authority encoders as Hawk, with synthetic metadata only. The repeated
live-clock proof test committed 6,571,084 ms after the original sink
receipt, exported and reverified the canonical offline authority, and
exercised signed scrub results and a recoverable hold.

### M3 round-1 hardening — consumer contract

The fixed canary generation admits 2–24 total objects (including R0), at
most 2 GiB stored plaintext across the full plan, level-3 member zstd and
512 MiB extents. Each staging task names at most 24 distinct ordinals.
The `carrack-v2-stage-result/v1` report is closed: `{receipts:[{ordinal,
attempt_id,bucket,key,etag,pack_bytes,pack_sha256,frame_manifest_digest_hex,
r2_class_a_ops_attempted}],v1_regression}`. The ETag in each receipt and in
Control's signed grant is **bare**. S3 CompleteMultipartUpload still receives
the HTTP-quoted part ETags. Success has the complete ordered task receipt
set, canonical JSON Value SHA-256 as receipt digest, and
`v1_regression=false`; failure carries the ordered completed prefix and no
receipt digest. Control finalizes the task only from independently accepted
matching staging winners; result replay can return either
`output_uploaded` or `committed`. Neither state counts as V1 placement load.
An accepted lease-bound failed staging result with `v1_regression=true`
atomically records the dataset-scoped durable V1-regression hold, an
observation keyed by task/attempt and a critical alert in the result
transaction. A rejected or mismatched result cannot open this hold;
exact result replay does not duplicate it. This is an additional safety
backstop, not a replacement for Hawk immediately submitting its operator
regression hold even if local evidence persistence fails.

For a tracked v4 Crypto `/api/v1/crypto/seal-encrypt` request, include
`object_plan_entry`: the exact typed `ObjectPlanEntry` from the frozen
full plan, including its role tag. Its canonical digest must equal the signed
`plan_binding_digest_hex`; its manifest commitment must equal the supplied
canonical `frozen_manifest` SHA-256. Legacy requests omit the field.

Keyring clean audit responses include `key_backup_receipt_id` and
`export_sha256_hex`, the exact immutable escrow accepted by Control.
Reservation must name that receipt. If the local anchor is missing,
corrupt, unreadable or fails validation, post the audited
`admission-holds:open` request with `kind=keyring_audit`, dataset scope
and the exact canary dataset. New observations use a new durable
Idempotency-Key; retry only the exact observation. Each response includes
`observation_id`; an already-closed observation is 409, not a new active
hold. Clearance requires a later exact clean audit by Control's recorded
time, including after repeated failures during one open hold. The keyring
audit timestamp permits at most 15 seconds forward skew.

A new scrub execution needs a new persisted Idempotency-Key, including when
repeating the same ordinal/mode/reason. An exact still-live issue replay
returns the same grant; a terminal/expired issue returns 409
`scrub_execution_closed`. Unresolved prior execution for the same
ordinal/mode returns 409. On transport ambiguity, invalid signed mover
receipt, or ambiguous result submission, POST
`/api/v1/v2-cf-data-plane/scrubs/{scrub_id}:inconclusive` with the normal
operator auth and a stable Idempotency-Key, body `{"audit_reason":"..."}`.
The response is the actual immutable disposition (including a previously
accepted success); otherwise Control atomically records
`outcome=inconclusive`, `result_origin=control_inconclusive`, and a hold.
The signed-result route reports `result_origin=signed_receipt`.
Expired unresolved executions are reconciled by Cron. The latest issued
execution, not an older schedule success, determines qualification.

For POST `/api/v1/v2-recovery-receipts`, the exact canary restore receipts
require a closed `drill_evidence` object with these fields (other archives
and key-escrow receipts omit it):

- `schema="carrack-v2-drill-evidence/v1"`, unique `run_id`,
  `authority_sha256_hex` (exact exported canonical authority bytes),
  `custody_failure_domain` ("falcon" for API, "macbook-air" for local),
  `authority_escrow_sha256_hex`, `keyring_escrow_sha256_hex` (actual age
  ciphertexts supplied from that custody source),
  `keyring_export_sha256_hex` (exact accepted generation escrow),
  `offline_evidence_sha256_hex` (unique immutable evidence of isolation,
  actual inputs and verified restored output),
  `offline_started_at_ms`, `offline_completed_at_ms` (after commit,
  completion within 24 hours of submission), `input_only_filesystem=true`,
  `private_network=true`, and `restored_membership_root_sha256_hex`
  (exact committed logical membership root).
- API mode additionally includes `fetch` =
  `{"schema":"carrack-v2-fetch-evidence/v1","consent_id":...,
  "authority_sha256_hex":...,"completed_at_ms":...,"revisions":
  [{"ordinal":...,"provider_file_id":...,"head_revision_id":...,
  "cipher_sha256_hex":...,"encoded_bytes":...}]}`. The non-secret unique
  consent ID starts with `gdrive-restore-online-` plus at least 16 safe
  identifier characters and equals the top-level `grant_id`. All revisions
  are in exact replica-manifest order; completion is after commit and before
  offline execution. `fetch_evidence_sha256_hex` is SHA-256 of compact
  recursively key-sorted JSON (the canonical `serde_json::Value` encoding
  of the fetch document). Local mode omits both fetch fields and uses no
  grant ID. Never put access tokens in this evidence.
- The immutable operator attestation must describe actual fetched/verified
  bytes, independently copied custody inputs and the completed isolated
  restore, not a label chosen after an arbitrary local drill. Control
  recomputes the canonical authority and checks every revision, exact proof,
  unique run/consent/evidence and custody binding. The caller's required
  `expires_at_ms` equals `offline_completed_at_ms + 7776000000`;
  Control stamps the accepted receipt with exactly 90 days from its D1
  verification time. Post a fresh receipt and consent per distinct API drill.

Retirement status additionally exposes non-secret `configured_epoch`
(integer or null), `nonce_configured` (boolean), and
`legacy_external_gc_disabled` (true only for explicit false). Rollback
requires explicit epoch zero, no nonce binding and legacy GC disabled in
addition to disarmed exact fence/log, empty dataset allowlist, 120-second
lock drain and zero started deletions.

### M3 round-1 retirement and enrollment hardening

For M4, keep both global Tier-1 capability flags false. The fixed canary
has its own environment fence `CARRACK_V2_CANARY_TRACKED_GRANTS_ENABLED=true`
and a one-time operator capability record. Before any generation or attempt,
after clean exact keyring and healthy Google enrollment, POST
`C/canary-capabilities:enable` with `{"audit_reason":"..."}` and an
Idempotency-Key. GET `C/canary-capabilities` reports the effective isolated
enablement. Neither operation mutates the Tier-1 freeze/capability state.
Generation reservation and tracked grant issuance require the isolated
capability both in their handlers and at the atomic D1 authority boundary.
An early reservation refusal leaves no durable birth, so the single-use
capability ceremony is never stranded. V4 policy activation is canary-only;
preview and old formats are unchanged.

Temporary-copy eligibility uses the full conservative 0117 hold/reference
matcher (unknown task/artifact/copy identity is not permission to delete).
Published copies require the exact cloud API proof, independently bound
unexpired API and local-directory drills, and the latest accepted full scrub
of every pinned revision. A missing precommit/initial-full prerequisite is
normal preparation, not a scrub failure. The safety delay and 60-second
floor start at the later of upload verification and recovery qualification.
An unresolved or failed later scrub suspends prior success. Before **every**
physical DELETE, including a retry after an irreversible append, Control
checks the same live eligibility, newest post-drain lookup, exact R2 identity,
token reservation, lock and external fence. Lost eligibility retains any
present object. HEAD-only absence reconciliation does not authorize DELETE.

A retirement wave is bounded to four newly committed decisions, with at most
four eligible in-flight decisions at a time; individually blocked rows do not
steal all future work slots. The 24-object generation ceiling makes a complete
one-per-minute lookup lane fit in the 30-minute freshness window. Control
also validates a live metadata-only observation from
`GET /api/v1/byte-mover/canary-retirement-readiness` (routine authenticated,
the fixed account only): account, sink, endpoint, root, grant revision,
access-token expiry, busy disposition, observation time. Require at least
50 minutes of verified access-token lifetime at retirement commitment.
Reserve a HEAD-only dead-orphan occupancy reconciliation slot and rotate
other inspected rows durably. One-day dead-orphan release also requires
empty staging multipart inventory for staging keys.

If a pre-start wave cannot finish within its token reservation, disarm the
external fence, set the allowlist empty, confirm no pending transition and
the executor lock is drained. `status.pre_start_decisions` gives exact
attempt and decision digests. Use the audited `temp-retirements/{attempt}:unretire`
for each exact pre-start decision; never use it for a started decision.
If a surviving **started** object loses recovery authority, retain it.
If an extended outage exhausts the pinned access token (or it has at most
10 minutes remaining), or a started dead orphan cannot proceed because live
Google health or another eligibility predicate is unavailable, use the
audited `:abandon-started` route defined in
section 6 with the exact `started_decisions` identity, the disarmed reconciled
fence, empty allowlist, disabled legacy GC and a 120-second drained lock.
It never issues a DELETE. A still-present matching HEAD produces an
append-only retain event and a restartable disarmed external CAS.
The original start, decision and token pins are immutable history; K4
stays blocked until acknowledgement completes the old start's disposition.
Occupancy is retained and the row becomes a candidate for a **new** decision,
without reopening historical source pins. Confirmed absence uses the
existing absence authority; a mismatched or unknown HEAD retains the
object and refuses recovery.

Only when no `retire_committed`, `delete_started` or pending fence
transition remains may K4 refresh. Re-arm with a new epoch/nonce.
An abandoned **published** candidate requires fresh exact full scrubs of
every object, issued after completed abandonment and accepted under a
newer successfully cleared K4 revision. The signed full-body qualification
is durable through later audited refreshes, while the exact immutable
object pins, latest successful receipt, 24-hour freshness, live escrow,
recovery qualification and all holds still apply. If the full scrubs take
more than ten minutes, another audited K4 refresh can supply the new
50-minute token reserve without discarding valid full scrubs. The new
decision, 660-second drain and post-drain lookups must bind the current
revision. Dead orphans continue to require their complete ordinary live
dead-copy eligibility, with no fabricated token or full-scrub evidence.
An old start can never be resumed or rebound after recorded abandonment,
and its historical pin fence remains permanent.

Disarm, forward rearm and started abandonment serialize through the retirement executor lease.
A durable pending transition binds the previous external ETag and exact
target head before a conditional R2 write. All physical deletion is fenced
while pending. Retrying the identical action or
`temp-retirement/status:reconcile` completes either exact interrupted side;
a one-entry pending append is acknowledged while disarmed. Status exposes
`pending_transition` (or null); a completed forward rearm can leave
irreversible started decisions, which are never erased or blindly deleted. An
expired crashed lock is free from its actual expiry time. Rearm atomically
requires a 120-second free period, an empty allowlist and the new exact
epoch/nonce. Rollback still requires **zero** started rows, the exact
disarmed fence and all configuration checks above. Use a new execution
Idempotency-Key for a distinct status reconciliation.

A quarantined pre-start row can return to candidate only through audited
POST `C/temp-retirements/{attempt_id}:resolve-quarantine` with
`{"expected_decision_digest_hex":"...","audit_reason":"..."}`, while
disarmed and with a fresh exact HEAD matching the original pinned identity.
Unknown or changed objects remain held. Resolution never deletes anything.
Discover the exact required attempt/decision and key from
`status.quarantined_decisions`; the quarantine audit records the attempt,
expected identity and observed HEAD, not just a hold message.
Fence-hold clearance requires exact reconciled state, no pending transition
or unresolved quarantine, and no unknown started object identity.

The canary Google bootstrap accepts revision 1 and exact replay only (all
destination and OAuth client metadata and sealed credential values match).
Later credential promotion uses the existing audited refresh interlock.
The copy activity is reserved before quota charging, and its unique per-call
nonce remains exclusive through final verification/receipt disposition.
Init errors release only the exact invocation; ambiguous init retains its
guard until terminal init or expiry. Terminal mover errors invoke the same
grant-authenticated release lane. The same durable account-activity
singleton excludes **all** simultaneous copy, scrub and refresh operations.
Refresh intent reserves it in the same DO SQLite statement before any
Control/provider await; only its own durable `cleared` or
`fenced_aborted` phase releases it. No timeout or unrelated activity release
can remove an ambiguous refresh reservation. Concurrent retries of the
same refresh are rejected; after interruption retry the exact
`refresh_op_id` to reconcile K4, never repeat an unknown provider dispatch.
Control's exact matching terminal disposition is reconciled before any
fresh provider probe, even when the local promoted token is expired. A
cleared replay returns its historical probe time, not a new health claim.
A pre-dispatch Control abort can close only the matching undispatched
local intent. Migration 0125 prohibits closing a dispatched canary
interlock merely by fencing it aborted; non-canary interlocks are
unchanged.

For an unknown dispatch or expired unresolved candidate, retain the
non-expiring activity reservation. With separately approved fresh OAuth
consent for the original client and Google user, use the exact canary
admin-only `:recover-refresh` route. It accepts:

- `refresh_op_id`, new stable `recovery_id`, and
  `expected_base_grant_revision` (the original operation's base, not a
  provisional local promoted revision);
- `expected_permission_id` from the original enrollment evidence,
  `expected_root_folder_id`, `expected_oauth_client_id`, and
  a non-secret `audit_reason`;
- `sealed_credentials_b64` and `sealed_credentials_nonce_b64` only
  (AES-256-GCM with the existing `CARRACK_SINK_TOKEN_WRAP_SECRET`,
  fresh 12-byte nonce). No unsealed token or client secret field is allowed.

The authenticated plaintext is a closed JSON object
`{refresh_token,access_token,access_expires_at_ms}` from new consent.
The access expiry must initially be greater than ten minutes away and
at most 61 minutes away. AAD is the following UTF-8 fields separated by
single NUL bytes, without a trailing NUL:
`carrack-sink-refresh-recovery-v1`, `google_drive`, `gdrive-acct-1`,
`gdrive-grant-1`, `gdrive-canary-eg1`, the decimal base revision,
refresh operation ID, recovery ID, permission ID, root folder ID,
OAuth client ID. Use the existing secret-input custody; never put tokens
or the wrapping key on argv or in logs.

Only the account DO opens the envelope. The immutable destination and
original OAuth client/issuer are unchanged. Bounded read-only Google
probes establish the provider permission ID and ownership of the bound
My Drive folder; once pinned the provider principal cannot change.
The DO records a permanent non-secret recovery event (including reason,
identity, operation, prior phase and digest of the exact sealed request)
in the same SQLite statement as candidate replacement. For a locally
promoted but unresolved operation it replaces credentials at the exact
provisional revision. The ordinary signed K4 promotion/clearance then
resumes; only terminal acknowledgement releases the reservation.
If interrupted, replay exactly the same recovery envelope or normal
refresh ID to reconcile the staged/promoted candidate. If that candidate
expires before clearance, a new authorized consent and recovery ID is
required. No unknown refresh exchange, automatic timeout, bootstrap
override, or arbitrary account/credential rebinding is permitted.
Canary account status/readiness additionally exposes `active_refresh`
(null or `{refresh_op_id,phase,base_grant_revision,promoted_grant_revision}`)
from the durable activity owner, and `last_refresh_recovery` (operation,
recovery ID, exact request digest, base revision, prior phase and probe
time), with no credential material. Recover the
same ID from this metadata if the originating client lost its journal.
For a provider storage quota hold, the audited admin-only
`POST /api/v1/sink-accounts/google_drive/gdrive-acct-1:clear-storage-hold`
accepts `{"grant_revision":N,"audit_reason":"..."}`. It performs a bounded
read-only Google storageQuota probe, requires the current exact credential
and at least 1 GiB available headroom, records the observation, and clears
only the unchanged storage hold (not daily caps or rate-limit pause).
