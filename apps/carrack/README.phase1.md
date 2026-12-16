# Carrack V2 Phase 1 Hawk tools

This is the Hawk implementation of the M1 interface in
`docs/design/v2-phase1-interfaces.md`. It is **not** a deployment or production
authorization. M2 uses only local fixtures and independent golden vectors.
No command changes V1 jobs, ownership, retention, or credentials. The
remaining milestone approvals, V1 invariant checks, worker release, budget
admission and external custody actions still belong to the reviewed plan.

## Preparation and staging

Run all fixture copying, pack creation, native verification and staging under
the reviewed low-priority Hawk scope:

```sh
systemd-run --user --scope -p CPUQuota=200% -p MemoryMax=6G \
  -p CPUWeight=20 -p IOWeight=20 nice -n 19 ionice -c3 \
  carrack v2-pack --help
```

Use this scope with the actual command, arguments and existing, read-only
executor credential binding. The signed health endpoint is mandatory for
normal Hawk pack/stage operations. Its failure or missing/stale observation
pauses work; it cannot grant additional cost or staging authority. Actual
V1 automation failure cancels staging; the operator loop requests a
recoverable regression hold. Do not bypass the pause or manually create a
replacement attempt on ambiguous transport.

1. Prepare the canary's canonical frozen source JSONL with `v2-manifest`,
   or supply an independently accepted source-owned layout manifest. The
   fixture helper does not infer production provider layout. Source and
   output must be separate. Pin SHA-256 of the source manifest and of the
   explicit packing policy before reading it. The packing policy is compact
   `carrack-hawk-v2-packing-policy/v1` JSON: `dataset_id`,
   `dataset_policy_digest_hex`, `pack_format` (v4), `member_zstd_level`,
   `extent_bytes` and `physical` (the frozen `PhysicalPlanPolicy`). Set
   physical planner revision `carrack-hawk-physical-planner/v1`, packer
   `carrack-raw-pack/v4`, target 960 MiB, physical/encoded maximum 1 GiB,
   max members 65,536, standalone threshold extent size + 1, and disable
   standalone hints. Each explicit pack-affinity boundary is preserved;
   co-packing usage batches requires pinned exact range support.
2. `v2-pack --dry-plan` runs the same finite pack writer and native reread,
   reports actual data bytes and conservative recovery bytes, and discards
   its private spool. Without `--dry-plan`, it publishes the immutable
   data bundle, exact manifests, frame hashes, inventory and native receipts.
   Level 1/3, window log 21, raw fallback under 64 bytes or less than 5%
   gain, 64–512 MiB extents. The canary uses level 3 and 512 MiB extents.
   No local pack or recovery output is staging authority.
3. `v2-checkpoint prepare` requires the independent bundle pin, C1 metadata
   anchor and owner-private seed. It verifies the native data evidence,
   signs the checkpoint, builds R0 and any additional recovery packs, and
   freezes the complete ordered plan. The first-generation canary stored
   bytes must not exceed 2 GiB and the complete plan must contain 2–24
   objects (including recovery packs). Do not reserve before this step.
4. Once separately authorized at M5, `v2-canary-run` carries out reserve,
   freeze and single-ordinal staging tasks. It first reads the isolated
   canary capability enabled by the separately approved M4 operator action;
   it never enables a grant lane itself. Publish each completed staging
   receipt immediately, within its attempt's publication deadline, before
   waiting for the V1 gate or starting seal/copy or another upload. The
   exact accepted staging evidence finalizes that task. Then seal, publish,
   verify the Google copy, commit and export restore authority. It validates
   the exact grant issuer, scope, geometry and independent signed receipts.
   The staging child receives only its executor credential environment.
   Every attempt has a new immutable identity; lost responses require
   Control reconciliation, not automatic replacement. After a stopped run,
   `v2-canary-run --resume` (new evidence directory) reads Control's
   read-only `GET .../generations/{dataset}/{seq}/status`, verifies every
   reservation and frozen-plan binding against the local plan and flags,
   and fails closed on any live attempt or open staging task. It reuses
   only Control-accepted sink, seal or staging winners (the latter two
   with a matching live R2 HEAD ETag) and opens a fresh staging task, with
   a distinct `[staging task N]` audit reason, for an object whose earlier
   tasks failed. A committed generation only re-exports its authority.
   A failed staging child's sanitized stderr (last 4 KiB, without URLs,
   `X-Amz-*` material or bearers) is relayed. The operator token
   is injected by the approved wrapper, never on argv. Use the existing
   `CARRACK_CONTROL_URL` and `CARRACK_CONTROL_API_TOKEN[_FILE]` bindings,
   `CARRACK_CRYPTO_URL` with `CRYPTO_WORKER_API_TOKEN[_FILE]`,
   `CARRACK_BYTE_MOVER_URL` with `BYTE_MOVER_API_TOKEN[_FILE]` and
   `BYTE_MOVER_ADMIN_TOKEN[_FILE]`, and the independently pinned public
   keys. The Crypto seal verifier variable is the pinned attestation issuer
   public key, supplied as `CARRACK_V2_CRYPTO_SEAL_VERIFIER_PUBKEY_HEX`.
   The other pins are `CARRACK_CF_DATA_PLANE_GRANT_VERIFIER_PUBKEY_HEX` and
   `CARRACK_V2_SINK_VERIFIER_PUBKEY_HEX`.
5. Upload geometry uses the measured Tokyo uplink p25 and (after the
   admitted canary) independently measured R2 goodput. Before the latter,
   C = min(G/2, 4 MiB/s, configured cap). Otherwise use half the lower
   measured rate capped by configuration. Below 0.36 MiB/s fail closed.
   A pack fitting C × 90 s uses one create-only checksum PUT; otherwise
   use largest admitted 32–256 MiB part, at most two lanes, exact final
   part, one immutable upload-session registration, and waves of at most
   eight signatures. The lease renews every 60 s. Upload payloads use only
   the pinned direct R2 route. R2 `UploadPart` is signed with
   `Content-Length` and `Content-MD5` only (the part SHA-256 stays a
   Control-validated wave binding; Control SHA-256 verifies the whole
   object at publication); single PUT keeps `x-amz-checksum-sha256`.
   Health samples are paced from each sample start. A Pause, stale or
   failed health sample stops payload dispatch and cancels active requests
   at bounded chunk boundaries; a multipart upload then waits for clear
   health (five clear minutes) within the attempt deadline and resumes the
   same registered session from the first incomplete part, at most eight
   times. Create, complete and single PUT are retried only when the pause
   preceded sending. A Regression or expired lease cancels the attempt; an
   uncertain write remains the same attempt for Control reconciliation,
   never an automatic replacement. Transient lease-renewal failures retry
   every 5 s while the current lease is valid. Non-2xx R2 responses report
   only the S3 `<Code>` and sanitized `<Message>`.
   A V1 regression opens its durable Control hold before any local journal
   write. Local evidence failure cannot suppress the observation or clear
   the regression.
   State logs rotate at 1 MiB and contain no
   presigned URLs or tokens. An ambiguous completion does not release any
   R2 occupancy. Only Control publication verifies the winning digest.

## Custody, maintenance, and offline drill

- `backup-keyring-init` is limited to a new private tmpfs canary directory;
  `backup-keyring-escrow --expected-keys` compares the complete original
  creation time, lifecycle status, key ID, material digest and verifying key.
  It never imports, rotates or deletes a key.
- `v2-google-enroll` is a new-account-only, separate human-consent command.
  It uses PKCE/state and exactly `drive.file`, and sends only the sealed
  credential fields to the account DO. The OAuth client and wrapping secret
  enter through their approved environment/private file bindings
  (`CARRACK_GOOGLE_OAUTH_CLIENT_ID[_FILE]`,
  `CARRACK_GOOGLE_OAUTH_CLIENT_SECRET[_FILE]`,
  `CARRACK_SINK_TOKEN_WRAP_SECRET[_FILE]`). Do not run enrollment as part
  of a test. The separate `v2-google-online-consent` for a restore requires
  the paired `--restore-authority` and `--restore-authority-sha256` pins.
  It writes a proof-bound, uniquely identified online consent credential
  (access token only, at most one hour) to private tmpfs. The bench-only
  raw token output without these pins cannot authorize a recovery drill.
  Never revoke this shared app grant.
- `v2-keyring-audit` checks the exact Falcon anchor using the existing
  `falcon` alias, the persisted monotonic anchor and the Control/Crypto
  metadata-only sets. It uses the separate Crypto admin credential. A
  failure, including missing/invalid local anchor or persisted-head evidence,
  records a fresh, durable Control hold observation. It never clears a
  drift fence; only a later exact clean audit can qualify for hold clearance.
- `v2-sink-refresh` requires the exact closed observation from activation,
  checks the current account revision and the retirement state, refreshes
  through the existing interlock, and observes the current revision and
  positive probe, allowing at most 15 seconds of clock skew. K4 records the
  promoted credential observation; there is no redundant same-revision
  health replay. `v2-canary-run` and `v2-scrub` refresh before minting
  grants only when the live access token is missing or below 10 minutes.
- `v2-scrub --evidence PATH` requires a new owner-private evidence path
  for every scheduled execution, even with identical ordinal, mode and
  reason. Its immutable `PATH.request.json` journal precedes grant issuance;
  `PATH.authority.json` pins the committed proof before issuance.
  `PATH` records the exact issued identity and grant digest (or a
  malformed grant disposition), and
  `PATH.receipt.json` / `PATH.result.json` retain the verified receipt and
  Control disposition. Reuse those paths only to reconcile the same
  execution, never to mint a new capability or repeat a provider read.
  A failed mover, invalid receipt, or ambiguous result is explicitly
  reconciled as inconclusive (or Control's already committed terminal
  disposition); unresolved executions cannot qualify for retirement.
- `v2-budget reconcile` requires an independently pinned
  `carrack-v2-attributed-graphql-sample/v1` document plus the exact original
  GraphQL response artifact. Each observation identifies only a dedicated V2
  bucket, script or DO; unknown/missing counters are omitted and shared D1
  usage is rejected rather than imputed. The daily analytics collector and
  user timers belong to the separately approved Columbus runtime wiring.
- `v2-fence-disarm --evidence PATH` conditionally disarms the exact
  independently observed external head, including one Control-verified
  pending append. Keep the execution journal; use a new owner-private
  journal for each later reconciliation.
  Before rollback the separate guarded configuration disable must finish;
  `--verify-only` then reconciles started absence and requires a disarmed,
  exact matching fence, empty dataset allowlist, configured epoch zero,
  removed nonce binding, disabled legacy external GC, no started deletion
  and 120 seconds of free executor lock. An interrupted disarm reuses its
  exact durable request journal. A pending transition cannot pass rollback;
  verification may reconcile an already-recorded exact disarmed
  retain-object abandonment, but never initiates one or authorizes rearm.
  If reconciliation advances the disarmed head, independently pin the new
  head and run verification with a new journal. No command rearms or rolls
  back D1.

For M6, `v2-authority-escrow` independently verifies the export pin and
age-wraps the exact bytes to the four approved recipients. Copy the
ciphertext and plaintext digest sidecar using the approved custody
procedure. Keep plaintext key material off the host command line and out of
evidence.

The executable `ops/v2-drill-unit` is the dedicated Falcon unit launcher
(systemd 257 or newer, including explicit `BindLogSockets=no`). It takes
only explicit paths and pinned digests, creates an empty tmpfs-backed
`RootDirectory` and a separate `DynamicUser` unit per phase, with only the
read-only runtime closure under `/nix/store`, named input copies, exact
read-only age/online credentials and its own state/runtime directories.
An exact `env -i` wrapper passes only those public directory bindings and
the bound runtime path; the CLI rejects any ambient environment.
It disables host journal sockets, masks shared IPC filesystems, uses
disconnected private temporary filesystems, and restricts kernel/device
views. The offline units use `PrivateNetwork=yes` and allow only
`AF_UNIX`; the fetch unit allows only Internet address families. The CLI
checks the actual mount namespace, filesystem view, credential/input
names, socket absence and offline network boundary **before decrypting**
either age escrow. Give the DynamicUser read access to dedicated encrypted
input copies (not source data or original private keys).

Create a separate `v2-drill custody` metadata-only observation from each
independent custodian: Falcon for API recovery and MacBook Air for local
recovery. Obtain their independent encrypted-copy SHA-256 pins (for
example, `shasum -a 256` on MacBook Air), as well as the escrow plaintext
digest sidecars. The helper verifies those pins against the copied files
using `--authority-age-sha256` and `--keyring-age-sha256`; it can run on
Falcon without installing Carrack on MacBook Air. Independently pin the
resulting evidence digest. The launcher has three explicit phases:

- `fetch` uses the proof-bound credential from separate online consent,
  downloads and hashes every exact pinned Google revision, then publishes
  its read-only `fetch/{objects,fetch-evidence.json,fetch-provenance.json}`
  bundle atomically. Independently retain the printed provenance digest
  and the fetch evidence digest.
- `offline-api` takes that same drill ID, the independent custody pin
  and the independent fetch provenance digest. It binds only the matching
  prior fetch unit's immutable bundle (no operator-selected object path)
  and checks the committed proof, consent, exact revision set and fetch
  evidence before decrypting the keyring.
- `offline-local` takes a fresh, separately copied and renamed object
  set plus MacBook Air's escrow copies and independent custody evidence.
  It accepts no online consent or fetch label. Do not reuse plaintext
  escrow material between drills.

After successful atomic byte-exact restore, `v2-drill offline` writes the
metadata-only `offline-evidence.json`, `drill-evidence.json` and
`recovery-receipt.json` to its private StateDirectory. The receipt binds
the actual restored membership root to the exact committed proof and
custody/fetch evidence, with validity exactly 90 days from offline
completion. The operator submits it through the existing audited receipt
route after checking the independent evidence and current health. The
offline unit never receives a Control bearer. Local synthetic isolation
tests use no live escrow, Google, Control or R2 credentials.
