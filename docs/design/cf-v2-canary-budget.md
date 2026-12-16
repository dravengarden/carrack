---
description: "Consult the metering and reservation design before changing spend authority for the V2 Google canary."
---

# Enforced Cloudflare budget for the V2 Google canary

## Decision and scope

The reviewed Phase 1 decision supersedes the earlier permanent-stop design.
USD 1.00 is a soft target for the complete Google-only V2 rollout, including
the canary and a later 3.4 TiB source migration. New admissions stop at
USD 0.80 total projected plus spent, or USD 0.05 for the canary. Threshold
crossings create recoverable holds, not destructive actions or a permanent
fence. Already issued operations, verified publications, commit, scrub,
receipt, retirement and reconciliation remain bounded and may finish even
when the budget is held. No included allowances, falling V1 usage or
negative observations are credited. Small overages are accepted; a held
rollout requires a decision if the documented recovery cannot clear it.

Phase 1 opens only `canary-v2-google-001` with the pinned Google sink. It
opens no existing dataset, V1 retention ownership, Aliyun or recurring
migration. The existing `v2_rollout_budget_stop` table is historical
authority and is never written by Phase 1. Its former operator write route
returns 410. The ledger measures positive attributed V2 usage at list prices,
independently of the shared account's rounded invoice. Never configure an
account-wide spend limit or ingress fence that could interrupt V1.

## Admission authority

- `v2_spend_ledger` is append-only. Use checked integer nanodollars and the
  tariff version. Price all 17 meters. Daily positive dedicated actuals are
  reconciled against the day's operation estimates; shared Control/D1
  meters retain their estimates. Unobserved dedicated meters retain their
  estimates, not fabricated zeroes. Use the maximum of the total estimated
  and attributed actual daily costs. Pin the pre-V2 30-day baseline digest
  in the first reconciliation and require it on subsequent samples.
- Freeze a conservative complete first-generation estimate in the same
  atomic D1 batch as the object plan and verifying key. It includes all
  data and recovery objects, staging multipart geometry, 256 MiB ciphertext
  parts, full Google verification fallback, 2% retries, coordination and
  ledger writes, and seven days of storage at the generation's hard
  occupancy ceiling `min(8 GiB, 2 * stored bytes + 1 GiB)`. Operation charges
  consume the outstanding estimate without double counting it. Actual
  exposure above the estimate is charged too.
- Check spent plus outstanding estimate and requested charge at reservation,
  freeze, staging-task admission, attempt create, staging presign and seal or
  sink grant issuance. Bind the ledger watermark to the same D1 transaction,
  so a concurrent spend append invalidates the admission. Check the current
  clean keyring audit (less than 36 hours old), fresh exact Google sink
  health (less than 24 hours old) and absence of a blocking hold. No other
  production V2 dispatch path is opened. See the
  [Phase 1 interface and authority contract](v2-phase1-interfaces.md).
- The staging client obtains only exact checksum-bound, attempt-scoped
  presigns, after a live Hawk lease and a frozen plan check. Multipart
  registration fixes the upload ID and part geometry before the first
  wave. Waves contain at most eight contiguous parts, with the exact short
  tail; expiry is at most ten minutes and bounded by the renewed lease.
  The bounded client owns retry accounting; ambiguous completions retain
  their occupancy. A presigned request is not a generally single-use
  provider capability, so the admission ledger is not an invoice guarantee.
- Track occupancy beginning at the atomic creation of each staging or
  ciphertext attempt. Both buckets, incomplete multipart parts, and lost
  completion responses count. Do not admit above the lower of the frozen
  generation ceiling and the absolute 8 GiB ceiling. Release only on exact
  fenced absence, late-write completion, and, when required, an empty
  multipart inventory or the one-day abandoned-upload drain.
- Only the isolated Phase 1 retirement executor may remove approved
  temporary copies after the generation is committed and both independent
  recovery receipts are live. It requires fresh full verification of every
  pinned Google revision, complete hold/reference/protection checks, the
  660-second drain, a fresh lookup after that drain, and an independently
  conditional external fence. Its allowlist starts empty. The older
  linearized committed-delete protocol and retention owner tables are not
  broadened. V1, Google and Hawk source objects are never in scope.
- A dedicated scrub authority verifies pinned Google revisions without
  issuing any new write grant. Failures open a recoverable hold and retain
  copies. The keyring ceremony and clean audit, offline restore drills,
  actual canary evidence and planner approval are subsequent production
  milestones, not evidence supplied by this implementation.

## Meters and sizing

The local F1 bound test freezes a synthetic 2 GiB stored plan (960 MiB,
960 MiB, and a 128 MiB recovery object). At the 5 GiB occupancy ceiling
for seven days, including the full verification fallback and 2% retry
reserve, the checked 17-meter estimate is **USD 0.038555747**. It includes
93 Class A and 110 Class B requests, 37,580,963,840 storage byte-days,
60,572 Worker CPU-ms, and 326 Worker requests. This leaves room for the
separately bounded bench and coordination charges within the USD 0.05
target; it is neither a provider bill nor a reservation for the actual
canary. The actual immutable object plan is priced at freeze.

B4 includes Worker CPU-ms and request count, R2 Class A and B counts,
R2 GB-month derived from daily peaks (decimal GB), and applicable Durable
Object requests, duration and storage, D1 usage, logging and other
enabled metered services. Preserve raw observed meter identity and scope,
including unattributed or uncertain readings, rather than fabricating a
zero. Store alert evidence asynchronously from the authority decision.
Confirm price units against Cloudflare's R2 and Workers pricing before
freezing the tariff.

At 16 MiB, the current ciphertext writer issues at least 222,823 Class A
operations for 3.4 TiB, which costs more than USD 1.00 before plaintext
staging, multipart setup/completion, metadata or CPU. Avoid that geometry
for the migration. Test the largest part size that fits measured isolate
memory and the retry byte/CPU limits, and evaluate whether a different
streaming implementation or single-PUT geometry can amortize operations.
Use a full per-pack measure, including failed attempts, request count and
coordinator time, before proposing a later rollout. A laboratory or earlier
Google-only measure on another R2 layout is not the current pipeline's
evidence. The grant remains disabled for non-canary work regardless of the
measurement.

## Large ciphertext parts

Choose a measured 128–256 MiB part profile for the Google-only migration.
Keep the existing small-object `PutObject` path and its signed create-only
precondition and SHA-256 checksum. Set its buffering limit independently of
the multipart tunable. Use a Cloudflare `FixedLengthStream` for each larger
part. Determine the exact lengths from the frozen `CARRENC1` encoded size
and make all non-final parts the same size. A part boundary can split a
ciphertext frame without changing its wire bytes. Pass the header and the
existing Rust/WebCrypto frames through the original fused verifier and
ciphertext SHA-256 hasher. Stream the terminal part, including when it is
the only multipart part. Forbid allocations proportional to a part or pack
outside the small single-PUT limit. Complete only after the source seal,
member and pack checks pass and each part is acknowledged.

Use the existing attempt-specific S3 multipart upload ID and signed endpoint.
The UploadPart request signs the method, object key, upload ID, part number
and fixed `Content-Length` with `UNSIGNED-PAYLOAD` over TLS to the configured
R2 endpoint. Legacy multipart profiles retain the independent per-part MD5
check. For the elevated streaming profile, accept only a well-formed R2 part
ETag and require the provider to accept the exact part-number/ETag list at
conditional completion. The redundant MD5 pass is omitted only because the
committed multipart object is independently read at its pinned ETag and
length and verified against the entire seal SHA-256 using 4 MiB native BYOB
reads before any receipt can be signed. This also applies to the local
binding fallback. A rejected complete or mismatching readback cannot emit a
receipt. Keep the signed whole-object checksum on the independently bounded
small single PUT. Preserve conditional `If-None-Match: *` on completion.
The fused coordinator records the Rust copy of the WebCrypto output while
the multipart writer reuses the original JS-owned ciphertext subview.
Await each bounded write into one active part. Limit staging reads to a fixed frame-sized BYOB buffer. Enforce the
grant deadline throughout and cap source, crypto and stream-write stalls
below R2's measured idle disconnect limit.

Use workerd's native synchronous SHA-256 for the existing frame and pack
verification and ciphertext digest checks. Reuse a bounded JS scratch view
for each synchronous digest update and clear it after use. WebCrypto copies
its input before returning the encryption promise, so a per-session scratch
view can be cleared and reused before the next frame. Check the frozen frame
digest and canonical encryption parameters before every AES-GCM call. The
native Rust reference retains its existing SHA-256 backend. Crypto enables
the Node crypto API without copying Worker bindings into `process.env`.

On a returned error, cancel pending body I/O and attempt a bounded abort.
An isolate can terminate before application cleanup runs. Before canary or
migration dispatch, record each upload ID before the first part and confirm
the one-day incomplete-upload lifecycle on the dedicated V2 buckets.
Reserve that full leak window and explicit Class A list checks. A failed or
cancelled complete or post-complete validation is an ambiguous commit until
its exact key has been reconciled after the late-write window. Retain the
full reservation until then. Retry in a fresh attempt with the same source
seal and archive key to reproduce the same SHA-256.

Share the elevated transport range between the signed grant contract and
Crypto. Keep the global Tier-1 tuning range and old grant behavior at their
existing limits. The signed part size uniquely selects the geometry and the
part lengths are derived from the signed plaintext length. The elevated
range must remain closed in production until Control can bind a grant to
the exact reserved canary manifest and capture the executed geometry. The old permanent budget stop is never written; current Phase 1
thresholds create recoverable holds against the durable estimate and ledger. Deploy Crypto
support before allowing large grants and fence issuance before rollback.
Hawk uses one large streaming create-only PUT with a whole-object SHA-256
where the exact-file retry bound fits. Any staging multipart alternative
requires signed per-part payloads, conditional create and complete, and
whole-object verification before publication. Preserve V1 upload profiles.

Exercise the full Worker path with deterministic packs crossing a part
boundary, finite length and real backpressure in workerd, and a local S3
receiver that checks the signed request, lengths, part ETags and final SHA.
Compare 128 and 256 MiB using identical input and report peak memory,
CPU, wall time and interrupted work. Test short packs, framing boundaries,
and short and nearly full terminal parts. Compare against the native
reference and golden vectors. Model the whole rollout per pack, including
framing, staging, ciphertext initiation, each part, completion, readback,
bounded retries, Worker and Durable Object activity, D1 and observability,
and daily storage peaks. Credit no free operations. Use the laboratory
result as a projection before a funded production canary. The production
pilot must exercise the actual large-part route and a bounded interruption
under the canary reservation. Require measured provider CPU and operation
counts, independent invoice headroom and an accepted frozen pack-size
distribution before opening migration admission.

### Initial streaming measurements and historical rollout projection

Use **256 MiB** for the elevated rehearsal profile. Tests used the compiled
Crypto Worker, staged synthetic packs in local R2, and a loopback S3 receiver
that verified the SigV4 request, exact `Content-Length`, returned part ETags,
conditional completion, and committed readback. Local CPU includes workerd
and local bindings. Measure separately on Cloudflare before assigning a
production CPU ceiling.

| Plaintext | Part size | UploadParts | Workerd CPU | Wall time |
| --- | ---: | ---: | ---: | ---: |
| 272 MiB | 16 MiB, former buffered writer | 18 | 4.25 s | 5.00 s |
| 272 MiB | 256 MiB | 2 | 1.74 s | 1.73–1.82 s |
| 1,023 MiB | 128 MiB | 8 | 5.85 s | 6.29 s |
| 1,023 MiB | 256 MiB | 4 | 5.78–6.05 s | 6.25–7.08 s |
| 1,023 MiB, restricted V8 heap | 256 MiB | 4 | 7.45–8.58 s | 9.40–9.46 s |

Each part size produced the same `CARRENC1` bytes as the Rust reference.
A rejected first part on the 272 MiB pack used 0.60 s of local process CPU
at 128 MiB and 0.95 s at 256 MiB. The rollout reserves whole-pack retries.
A rejected part and a false part ETag aborted the incomplete upload. A
corrupted committed readback withheld the signed receipt and reported an
ambiguous commit. A fresh retry reproduced the reference SHA-256. A 32 MiB
pack used one streamed multipart part. A production-mode rehearsal rejected
the signed 256 MiB grant before contacting R2.

With V8 old space limited to 48 MiB and semi-spaces to 4 MiB, the Crypto
isolate's sampled used heap, embedder and backing storage totaled 53–70 MiB
at peak. The same synthetic run with default local GC reached about 152 MiB
across those fields. `workerd` process RSS also includes the local R2
emulator and other isolates. Before admitting any production V2 seal with
the streaming writer, measure actual provider isolate memory with one
active seal per isolate. Reserve the measured concurrency, worst-case
occupancy and committed readback cost for both profiles.

The projection uses 3.4 TiB of plaintext, exact `CARRENC1` framing, nearly
full 1 GiB encoded packs, 2% additional whole-pack attempts, 64 MiB Drive
upload ranges, and seven days at the full 8 GiB R2 daily peak. It includes
staging as one streaming PUT per pack. The modeled Worker CPU rate is 6.0
ms per MiB for seal and committed readback, with an additional 250 ms per
attempt for the other Worker work. All quantities below include setup
and retry allowances and are priced at overage list rates. D1 rows include
index work, and database storage covers one billing month. DO duration
includes full Google verification. Observability uses ingestion and retained
data volume under the current tariff. The V2 path adds no Queues calls or
R2 egress charges. [R2 pricing](https://developers.cloudflare.com/r2/pricing/)
 [Workers pricing](https://developers.cloudflare.com/workers/platform/pricing/)
 [D1 pricing](https://developers.cloudflare.com/d1/platform/pricing/)
 [Durable Objects pricing](https://developers.cloudflare.com/durable-objects/platform/pricing/)
 [Observability pricing](https://developers.cloudflare.com/observability/pricing/)

| Migration meter | 256 MiB projection | List-price USD |
| --- | ---: | ---: |
| R2 Class A | 25,103 ops | 0.1130 |
| R2 Class B | 99,551 ops | 0.0358 |
| R2 Standard | 2.004 GB-month | 0.0301 |
| Workers CPU | 22.71 million ms | 0.4542 |
| Workers requests | 56,932 | 0.0171 |
| Durable Objects requests and duration | 28,456 requests and 3,193 GB-s | 0.0442 |
| D1 and DO SQLite | 149,309 rows written plus reads and storage | 0.1730 |
| Observability | 0.0582 GB ingested and retained for up to seven days | 0.0159 |
| Canary reservation scenario | One dataset, including bounded interruption and restore | 0.0328 |
| **Total** | **3,482 migration packs, 70 retry slots** | **0.9161** |

The same input at 128 MiB parts projects to USD 0.9800. If the frozen plan
requires 768 MiB or 512 MiB packs, the 256 MiB case projects to USD 1.0266
or USD 1.2477. Applying the restricted-heap CPU rates to the 1 GiB scenario
projects to USD 1.0107–1.0907. The 1 GiB case reaches the USD 0.80 admission stop
at about 4.40 seal CPU-ms per MiB with the other meters held fixed. The local
pilot scenario fits USD 0.05 at list rates, while the production reservation
and current invoice reconciliation remain prerequisites. Keep production V2
admission closed. Store the raw test evidence, pre-V2 B4 observation, and
reproducible projection under `~/.local/state/carrack/releases/`.

## Combined optimized path (Google only)

The final local constrained-heap samples use the same 1,072,710,294-byte
CARRENC1 ciphertext (reference SHA-256
`46d328b7376efee3fb3a5db3f58aed34e37d337a6bbc8602398613387a3d8c55`).
All four no-MD5 runs produced that exact digest. With 48 MiB old-space and
4 MiB semi-space in workerd, the 256 MiB profile uses four UploadPart calls;
128 MiB uses eight. Observed 256 MiB process CPU was 4.28 s with MD5 and
2.27–2.70 s without; observed 128 MiB process CPU was 3.27 s with MD5 and
2.23–2.30 s without. The no-MD5 256 MiB wall samples were 5.46–7.51 s,
128 MiB 3.55–4.92 s. The sampled JS heap plus backing and embedder memory
stayed below 80 MiB for these constrained local runs. Whole process RSS
includes the runtime and local storage emulation and is not isolate memory.
Neither local CPU nor local wall time is Cloudflare billed CPU or placement
evidence. Choose 256 MiB for the finite rehearsal: four fewer Class A calls
per near-full pack, bounded full-attempt retries, exact conditional Complete,
and mandatory ETag-pinned full SHA-256 read-back. Do not promote this
profile globally.

For the uncompressed 3.4 TiB input ceiling and normal 960 MiB pack target,
the checked integer projection in `cf_v2_rollout_budget` assumes 3,714
packs, 75 full-attempt retry slots, 256 MiB ciphertext parts, 64 MiB Drive
chunks, seven days with an 8 GiB total R2 peak, and an explicit USD 0.035
canary reserve. It rounds seal process CPU to 3.0 ms/MiB, prices all meters
at list rates, and reserves another 1.8 ms/MiB for whole staging verification
when staging is multipart. This is a conditional planning estimate, not a
budget reservation or a measured production bill.

| Meter | Single PUT staging | 256 MiB multipart staging |
| --- | ---: | ---: |
| R2 Class A | 26,772 / $0.120474 | 45,716 / $0.205722 |
| R2 Class B | 136,599 / $0.049176 | 140,388 / $0.050540 |
| R2 daily peak storage | 2.004 GB-month / $0.030065 | 2.004 GB-month / $0.030065 |
| Workers CPU | 12,042,585 ms / $0.240852 | 18,589,472 ms / $0.371789 |
| Workers requests | 68,302 / $0.020491 | 68,302 / $0.020491 |
| DO requests and duration | $0.048251 | $0.048251 |
| D1 rows and storage | $0.175395 | $0.175395 |
| DO SQLite rows and storage | $0.032023 | $0.032023 |
| Observability | $0.016974 | $0.016974 |
| Canary reserve | $0.035000 | $0.035000 |
| **Total** | **$0.768700** | **$0.986249** |

Prefer a native Hawk single PUT only if its signed length, SHA-256, request
window, direct-route goodput and retry budget actually permit it. Otherwise
the uncompressed multipart projection crosses the $0.80 stop and is not
admissible, even though it is below $1.00. Recalculate using the frozen
actual compressed inventory, not an assumed compression ratio or an
unmeasured Tokyo throughput. These figures are the pre-v4, uncompressed planning scenarios, not the
current generation's estimate. The reviewed compressed v4 migration
estimate is about USD 0.5--0.7, with the slow-uplink/8 MiB manifest/64 MiB
part corner reaching the admission stop. The later migration requires its
own dry-plan and explicit approval. Phase 1 implementation does not
activate production; no projection authorizes an attempt.

The Google migration profile is a read-only proposed policy override:
one required Google sink, lookup plus envelope only after approved
generation birth, zero warm-cache TTL, 60-second safety delay, 8 GiB
staging, and permanent archive presentation. Keep full read-back for
scrub/restore. Google Drive OAuth access and refresh tokens still stay in
the account DO: Google revision media requires account authorization and
a general `drive.file` bearer is not a per-attempt read capability. Native
4 MiB BYOB + DigestStream reduces the exceptional full verification read
to a digest-only result without exporting a write-capable token to the
receipt signer. It is still DO payload I/O; moving it to a stateless
Worker requires a separately authorized narrower read capability.

## Verification and release

Rehearse exact threshold boundaries, concurrent claims, wrong identities,
replay and retry, stale and delayed observations, debit overflow, migration
and rollback, and definitively verified canary cleanup. Measure the finite
canary's complete footprint and prove that the reserved maximum fits before
any write. Apply additive V2-only migrations with a bookmark before each
migration, and compare the V1 counts, canonical content digests, Cron and
backup progress, and retention ownership before and after every release or
migration. The bookmark is forensic evidence. Rewinding D1 requires
incident-specific authorization. A D1 overload response requires
reconciliation against the migration ledger before retrying. Use existing
guarded release scripts.
