---
description: "Consult the proposed Cloudflare backup data plane and open requirements before advancing encrypted production admission."
---

# Cloudflare backup data plane design

Status: accepted direction with open requirements. Nothing here is
implemented. Encrypted production admission remains disabled
([`cloud-drive-complete-generation-design.md`](cloud-drive-complete-generation-design.md)).
This design refines the `cf_proxy` topology of
[`architecture-v2-spec.md`](architecture-v2-spec.md); it does not relax any V2
admission, acceptance, recovery, hold, or deletion gate.

The document has two parts: the decisions and invariants that are settled, and
the requirements that must be satisfied — by a canary, an implementation, or a
V2 specification change — before the corresponding path is enabled. Further
detail is resolved component by component with code, tests, and code review
rather than by expanding this document.

## Part 1: Settled decisions

### D1. Responsibility split

- Clients (Hawk, executors, edge ingest) write plaintext packs only to private
  R2 staging keys. They never receive archive keys, DEKs, cloud-drive
  credentials, or long-lived storage credentials.
- Cloudflare seals uploads, encrypts, copies ciphertext to cloud drives,
  verifies copies, and decrypts routine restores.
- Archive keys are readable only by an isolated crypto Worker. Cloud-drive
  refresh tokens live only in the account's `SinkAccountDO`; each account has
  exactly one refresh owner.
- Byte movers hold only the capability for one copy attempt and never see keys
  or refresh tokens.

### D2. Cost shape

- Bulk AES-GCM and SHA-256 run through the runtime's WebCrypto
  (`SubtleCrypto`, `crypto.DigestStream`); Rust Worker code calls them through
  `web-sys`. Software AES compiled to Wasm is not used: it measured about 21
  times slower (the 2026-11-30 worker crypto CPU report).
- Byte paths read whole `CARRENC1` frames with a BYOB reader (`readAtLeast`)
  and avoid JS transform stages; this cut billed CPU to about 3 ms per MiB for
  encryption plus digest, versus 9–19 ms per MiB for default stream reads
  (the 2026-11-30 R2 worker canary report).
  Bytes read, not crypto, dominate CPU, so the pipeline minimizes reads:
  the seal hash, encryption, and ciphertext digest run in one fused pass;
  byte movers pass R2 range bodies natively into upload requests (about zero
  CPU). A checksum-verified small single PUT needs no duplicate read-back.
  Multipart ciphertext requires independent pinned whole-object SHA-256
  read-back before its seal receipt; use native 4 MiB BYOB hashing. The
  historical estimate is 3.5–6 M CPU-ms per TiB
  (the 2026-11-30 R2 worker optimization canary report).
- Pack sizes target the large end of what retry cost allows, to minimize
  per-object Queue, DO, request, and R2 operation charges.
- Drive copies upload natively in 64 MiB resumable chunks (37–56 MiB/s,
  0.015 ms/MiB CPU) and are verified by immediate server `sha256Checksum`
  lookup of `headRevisionId` plus 64 KiB header and trailer `Range` read-back
  against `revisions/{headRevisionId}` (0.57 s, 2.2 ms CPU per 1 GiB; full
  BYOB read-back for restores/scrubs measured 233 MiB/s at 1.69 ms/MiB CPU;
  the 2026-12-01 Google Drive worker canary report);
  Aliyun
  copies use full read-back with BYOB `readAtLeast` (1.74 ms/MiB vs 11.87 ms/MiB
  for `pipeTo(DigestStream)`, 6.8× lower CPU) and sequential per-file multipart
  uploads (Aliyun OSS rejects concurrent parts of one file with
  `PartNotSequential`; native R2 forwarding measured 0.04 ms/MiB CPU). Aliyun
  byte-mover Workers pin explicit Tokyo placement (`placement.region =
  "aws:ap-northeast-1"`, `NRT`) with APAC R2: `NRT` measured 22.5–25.2 MiB/s
  single-file upload, 30.6 MiB/s across 4 parallel packs, and 26.0 MiB/s BYOB
  read-back, versus 0.18–2.66 MiB/s from `SEA`, 0.38 MiB/s from `HKG`, and
  <1.4 MiB/s from `SIN`
  (the 2026-12-01 Aliyun worker canary report).
  These Aliyun measurements do not establish Google placement. Retain the
  current Google path's default Crypto placement and ByteMover smart
  placement until the isolated Google canary compares actual placement.
- Stateless Workers should move bytes (CPU-billed; wall-clock and I/O wait
  are free). Metadata-only Durable Objects are the target. The existing
  Google full verification read remains an account-bound exception: its
  4 MiB native BYOB digest emits only the result, without transferring an
  account-wide OAuth bearer to the receipt signer. It still incurs DO
  duration; do not claim metadata-only operation until a safe, narrowly
  authorized read capability can move the read out of the DO.
- Speed and cost are standing optimization targets, changed one variable at a
  time against recorded metrics and periodic evaluations (D7): throughput,
  latency, retries and abandoned attempts, 429 back-off, crypto CPU-ms per MiB,
  every billing meter, derived USD per TiB, and garbage volume. Cloudflare
  stores aggregated allowlist metrics only; detailed traces stay on hosts.

### D3. Pipeline

```
client --create-only--> R2 staging
  -> one fused pass (crypto Worker): validate the pack against the frozen
     manifest and claimed digest, encrypt, and compute the ciphertext digest
     from the encryption stream; write an R2 ciphertext object
  -> copy ciphertext to each sink natively under an attempt-unique identity
  -> verify each copy against the pinned ciphertext digest
  -> V2 full-graph admission and commit
  -> retention release only via the linearized delete_committed gate
```

### D4. Invariants

1. **Attempt-unique names.** Every write uses a name owned by exactly one
   attempt; no attempt overwrites another's object.
2. **Single authoritative publication.** An attempt's output becomes
   authoritative only through one D1 transaction that checks the attempt is
   still current (lease, deadline, execution generation, frozen plan binding)
   and that no conflicting winner exists.
3. **Abandon on ambiguity.** A timeout, lost response, eviction, or provider
   conflict abandons the attempt; work restarts as a new attempt from byte
   zero, with no cross-attempt resume or session reuse.
4. **No direct deletion of accepted data.** Accepted data is released only by
   `delete_committed`. The data plane never deletes anything it has written.
5. **Upload responses are not evidence.** A copy counts only after independent
   verification of the exact remote object.
6. **Dedicated root folder and prefix isolation on shared drives.** Both Aliyun
   Drive and Google Drive share the account with unrelated active files. Every
   Carrack sink must bind one dedicated root folder and explicit object-name
   prefix; writers, verifiers, discovery, and GC may never write to drive root
   or list, adopt, trash, or delete anything outside that pinned root folder
   and prefix.

### D5. Garbage collection, first version

- A Cloudflare Cron Trigger plans and Queue consumers execute, in small
  CPU-billed batches.
- Scope is limited to R2 staging and ciphertext attempts that were **never
  published**, whose attempt is fenced dead in D1, which no record references,
  and which are older than the grace period. Incomplete R2 multipart uploads
  are aborted by an R2 lifecycle rule.
- Cloud-drive orphans are only recorded (exact remote identity, size,
  exclusion from adoption and locators) and accounted. Moving them to trash is
  out of scope until requirements G2–G5 are met.

### D6. Recovery independence

Routine restores go through Cloudflare (`cf_worker_stream`). Fresh-grant
`api_clean_restore` and offline `local_dir_restore` from the escrowed keyring
export remain mandatory for every counted sink, so recovery never depends on
Cloudflare.

### D7. Cost and performance observability and periodic evaluation

- Follows [`observability-architecture.md`](observability-architecture.md) to
  keep observability low-cost: clients and hosts retain detailed rotating logs
  and metrics locally for on-demand query; Cloudflare emits only closed,
  secret-free structured Workers Logs on attempt transitions and failures
  (never per-chunk logs, no full-volume Logpush by default, no raw logs in D1)
  and non-blocking allowlisted Workers Analytics Engine data points per
  completed or abandoned pipeline stage (`seal_encrypt`, `sink_copy`,
  `sink_verify`, `commit`, `gc_sweep`).
- In-Worker clocks do not measure billed CPU reliably
  (the 2026-11-30 R2 worker canary report).
  Cloudflare GraphQL Analytics is the authority for billed Worker CPU-ms and
  requests, Durable Object duration/requests/storage, R2 Class A/B operations
  and staging/ciphertext storage, Queue operations, and D1 reads/writes; D1
  receipts are the authority for verified bytes and attempt outcomes.
- A scheduled periodic evaluation (weekly and monthly rollups persisted in D1
  with bounded retention rotation) joins verified TiB, GraphQL billing meters,
  and Analytics Engine stage distributions to report per-stage CPU-ms per MiB,
  total CPU-ms per TiB, monthly included-allowance TiB coverage and burn rate,
  derived USD per TiB by billing meter, throughput, 429 back-off rate, and
  wasted/abandoned byte share.
- Graded alerts (warning/critical, persisted in D1 alert state) fire when
  measured CPU-ms per MiB, derived USD per TiB, projected monthly allowance
  burn, 429 rate, or abandoned-byte ratio regresses past baseline. Any
  material change to pack size targets, read shape, codec, or Workers runtime
  behavior triggers a repeatable canary re-evaluation against the recorded
  baseline.

## Part 2: Open requirements

Each requirement is tagged with how it is closed: **C** canary (platform fact),
**I** implementation with tests, **S** V2 specification change. A path stays
disabled until its requirements are closed.

### Ingest and seal

| ID | Requirement | Close by |
| --- | --- | --- |
| R1 | Storage-enforced create-only writes for staging and ciphertext keys (no unconditional write grant to the key). Canary closed (the 2026-11-30 R2 worker canary report, the 2026-12-01 R2 s3 write canary report): Worker binding `onlyIf: { etagDoesNotMatch: "*" }` and S3 presigned `PUT` / `CompleteMultipartUpload` with `if-none-match: *` in `X-Amz-SignedHeaders` enforce create-only using only a bucket-scoped `Object Read & Write` token; active in-flight uploads authorized before `X-Amz-Expires` can still commit after expiry, so attempt-unique keys, R2 deadlines, and G4 late-write rescans remain mandatory | I |
| R2 | Separate upload and publication deadlines evaluated from D1 time, so a completed upload is not fenced dead before sealing | I |
| R3 | Seal requires exact equality of observed and frozen membership (paths, lengths, digests) and per-member body hashes before publication | I |

### Encryption

| ID | Requirement | Close by |
| --- | --- | --- |
| E1 | A fresh key per physical multipart upload; downstream reads bound to the exact committed incarnation. Confirmed necessary on both Worker binding (`complete()` accepts no conditions) and unconditional S3 `CompleteMultipartUpload` (both silently replace); S3 `CompleteMultipartUpload` honors `If-None-Match: *` (`412` on duplicate/race) | I |
| E2 | `CARRENC1` parity between the Rust codec and the WebCrypto path, across parallel parts: header-only, split-frame, exact-multiple, short-tail, and empty inputs | I |
| E3 | Maximum pack size bounded so each ordered pass completes within one invocation; measured passes run at about 125 MiB/s and 3 ms CPU per MiB, so the bound is set by retry cost; eviction tested in each pass | I |

### Copies and verification

| ID | Requirement | Close by |
| --- | --- | --- |
| V1 | Aliyun: bind locators and verification to `(drive_id, file_id, revision_id, content_hash)` (never filename alone). Canary closed (the 2026-12-01 Aliyun worker canary report): `complete`/`get` return `revision_id` and `content_hash` (`sha1`), download headers expose `ETag`/`crc64`, and concurrent `create` calls with `check_name_mode=refuse` both succeed with distinct `file_id`s (creating duplicate-named siblings); per-file parts must upload sequentially (`PartNotSequential`) | I |
| V2 | Drive lookup verification (`sha256Checksum` plus header and trailer read-back) only where V2 policy accepts it; full read-back otherwise. Spec closed ([`architecture-v2-spec.md`](architecture-v2-spec.md) §5.2a) | Closed (S) |
| V3 | Abandoned attempts resolve any already-committed winner before replacement work is authorized | I |
| V4 | Winner slots scoped by sink and publication generation, with an authenticated `backup.repair` successor that publishes a fresh locator after the R2 source has retired. Spec closed ([`architecture-v2-spec.md`](architecture-v2-spec.md) §5.2a) | I |
| V5 | Disposition of published outputs belonging to a fenced or canceled generation (transfer to a successor or governed disposal). Spec closed ([`architecture-v2-spec.md`](architecture-v2-spec.md) §5.2a) | Closed (S) |
| V6 | Zero-D1 discovery strictly scoped to the sink's pinned Carrack root folder and prefix (never scanning unrelated files on shared Aliyun/Google drives) of attempt-qualified names; a discoverable signed commit root stays protected until an equivalent verified root is discoverable on that sink. Spec closed ([`architecture-v2-spec.md`](architecture-v2-spec.md) §6.1) | I |

### Garbage collection

| ID | Requirement | Close by |
| --- | --- | --- |
| G1 | Pending generations, copy leases, adoption, signer, and admission paths resolve exact identities through the protected winner state or durable pins; the death transition rejects pinned attempts | I |
| G2 | GC suspended across any D1 recovery (including Time Travel); queued sweep work invalidated by an authority epoch; protected identities reconciled against independently anchored committed heads before deletion resumes | I |
| G3 | GC honors incident and legal holds and the raw-retention evidence in `docs/deletion-policy.md` and `docs/requirements.md`; sweeps are authorized per exact incarnation with a durable decision and confirmed effect. Spec closed ([`architecture-v2-spec.md`](architecture-v2-spec.md) §8.2) | I |
| G4 | Sweep work is committed with the death transition (or unresolved dead attempts are rescanned); exact identities keep being checked until the possible late-write window has ended | I |
| G5 | Cloud-drive orphan trashing: Aliyun exact drive, parent, and name journaled before create; discovery via `openFile/list`, trash via `openFile/recyclebin/trash`, and idempotent confirmation via `openFile/get` (`trashed: true` when repeat trash returns `404`) are canaried (the 2026-12-01 Aliyun worker canary report); OpenList's `cda` grant also permits permanent `openFile/delete`, so Worker/DO capability isolation is mandatory unless a narrower native OAuth credential is available; unprovable matches quarantined | I |

### Keys and credentials

| ID | Requirement | Close by |
| --- | --- | --- |
| K1 | Keyring cutover: switch migration `0113` and the Worker receipt validator to crypto-attested metadata; fence writes and admission during cutover; verified whole-database rebind if the legacy table is populated; legacy rows and triggers preserved; tested with deployed and rollback releases and empty and populated legacy tables. Spec closed ([`architecture-v2-spec.md`](architecture-v2-spec.md) §2.4) | I |
| K2 | Two-way keyring drift audit (unwrapped key IDs versus the anchored historical set), fail closed on drift, and rehydration from the offline export without the original wrapping secret | I |
| K3 | Refresh with a durable operation ID and explicit phases (intent, interlock armed, dispatched, staged, promoted, cleared), each recovered idempotently; candidate promotion fenced on grant revision and operation ID | I |
| K4 | The refresh interlock is bound to grant, sink, account, endpoint generation, and operation on the retention authority shard and is checked inside admission and `delete_committed`; health publication and hold clearance are atomic; reauthorization and handoff fence older operations. Spec closed ([`architecture-v2-spec.md`](architecture-v2-spec.md) §5.5, §8.2) | I |

### Budget, telemetry, and periodic evaluation

| ID | Requirement | Close by |
| --- | --- | --- |
| B1 | Pre-dispatch reservation of worst-case quota and cost effects (V2 §3.3), carried across replacement attempts, including read-back, reconciliation, and DO wait duration | I |
| B2 | Measured cost per TiB and allowance headroom with the actual object-size distribution, including a backpressure test with one required sink blocked | C |
| B3 | Closed, secret-free structured Workers Logs for attempt transitions and failures (correlated by `attempt_id`, `generation_id`, `sink_id`, `pack_id`; never per chunk or raw URL/payload) and one Workers Analytics Engine data point per completed or abandoned stage (`stage`, `sink`, `outcome`, `bytes_in`, `bytes_out`, `wall_ms`, `part_count`, `retry_count`, `http_429_count`, `abandoned_bytes`), staying within included Workers Logs (20 M/month) and Analytics Engine (10 M/month) allowances | I |
| B4 | Scheduled weekly and monthly evaluation rollups (persisted in D1 with bounded retention rotation) joining Cloudflare GraphQL billing meters (Worker CPU-ms and requests, DO duration/requests/storage, R2 Class A/B ops and byte-hours, Queues ops, D1 reads/writes) with authoritative D1 verified-byte receipts and Analytics Engine stage distributions to compute per-stage CPU-ms per MiB, CPU-ms per TiB, monthly included-allowance TiB headroom, derived USD per TiB by meter, and wasted-attempt cost share | I |
| B5 | Graded cost and performance drift alerts (warning/critical persisted in D1 and routed to the alert sink) when CPU-ms per MiB, derived USD per TiB, projected monthly allowance burn, 429 rate, or abandoned-byte ratio regresses past baseline; repeatable canary re-benchmarking whenever pack targets, read shape, codec, or Workers runtime behavior changes | I |

## Part 3: Canary plan (draft for approval)

The canaries touch real Cloudflare and cloud-drive accounts and require
explicit approval before execution. Each runs on a dedicated, isolated test
bucket or test folder with bounded volume and no production data.

| Canary | Answers | Bound |
| --- | --- | --- |
| K-R2-write | R1, E1: **complete** — Worker binding checks recorded in the 2026-11-30 R2 worker canary report and S3-API presigned create-only, expiry-crossing in-flight commit, multipart completion, and temp-credential scope checks recorded in the 2026-12-01 R2 s3 write canary report | test bucket, ≤ 1 GiB |
| K-CPU | E3, D2: crypto Worker CPU-ms and peak memory per MiB for seal, encryption, and authentication passes; largest pack completing in one invocation. Local workerd results recorded in the 2026-11-30 worker crypto CPU report; deployed CPU-ms and R2 read throughput recorded in the 2026-11-30 R2 worker canary report and the 2026-11-30 R2 worker optimization canary report; peak memory and largest-pack eviction remain under E3 | synthetic data, ≤ 10 GiB processed |
| K-Drive | **complete** (the 2026-12-01 Google Drive worker canary report): `drive.file` enforces zero visibility of unrelated files; `files.generateIds`, `308` mid-upload / `200` post-complete resumable status, and immediate `sha256Checksum` + `headRevisionId` + `revisions/{id}` `206` Range read-back confirmed; 64 MiB native resumable upload reached `37.2 MiB/s` (1 GiB, `0.015 ms/MiB` CPU) and `55.6 MiB/s` across 4 parallel packs; V2 verify took `0.57 s` (`2.23 ms` CPU); full 1 GiB BYOB read-back reached `232.6 MiB/s` (`1.69 ms/MiB` CPU) with zero 429s | test folder, ≤ 20 GiB |
| K-Aliyun | **complete** (the 2026-12-01 Aliyun worker canary report): all Aliyun & `api.oplist.org` endpoints reachable with zero 429/risk control; native upload `0.04 ms/MiB` CPU, sequential per file (`PartNotSequential`), BYOB read-back `1.74 ms/MiB` CPU (6.8× lower than `pipeTo`); Tokyo placement (`aws:ap-northeast-1` / `NRT` + APAC R2) reached `22.5–25.2 MiB/s` single-file upload, `30.6 MiB/s` across 4 parallel packs, and `26.0 MiB/s` BYOB read-back (far ahead of `SEA`, `HKG`, `SIN`), with per-part stall timeouts still required; V1 and G5 canary parts closed | test folder, ≤ 20 GiB, paced well below documented limits |
| K-Cost | B2: dual-sink steady-state Worker CPU derived from completed canaries is `~5.0–6.1 M CPU-ms/TiB` (`~5–6 TiB/month` in included 30 M CPU-ms allowance, `~$0.10–0.12/TiB` overage); blocked-sink backlog and actual object-size distribution remain to measure during implementation | derived from the canaries above |

Outcomes are recorded as experiment evidence outside the public tree and
close or reshape the requirements above.
