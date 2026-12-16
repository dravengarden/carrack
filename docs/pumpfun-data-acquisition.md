---
type: design
description: Pump.fun chain acquisition, source quality findings, and research-readiness gates.
---

# Pump.fun acquisition and research readiness

## Decision

Money-grade momentum research must be rebuilt from authoritative Solana events.
The downloaded third-party corpus remains useful for feature discovery, but it
cannot supply execution outcomes: it misses most known graduations in its early
window and also truncates some transactions for tokens independently known to
have graduated.

Carrack therefore owns two independent Pump.fun acquisition paths:

1. a historical Solana transaction export whose exact query, bytes, source
   table metadata, and output objects are frozen before decoding; and
2. a future realtime feed that records causal availability before any Pump IDL
   interpretation.

Pump event decoding and economic normalization stay in `providers/pumpfun`.
BigQuery, GCS, Old Faithful, and WebSocket transport do not become downloader
driver semantics.

## Pinned on-chain source

The source contract reviewed on 2026-08-11 is the official
[`pump-public-docs`](https://github.com/pump-fun/pump-public-docs) revision
`9c82f61cb711b044a17f770ab8ce9f9bdf78f333`:

| Program | Address | IDL SHA-256 |
|---|---|---|
| Pump bonding curve | `6EF8rrecthR5Dkzon8Nwu78hRvfCKubJ14M5uBEwF6P` | `b90bc471327f671449271d5d1d42354d1fae6f5a06502f5834459a3108138e49` |
| PumpSwap | `pAMMBay6oceH9fJKBRHGP5D4bD4sWpmSwMn52FMfXEA` | `6b5c7ec4e5ef9742fa99dc57b0d75b1031b379bba02a7e1b3c5a4cad68d77e56` |

The Pump `TradeEvent` contains direction, SOL and token amounts, post-trade
virtual and real reserves, fee recipient, protocol fee, and creator fee. The
`CreateEvent`, `CompleteEvent`, and migration event supply launch and graduation
coordinates. Exact `Program data:` bytes can therefore be decoded later without
issuing one historical RPC request per trade.

## Existing corpus quality finding

The local `Slinky21/Pumpfun_Memecoin_Corpus` copy was byte-verified against
Hugging Face revision `13bec2bf3089d56d50c35e602616d1b993bb37f5` and contains
798,430 tokens plus 33,581,765 trade rows for 2026-06-05 through 2026-07-14.
Byte identity does not imply semantic completeness.

Against the independently published
[`red-pump-2026-v1`](https://zenodo.org/records/20633603) launch/outcome data:

| Overlap check | Count |
|---|---:|
| Shared mint addresses | 108,629 |
| RED graduated | 275 |
| Corpus graduated | 6 |
| Graduated in both | 1 |
| RED-only graduated | 274 |

Several RED graduates also end in the corpus seconds after launch with reserve
states far below completion. Snapshot and final trade states disagree for
39,881 of 549,015 directly comparable mints. The corpus can generate hypotheses
and development fixtures, but its labels, snapshots, and apparent absence of
later trades cannot qualify a return series.

## Realtime source and measured volume

The official Solana `logsSubscribe` method accepts one mentioned address per
subscription and returns slot, signature, transaction error, and complete log
lines. The public mainnet endpoint was reachable on 2026-08-11, but Solana's
[cluster documentation](https://solana.com/docs/references/clusters) explicitly
states that public endpoints are rate-limited and not intended for production.

Five bounded Hawk probes used no account; commitment is explicit where it
differs from `confirmed`:

| Sample | Notifications | Input bytes | Event lines | Important observation |
|---|---:|---:|---:|---|
| Pump + PumpSwap, 30 s | 41,381 | 68,467,877 | 14,164 | 1,379 notifications/s and 2.28 MB/s during a burst |
| Pump only, 20 s | 5,371 | 6,086,638 | 611 | 4,837 notifications were failed transactions |
| Carrack Pump only, 30 s | 24,381 | 26,152,146 | 2,246 | 4,184 successful notifications preserved; 20,196 failures aggregated |
| Carrack Pump processed, 300 s | 127,050 | 143,945,887 | 14,523 | 14,353 successful notifications preserved; no reconnect |
| Carrack Pump confirmed, 300 s | 126,765 | 143,373,128 | 14,419 | 14,275 successful notifications preserved; no reconnect |

For the second sample, gzip level 1 reduced the complete stream to 796,394
bytes, a 7.64x ratio. Straight-line projections were 26.3 GB/day raw, 3.44
GB/day compressed, and about 1.00 GB/day for exact event payload bytes. These
short samples establish architecture and bounds, not a capacity forecast.

The third sample exercised the checked-in collector end to end. Its 4,184
records decompressed to 9,767,133 bytes and compressed to 836,865 bytes. The
receipt and an independent readback agreed on record count, byte count, and
SHA-256 `4fe9c2a2b451f2424ae28ebc7af472a584f4e25f87e51a5395d2419baac5f95f`;
an extracted wrapper also reproduced the original notification's signature and
slot. The sample used one connection with no reconnect or connection failure.

The five-minute processed artifact compressed to 4,069,444 bytes and its
decoded transactions to 2,156,361 bytes. At that particular load, straight-line
storage projections are about 1.17 GB/day for preserved successful raw records
and 0.62 GB/day for decoded transaction records. The corresponding full input
stream would be about 41.5 GB/day per connection, most of it failed transaction
payloads that the collector deliberately aggregates. These are planning
observations from one short interval, not quotas or capacity guarantees.

The exploratory collector consequently:

- parses only the stable Solana JSON-RPC envelope;
- records receive time, connection epoch, sequence, program, slot, signature,
  and the complete successful notification text;
- does not decode Pump event discriminators on the network path;
- aggregates failed notification count and bytes instead of retaining spam
  payloads; and
- emits an immutable selection digest, compressed-file SHA-256, and receipt.

The matching event transform requires that receipt as a second input. It binds
the raw file's path, bytes, SHA-256, selection digest, commitment, Pump-only
membership, and accepted-record count before decoding. Invocation-stack
tracking attributes `Program data:` to Pump rather than to nested token or
metadata programs. Unknown Pump discriminators or truncated traces remain gap
evidence and block qualification. Transform v2 additionally admits each
transaction signature once, counts exact source replays, and rejects any replay
whose slot or decoded semantics differ. The original raw delivery remains
immutable; legacy v1 receipts remain readable only for historical verification.

Dropping failed payloads is a provider-owned semantic choice: failed
transactions do not mutate curve state. Their aggregate pressure remains
available as a possible congestion feature. Any study of transaction failure
content needs a separate explicitly retained dataset.

## Initial causal observation

The 30-second decoded sample is far too small for strategy inference, but it
already invalidates a naive execution assumption. All seven observed launches
had the creator equal to the creating user, and all seven included that user's
first buy in the same transaction as `CreateEvent`. A solo strategy reacting to
the creation notification cannot trade at the pre-bundle reserve state.

Four launches received a later non-creator trade in the observed window. At
`confirmed`, the first such trade arrived about 0.24 ms, 10.52 ms, 22.60 ms,
and 5.03 s after the create transaction notification; the other three had no
external trade before capture ended. The two visibly active launches began
with creator buys of about 9.88 SOL and 5 SOL, moved to roughly 1.77x and 1.36x
the initial reserve-price state inside the creation transaction, and reached
roughly 3.63x and 3.47x during the short window. By contrast, one creator
bundled about 85 SOL and moved the reserve price roughly 14.70x without any
observed external follow-through.

This supports two research rules, not a trading conclusion: entry prices must
begin after the bundled creator trade, and creator size alone is not a momentum
label. A paired `processed`/`confirmed` capture is required to measure whether
an unaffiliated observer has usable reaction time.

## Paired commitment finding

The five-minute paired capture started its two processes about 11 ms apart. All
14,275 successful signatures seen by `confirmed` were also seen by `processed`,
with identical slots and decoded event semantics. The 78 processed-only
signatures all arrived during the first five seconds and predated the first
confirmed notification, so they are a subscription-start boundary rather than
observed fork loss. Both decoded paths contained 139 creations, four
completions, four migrations, no unknown Pump event, and no truncated trace.

The public endpoint did not provide a trustworthy latency benchmark. Across
the 139 matched creation transactions, confirmed receive time minus processed
receive time had a median of about 91 ms, but confirmed arrived first for 56
transactions; the full range was roughly -5.00 s to +2.59 s. Excluding the
first minute improved the median processed lead to about 133 ms, yet confirmed
still arrived first for 31 of 108 creations. Separate public-RPC connections
therefore measure endpoint queueing and backend skew as well as commitment.
This experiment establishes semantic overlap, but not a solo execution latency
budget. That budget needs colocated processed/confirmed feeds from a dedicated
provider or one Geyser source with server-side observation timestamps.

The same interval contained 116 launches with a full 60-second follow-up. The
later frozen audit excluded every trade in the creation signature and counted
38 launches with a later non-creator trade within one second, 48 within five
seconds, and 59 within 60 seconds. Among the 59 active launches, median first
external arrival was about 484 ms, while the 90th percentile was about 9.39 s.
These receive-time facts describe the sample only; wallet linkage, bundle
membership, priority fees, and executable fills remain unresolved.

## Finite capture generation boundary

Continuous research is assembled from bounded capture segments rather than one
unbounded mutable file. Each admitted segment has four artifacts for each of
`processed`, `confirmed`, and `finalized`: preserved raw notifications, its
capture receipt, decoded event transactions, and its decode receipt.

`carrack generation-plan-pumpfun-capture` accepts only explicit relative paths
below one absolute source root. Before emitting Carrack's generic generation
build specification, it rehashes raw and decoded artifacts, verifies both
receipt chains, requires one aligned commitment triple per `segment_id`, and
rejects duplicate or overlapping membership. Start and finish skew are bounded
so independently launched peers cannot be silently represented as one interval.
The knowledge cutoff must include the latest capture finish.

This planner closes byte identity and membership; it does not claim source
completeness. A provider quality stage must still measure boundary-only
signatures, reconnect gaps, processed/confirmed/finalized semantic overlap,
daily launch counts, and independent endpoint coverage. Until that stage exists
and passes, the generic manifest remains `exploratory`.

## Observed-union reconciliation

The first one-hour aligned triple exposed two failures that healthy connection
counters missed. Finalized delivery contained 439 exact replay rows across 224
signatures, while 230 interior event-bearing signatures observed identically at
processed and confirmed were absent from the finalized subscription. There
were no processed/finalized slot or decoded-semantic mismatches and no interior
finalized-only event transaction.

The replay-deduplicating v2 transform reduced the finalized event artifact from
110,608 emitted rows to 110,329 unique event transactions while retaining all
439 raw replay observations in receipt counters. A provider-owned offline audit
then reproduced the same 230-signature gap. One bounded
[`getSignatureStatuses`](https://solana.com/docs/rpc/http/getsignaturestatuses)
request used the method's 256-signature ceiling and
`searchTransactionHistory=true`; all 230 signatures were successful,
`finalized`, and in their expected slots.

`carrack-pumpfun-reconcile` now enforces this sequence:

1. `audit` reverifies the generation and both receipt chains, compares unique
   v2 event semantics, and freezes the exact status request;
2. `acquire-finality` makes only those bounded public RPC requests and preserves
   each exact response body plus SHA-256; and
3. `finalize` reparses the preserved bodies and recomputes the bounded source
   decision offline.

The old research generation remains rejected under its pre-registered
zero-duplicate and zero-gap gate. Re-decoding it after the fact validates the
repair but cannot turn it into an unseen strategy sample. The reconciliation
receipt also fixes `independent_enumeration_complete=false`, which makes it
ineligible for provider qualification: a single endpoint's observed union can
show that a delivered transaction finalized, but it cannot prove that every
relevant ledger transaction was delivered by any of the three subscriptions.

## Historical source order

### Google BigQuery

Google lists Solana as a community dataset at
`bigquery-public-data.crypto_solana_mainnet_us`. The upstream
[`blockchain-etl/solana-etl`](https://github.com/blockchain-etl/solana-etl)
schema includes block and transaction order, fee, accounts, logs, balance
changes, and token balances. Its release notes disclose small missing-block and
duplicate/missing-transaction populations in the initial upload.

Carrack renders an `EXPORT DATA` query that is bounded by UTC dates, successful
status, exact Pump program membership, and presence of `Program data:`. Before
execution, the operator must:

1. authenticate a GCP identity and choose a billing project;
2. inspect current table partitioning, clustering, size, and latest timestamp;
3. run a dry query and accept the exact bytes processed and cost ceiling; and
4. export to a new immutable GCS wildcard, then freeze every object digest.

The Hawk environment currently has neither `gcloud` nor `bq`, and an anonymous
BigQuery metadata request returns HTTP 401. The existing Google Drive token has
only Drive file authority and must not be widened or reused implicitly.

### Yellowstone Old Faithful

[`yellowstone-faithful`](https://github.com/rpcpool/yellowstone-faithful) is a
Solana Foundation-funded, content-addressed ledger archive. Public epoch CARs
cover the target 2026 period; sampled epoch 900 through 1000 objects were
roughly 527-770 GB each. The compressed get-signatures-for-address index for
epoch 925 alone was 39,871,770,824 bytes.

The public `rpc.old-faithful.net` endpoint returned Cloudflare 530 / tunnel
error 1033 during the 2026-08-11 probe. CAR files remained range-readable. The
preferred free historical path is to retry the public RPC and pin returned
transactions; bulk local index download is a fallback only after a byte and
storage plan demonstrates it is cheaper than BigQuery or a bounded archival
RPC campaign.

## Qualification gates

No current Pump.fun generation is qualified. Promotion requires all of the
following:

- byte-pinned source objects and official IDL identities;
- complete date and slot coverage with explicit gap evidence;
- deterministic event decode and transaction-order tests;
- reconciliation of `confirmed` observations against finalized chain state;
- independent launch and graduation count comparison by day;
- realistic fee, priority-fee, slippage, failed-entry, and failed-exit models;
- a development period separated from an untouched forward holdout; and
- for continuous capture, a dedicated endpoint plus redundant overlap evidence.

Until those gates pass, Corsair may consume the sources only through an
explicit exploratory override and must not describe results as deployable
capital evidence.
