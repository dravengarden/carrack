# Pump.fun provider

This crate owns Pump.fun source identity, Solana subscription semantics,
historical extraction plans, and future IDL-based transforms. Storage,
credentials, billing authority, and generic download protocols remain outside
the provider.

The provider pins the official `pump-fun/pump-public-docs` revision
`9c82f61cb711b044a17f770ab8ce9f9bdf78f333`, the deployed Pump and PumpSwap
program addresses, and SHA-256 identities for both official IDLs. A new IDL is
a new reviewed transform input; it never silently changes the meaning of an
existing generation.

## Exploratory realtime capture

`carrack-pumpfun-capture` is deliberately finite and non-production. It uses a
credential-free Solana WebSocket endpoint, subscribes at `confirmed`
commitment, preserves every successful notification's complete original text
inside a Zstd JSONL record, and retains failed-transaction volume only as
bounded receipt counters. It does not decode Pump events in the network path.

```bash
cargo run -p pumpfun-provider --bin carrack-pumpfun-capture -- \
  --commitment confirmed \
  --maximum-runtime-seconds 60 \
  --output /absolute/non-system-disk/pumpfun-sample.jsonl.zst \
  --receipt /absolute/non-system-disk/pumpfun-sample.receipt.json
```

The default public Solana endpoint is suitable only for a bounded development
sample. A qualified continuous capture requires an independently accepted
endpoint, gap evidence, later fork reconciliation, and redundant coverage.
Use `processed` only when the experiment also retains a confirmed or finalized
comparison path; processed observations are the useful causal input for a
latency study, not final chain truth.

## Event decoding

The decoder requires both the raw artifact and its capture receipt. It verifies
the source SHA-256, byte count, selection digest, commitment, Pump-only program
membership, and accepted-record count before applying the pinned Borsh layouts:

```bash
cargo run -p pumpfun-provider --bin carrack-pumpfun-decode -- \
  --input /absolute/non-system-disk/pumpfun-sample.jsonl.zst \
  --capture-receipt /absolute/non-system-disk/pumpfun-sample.receipt.json \
  --output /absolute/non-system-disk/pumpfun-events.jsonl.zst \
  --receipt /absolute/non-system-disk/pumpfun-events.receipt.json
```

The v2 transform emits launch, trade, completion, and PumpSwap-migration events
once per transaction signature. It preserves the first causal receive
coordinates, counts exact WebSocket replays in the decode receipt, and fails
before publication if a repeated signature changes slot or decoded semantics.
Raw delivery remains untouched. Known non-economic IDL events, foreign-program
data, unknown Pump discriminators, and truncated invocation traces remain
explicit receipt evidence; unknown or truncated input blocks qualification.

Legacy v1 decode receipts remain readable for immutable historical generation
verification, but source reconciliation accepts only replay-deduplicating v2
artifacts.

## Capture generations

Longer research remains a sequence of finite segments. After each Pump-only
segment has raw and decoded artifacts for `processed`, `confirmed`, and
`finalized`, an explicit provider plan can verify every artifact through both
receipt chains and expand it into Carrack's source-neutral generation contract:

```bash
carrack generation-plan-pumpfun-capture \
  --plan /absolute/non-system-disk/pumpfun-capture-plan.json \
  --output /absolute/non-system-disk/pumpfun-generation-build.json

carrack generation-build \
  --spec /absolute/non-system-disk/pumpfun-generation-build.json \
  --output /absolute/non-system-disk/pumpfun-generation-manifest.json
```

The plan enumerates paths relative to one absolute source root; it never lists
or infers directory membership. Every `segment_id` must contain exactly one
aligned commitment triple. The planner rejects symlinks, duplicate paths,
artifact drift, receipt drift, missing peers, overlapping same-commitment
intervals, excessive peer start/finish skew, and a knowledge cutoff before the
latest capture finish. The resulting manifest is still exploratory. Gaps,
semantic overlap, endpoint independence, and finalized coverage remain
provider quality evidence rather than generic manifest-builder assumptions.

## Commitment reconciliation

`carrack-pumpfun-reconcile` keeps deterministic source inspection separate from
network acquisition and the final quality decision:

```bash
carrack-pumpfun-reconcile audit \
  --generation-plan /absolute/pumpfun-capture-plan.json \
  --segment-id segment-0001 \
  --start-trim-seconds 300 \
  --end-trim-seconds 120 \
  --audit /absolute/source-audit.json \
  --finality-request /absolute/finality-request.json

carrack-pumpfun-reconcile acquire-finality \
  --audit /absolute/source-audit.json \
  --finality-request /absolute/finality-request.json \
  --output /absolute/finality-evidence.json

carrack-pumpfun-reconcile finalize \
  --audit /absolute/source-audit.json \
  --finality-request /absolute/finality-request.json \
  --finality-evidence /absolute/finality-evidence.json \
  --output /absolute/source-quality-receipt.json
```

The offline audit reverifies the complete generation receipt chain, requires
v2 unique decoded artifacts, compares processed/confirmed/finalized slots and
decoded semantics, and emits only interior processed signatures that are
missing from finalized delivery but match confirmed evidence. Acquisition uses
`getSignatureStatuses` in fixed batches of at most 256 with
`searchTransactionHistory=true`; exact response bodies and their SHA-256
identities remain in the evidence. Finalization reparses those bodies and
recomputes every observation.

This closes exact replay delivery and observed-union finality gaps. It does not
enumerate the ledger independently, so the receipt always remains exploratory,
sets `independent_enumeration_complete=false`, and cannot qualify a generation.

## Historical BigQuery plan

The main `carrack` binary renders, but never executes, a bounded Standard SQL
export:

```bash
carrack pumpfun-big-query-export-sql \
  --plan ./providers/pumpfun/examples/bigquery-export-plan.json \
  --output ./pumpfun-export.sql
```

The operator must first inspect current BigQuery table metadata and run a dry
query to bind bytes processed and cost. Google identity, billing-project
selection, and GCS creation are separate authority and are not inferred from a
Google Drive OAuth token.

See [Pump.fun acquisition and research readiness](../../docs/pumpfun-data-acquisition.md)
for measured source volume, current blockers, and qualification gates.
