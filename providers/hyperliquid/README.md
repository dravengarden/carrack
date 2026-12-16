# Hyperliquid provider

This crate owns Hyperliquid-specific source discovery, acquisition, parsing,
deterministic transformation, lineage, and quality rules. It produces immutable
artifacts for source-neutral transport; it does not implement R2 or another
storage driver.

The initial logical dataset layout is:

```text
/carrack/hyperliquid/
├── raw/       # immutable source-faithful artifacts and provenance
└── derived/   # versioned deterministic transformations
```

Dataset packages below each layer use source-owned partition paths. A derived
artifact must identify its transform contract and complete pinned input set
before publication.

## Qualification

`quality.rs` is the fail-closed provider decision boundary. A content scanner
must emit one strict `carrack-hyperliquid-quality-evidence/v1` observation for
every manifest artifact in exact path order. The evaluator checks byte and
schema identity, non-empty decoded rows, zero invalid rows, zero duplicate
provider keys, event-time containment, and contiguous equal dataset coverage.
It derives the decision and canonical reason codes; callers cannot supply a
`qualified` flag.

The evaluator then uses `carrack-core` to publish the exact qualified or
rejected manifest and `carrack-quality-report/v1` bytes expected by Corsair.
This does not make file existence a semantic quality claim: the scanner that
decodes CSV and Parquet content remains a required producer component.

`scanner.rs` implements Parquet scanning through an explicitly supplied
`DuckDB` executable and streams official `asset_ctxs.csv.lz4` through an
explicitly supplied `lz4` executable. It pins dataset-specific required fields,
primary keys, the exact asset-context header, UTC timestamps, and finite
numeric fields; rehashes every artifact before scanning; and emits only the
strict evidence above.

Live samples confirmed that order-book `date=` partitions use UTC day
boundaries. A first scanner implementation incorrectly applied a second
timezone interpretation to `epoch_ms`; the query now formats that UTC-naive
value directly. Samples also exposed partial 1430- and 1432-minute market
files. Until instrument lifecycle evidence can distinguish legitimate mid-day
listing from missing data, any order-book file other than the complete
1440-minute grid is rejected as `incomplete-orderbook-minute-grid`.
Asset contexts are supporting availability evidence, not lifecycle authority:
their rows contain market state but no explicit listing or delisting event.
For example, the official 2026-06-13 archive contains all 1440 minute rows for
`ETHFI`, while its sampled order-book file begins at 00:10 UTC; that partition
is therefore missing data rather than a legitimate mid-day listing.

`universe.rs` defines `carrack-hyperliquid-market-availability/v1`, the strict
provider-to-research contract for daily point-in-time market observations. Each
entry binds one date and market to an exact source artifact digest, UTC
observation bounds, unique UTC-minute-bucket count, and complete/partial grid
status. Source samples need not land exactly at second zero. Lifecycle stays
explicitly `unknown`: neither Carrack nor Corsair may infer listing or delisting
from observation presence or absence. The contract is intentionally market
availability evidence rather than a precomputed strategy eligibility decision.

`carrack-hyperliquid-scan` reads one generation manifest from stdin. Its
`--output-document` option emits the combined `bundle` (the default),
standalone `quality`, or standalone `market-availability` JSON. The standalone
availability document is directly consumable by
`corsairctl data availability-audit`; no field-extracting adapter is required.
DuckDB, lz4, and the materialization root are explicit absolute arguments, so
an orchestration harness can pin the decoder environment without hidden PATH
resolution.
