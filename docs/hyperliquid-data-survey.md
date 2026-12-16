---
description: "Use the metadata-only historical survey before selecting Hyperliquid source datasets or inventory windows."
---

# Hyperliquid historical data survey

This document defines the first historical-data discovery pass for Data
Provider. Discovery is metadata-only: it may list S3 objects and aggregate
their advertised sizes, but it must not fetch object bodies, Parquet footers,
or per-object headers. A later, separately approved Lightsail workflow may
sample or download content.

## Research scope

The first research release should support:

- time-series and cross-sectional momentum;
- Turtle-style breakout systems;
- short- and medium-horizon mean reversion;
- Hyperliquid spot-perpetual funding carry; and
- later execution-cost studies on a deliberately limited L2 window.

The initial scope includes every point-in-time market available from the main
Hyperliquid perpetual DEX and spot venue. Third-party DEX coverage means every
HIP-3 DEX exposed by the selected source, not only markets that remain listed
today. The 2026-07-16 inventory found `hyperliquid`, `xyz`, `cash`, `hyna`,
`flx`, `km`, `vntl`, `mkts`, and `para`. This already differs from the shorter
list in the public schema documentation, so discovery must treat the bucket as
observed metadata rather than rely on a hand-maintained permanent inventory.

This survey does not cover external exchanges such as Binance, Bybit, or OKX.
Cross-exchange funding or basis research requires separate provider crates and
point-in-time instrument mappings for those venues.

## Available sources

### Hyperliquid official archive

The official documentation describes three relevant S3 families:

| Bucket or prefix | Region | Data | Historical use |
|---|---|---|---|
| `s3://hyperliquid-archive/market_data` | `us-east-1` | Per-coin L2 book snapshots | Spread, depth, and execution-cost studies |
| `s3://hyperliquid-archive/asset_ctxs` | `us-east-1` | Asset-context CSV archives | Mark, oracle, funding, open interest, and market state |
| `s3://hl-mainnet-node-data/node_fills_by_block` | `ap-northeast-1` | Node fills batched by block | Authoritative trade/fill reconstruction |
| `s3://hl-mainnet-node-data/node_fills` | `ap-northeast-1` | Older API-shaped fills | Historical compatibility |
| `s3://hl-mainnet-node-data/node_trades` | `ap-northeast-1` | Older node trade format | Historical compatibility; requires a distinct decoder |
| `s3://hl-mainnet-node-data/explorer_blocks` | `ap-northeast-1` | Explorer blocks | Protocol-level reconstruction |
| `s3://hl-mainnet-node-data/replica_cmds` | `ap-northeast-1` | Ordered replica commands | Full replay and future order-level work |

The official archive states that `hyperliquid-archive` is uploaded roughly
monthly, may be delayed, and may have missing data. It does not provide
historical candles or spot data through that bucket. Official funding history
and point-in-time metadata available through APIs are separate acquisition
surfaces and must not be inferred from current metadata.

References:

- <https://hyperliquid.gitbook.io/hyperliquid-docs/historical-data>
- <https://hyperliquid.gitbook.io/hyperliquid-docs/for-developers/api/info-endpoint/perpetuals>
- <https://hyperliquid.gitbook.io/hyperliquid-docs/for-developers/api/info-endpoint/spot>

### Hydromancer Reservoir

Reservoir is a free, no-API-key S3 dataset for which the requester pays AWS
request and transfer charges. Its documented Parquet datasets are:

| Dataset | Partitioning | Important fields and subsets | Research use |
|---|---|---|---|
| One-second candles | DEX and date | OHLC, base/quote volume, trade count, perp/spot identity | All bar-based strategies |
| Fills | Global or DEX, asset class, subtype, and date | Price, size, side, fee, transaction/order/trade IDs | Trade reconstruction and cost models |
| Fill subsets | DEX, subtype, and date | Liquidations, ADL, builder fills, TWAP fills | Event studies and crowding signals |
| Daily snapshots | Global or DEX and date | Perp positions, spot balances, account values | Position concentration and crowding |

The documented candle files are sparse one-second bars and can be aggregated
deterministically to one minute and larger intervals. Snapshot coverage begins
around August 2025 and has known missing dates. Hydromancer is a convenient
derived source, not an authoritative replacement for official raw data.

References:

- <https://docs.hydromancer.xyz/reservoir>
- <https://docs.hydromancer.xyz/reservoir/schema-reference/candles>
- <https://docs.hydromancer.xyz/reservoir/schema-reference/fills>
- <https://docs.hydromancer.xyz/reservoir/schema-reference/snapshots>

### Community samples and commercial indexes

Kaggle and Hugging Face contain free Hyperliquid samples, including short L2
windows and precomputed microstructure features. These are useful for decoder
prototypes and schema exploration, but their short windows, selected assets,
and transformed features make them unsuitable as the canonical research
history. Dwellir and similar indexed services may be evaluated later against a
specific coverage or latency gap; they are not required for the first pass.

## Metadata-only size inventory

The size of a Requester Pays dataset must be measured from the current object
listing. Public documentation does not publish a complete byte count, and row
count extrapolation is unreliable for sparse candles and compressed Parquet.

Inventory output must contain, per bucket and prefix:

```text
bucket
region
prefix
object_count
compressed_bytes
first_key
last_key
first_last_modified
last_last_modified
inventory_observed_at
```

The first pass should enumerate these prefixes independently:

```text
s3://hydromancer-reservoir/global/candles/1s/
s3://hydromancer-reservoir/global/fills/raw/
s3://hydromancer-reservoir/global/fills/spot/all/
s3://hydromancer-reservoir/by_dex/*/fills/perp/all/
s3://hydromancer-reservoir/by_dex/*/fills/perp/liquidations/
s3://hydromancer-reservoir/by_dex/*/fills/perp/adl/
s3://hydromancer-reservoir/by_dex/*/fills/perp/twap_fills/
s3://hydromancer-reservoir/global/snapshots/perp/all/
s3://hydromancer-reservoir/global/snapshots/spot/
s3://hydromancer-reservoir/global/snapshots/account_values/
s3://hyperliquid-archive/market_data/
s3://hyperliquid-archive/asset_ctxs/
s3://hl-mainnet-node-data/node_fills_by_block/
s3://hl-mainnet-node-data/node_fills/
s3://hl-mainnet-node-data/node_trades/
s3://hl-mainnet-node-data/explorer_blocks/
s3://hl-mainnet-node-data/replica_cmds/
```

Wildcards above describe logical groups; S3 API calls must use concrete
prefixes. The inventory must first discover DEX names and then enumerate each
concrete DEX prefix.

### Planning range before inventory

The following ranges are capacity placeholders, not measured facts:

| First-release component | Planning range |
|---|---:|
| All-market one-second candles | 50-250 GB |
| All-market one-minute derived bars | 5-30 GB |
| Twelve months of all-market fills | 150-500 GB |
| Liquidation, ADL, and TWAP subsets | 5-30 GB |
| Available daily snapshots | 50-300 GB |
| Funding, metadata, and asset contexts | 1-10 GB |

Excluding L2, plan for 250 GB to 1 TB of compressed source input and 10 GB to
60 GB of derived research data. L2 is intentionally excluded because even a
limited multi-asset window may dominate the total and must be sized from the
official listing before selection.

Lightsail allowance consumption is approximately source bytes received plus
artifact bytes sent. For example, reading 500 GB in-region and exporting only
30 GB of derived artifacts consumes about 530 GB of allowance; exporting the
500 GB raw input as well raises that to about 1.03 TB.

The monthly allowance is prorated from cumulative instance-hours; it is not
credited in full when an instance is created. Operational circuit breakers
must therefore cap total network usage against the smaller of the absolute run
limit and a safety-discounted, hourly-accrued allowance. The first official
pilot uses 70% of a conservative decimal 2 TB monthly allowance and the actual
number of hours in the creation month.

## Measured inventory on 2026-07-16

The inventory used only `ListObjectsV2` and object metadata. It did not call
`GetObject`, inspect a Parquet footer, or download source content. Sizes below
are compressed object sizes in decimal GB or TB. They are a reproducible
snapshot, not a promise that the upstream buckets remain unchanged.

### Hydromancer directory and size

```text
s3://hydromancer-reservoir/
├── global/
│   ├── candles/1s/
│   ├── fills/{raw,spot,outcome}/
│   └── snapshots/{account_values,perp,spot}/
├── by_dex/<dex>/
│   ├── candles/1s/
│   ├── fills/perp/{all,adl,builder_fills,liquidations,twap_fills}/
│   ├── orderbook/1m/{perps,spot,outcome}/
│   └── snapshots/perp/
└── _pre_hip4_unification_backup/
```

| Dataset | Objects | Compressed size | Observed coverage |
|---|---:|---:|---|
| Entire bucket, including duplicate materializations | 130,932 | 453.83 GB | Varies by dataset |
| Global one-second candles | 349 | 11.96 GB | 2025-07-31 through 2026-07-14 |
| Global raw fills | 352 | 172.34 GB | 2025-07-28 through 2026-07-14 |
| Global account-value snapshots | 300 | 11.42 GB | 2025-07-29 through 2026-07-14 |
| Global perp snapshots | 300 | 4.98 GB | 2025-07-29 through 2026-07-14 |
| Global spot snapshots | 300 | 24.13 GB | 2025-07-29 through 2026-07-14 |
| All per-DEX one-minute orderbooks | 119,113 | 16.74 GB | Mostly 2025-12-15 onward |

An operational metadata-only refresh at `2026-07-16T19:23:18Z` observed the
continuously appended full bucket at **131,596 objects and 455.70 GB**, with
manifest SHA-256
`8044b5552c8dcacae6dfe7280a15b5feb24e995b42401c878f3249d871e0413c`.
Keep the table above as its historical survey snapshot; do not silently use
either count as a future campaign manifest without refreshing the inventory.

The bucket deliberately materializes the same economic records through global,
per-DEX, `all`, and event-subset paths. Summing every object therefore
overstates the bytes required for a canonical research copy. A non-duplicated
selection of global candles, global raw fills, the three global snapshot
families, and all per-DEX one-minute orderbooks is approximately **241.59 GB**.
The smaller bar/state/orderbook set without raw fills is approximately **69.24
GB**.

Hydromancer global candles and raw fills have no missing daily directory from
their first through last observed dates. Account-value snapshots miss 52 daily
directories, including 2025-08-01 and the continuous 2025-10-25 through
2025-12-14 interval. Snapshot-dependent studies must expose those dates as
missing rather than forward-fill accounts or positions.

The main Hyperliquid materializations dominate the useful data: main-DEX perp
fills are 114.58 GB, while `xyz` perp fills are 28.52 GB. The remaining HIP-3
DEXes are individually much smaller. Event subsets are physically duplicated
from `all` or `raw` and should normally be derived locally instead of copied.

### Official archive directory and size

```text
s3://hyperliquid-archive/
├── market_data/YYYYMMDD/hour/l2Book/coin.lz4
├── asset_ctxs/YYYYMMDD.csv.lz4
└── Testnet/
```

| Dataset | Objects | Compressed size | Observed coverage |
|---|---:|---:|---|
| L2, 2023 partial year | 302,948 | 85.74 GB | 2023-04-15 through 2023-12-31 |
| L2, 2024 | 1,178,199 | 512.46 GB | 2024-01-01 through 2024-12-31 |
| L2, 2025 | 1,622,285 | 755.05 GB | 2025-01-01 through 2025-12-31 |
| L2, 2026 partial year | 829,836 | 291.65 GB | 2026-01-01 through 2026-06-29 |
| **L2 total** | **3,933,268** | **1.645 TB** | 2023-04-15 through 2026-06-29 |
| Asset contexts | 1,137 | 9.29 GB | 2023-05-20 through 2026-06-29 |
| Testnet replica object | 1 | 0.12 GB | One 2024 object |

The L2 directory has 16 missing daily partitions inside its observed range:
2024-01-10, 2024-02-01, 2025-10-17 through 2025-10-22, and 2025-11-18
through 2025-11-25. Those are source gaps, not zero-liquidity days.

### Official node-data directory and size

```text
s3://hl-mainnet-node-data/
├── node_trades/hourly/
├── node_fills/hourly/
├── node_fills_by_block/hourly/
├── misc_events_by_block/hourly/
├── explorer_blocks/<100M-block shard>/
└── replica_cmds/<checkpoint>/
```

| Dataset | Objects | Compressed size | Observed key range |
|---|---:|---:|---|
| Older node trades | 1,542 | 15.13 GB | 2025-03-22 through 2025-06-21 |
| Older API-shaped node fills | 1,507 | 31.81 GB | 2025-05-25 through 2025-07-27 |
| Fills batched by block | 8,480 | 225.72 GB | 2025-07-27 through 2026-07-15 |
| Misc events batched by block | 6,991 | 58.73 GB | 2025-09-27 through 2026-07-15 |
| Explorer blocks | 10,734,945 | 21.94 TB | Block history through about 1.074B |
| Replica commands | 59,811 | 68.42 TB | Checkpointed command history through 2026-07-15 |

The old node datasets overlap in time and differ in format. They must be joined
by an explicit compatibility contract, not concatenated blindly. Explorer and
replica data are protocol-replay inputs measured in tens of terabytes; neither
is justified by the first bar/funding research release.

### Listing cost

The completed scans plus abandoned serial attempts and rate-limit retries are
estimated to remain below USD 0.20 at current LIST rates. AWS billing data is
not instantaneous, so this is a request-count estimate rather than a posted
invoice. No object body transfer was performed.

## Official versus Hydromancer decision

| Dimension | Hyperliquid official | Hydromancer Reservoir |
|---|---|---|
| Authority | Canonical upstream or node output | Third-party parsing and deterministic materialization |
| Bar usability | No historical candle bucket | Ready-to-query sparse one-second Parquet |
| Spot and HIP-3 coverage | Fragmented across APIs and node data | Unified perp, spot, outcome, and nine observed DEXes |
| Execution data | Raw hourly per-coin L2, 1.645 TB | Compact per-market one-minute orderbooks, 16.74 GB |
| Trade data | Node formats require compatibility handling | Standardized 26-column fills Parquet |
| Funding and oracle state | Asset contexts and official APIs are authoritative | Not a complete replacement for historical funding state |
| Full replay | Explorer blocks and replica commands | Not provided |
| Gaps | Documented and measured L2 gaps | Complete daily candles/fills in its shorter range; snapshots have a long gap |
| First-release operational cost | High decode and storage cost | Low-friction DuckDB/Parquet research input |

The recommended first release is deliberately hybrid:

1. Use Hydromancer global one-second candles and global raw fills as the
   primary research history for every observed main, spot, outcome, and HIP-3
   market.
2. Use Hydromancer global snapshots only as optional crowding features with an
   explicit missingness mask.
3. Copy Hydromancer one-minute orderbooks for broad execution-cost screening;
   use official L2 only for selected assets and periods that survive alpha
   screening.
4. Use official asset contexts and official funding APIs as the authoritative
   funding, oracle, mark, open-interest, and contract-state source.
5. Use official `node_fills_by_block` for sampled or full cross-validation of
   Hydromancer fills. Do not copy duplicate Hydromancer subset directories.
6. Defer explorer blocks and replica commands until a strategy demonstrates a
   requirement for order-level or protocol-state replay.

The recommended broad first download is approximately **250.88 GB** before
local recompression: the 241.59 GB canonical Hydromancer research selection
plus 9.29 GB of official asset contexts. A smaller first pass without raw fills
is approximately **78.54 GB**. Official L2 and node fills should be proposed as
separate, measured expansions rather than silently included.

This choice optimizes time to trustworthy medium-frequency research without
treating third-party transformations as truth. Raw source identity, object
size, ETag when meaningful, observation time, and digest after approved
download must remain in lineage so any Hydromancer-derived conclusion can be
checked against official data.

## Survivorship and historical-selection bias

### Risks by source

| Source | Bias risk | Required treatment |
|---|---|---|
| Current perp or spot metadata | High | Never use current listings as a historical universe |
| Hydromancer candles and fills | Medium | Detect first/last observation and distinguish no activity from missing partitions |
| Hydromancer named DEX prefixes | Medium | Snapshot DEX discovery; retain delisted and renamed DEX/market identities |
| Hydromancer account snapshots | High for pre-August-2025 studies | Exclude unavailable periods rather than filling backward |
| Official monthly archive | Medium | Model publication delay and documented missing intervals |
| Community L2 samples | Very high | Never use selected seven-day or selected-asset samples for performance claims |
| L2 top-market subset | High if selected with future volume | Select daily using only information available before that day and publish the selection manifest |

### Required point-in-time universe

The provider must derive an immutable daily universe containing:

```text
date
dex
market_id
asset_class
base_asset
quote_asset
first_observed_at
last_observed_at
listed
tradable
data_present
exclusion_reason
knowledge_cutoff
source_artifact_ids
```

A market remains represented after delisting. Missing data is not interpreted
as a zero return, zero volume, or delisting without corroborating source
evidence. Market aliases such as UI names and raw `@index` spot identifiers
must be versioned rather than rewritten in place.

### Strategy-specific consequences

- Momentum and Turtle studies must evaluate eligibility from the prior day's
  universe and liquidity only.
- Cross-sectional mean reversion must include markets that subsequently
  delisted, failed, or lost liquidity.
- Funding studies must preserve actual settlement time and distinguish rates
  available then from later corrections or current metadata.
- Any L2 execution study must report that its asset/window selection is a
  separate sampling decision from the alpha backtest.

## First release recommendation

After inventory, the first download proposal should contain exact byte and
Lightsail allowance budgets for:

1. all documented DEXes and markets of one-second candles;
2. all documented DEXes and markets of the most recent twelve months of fills;
3. all available liquidation, ADL, TWAP, and daily snapshot partitions;
4. official funding and metadata history where available; and
5. a separately sized, limited official L2 window.

No download begins as part of inventory. Content sampling, schema validation,
and bulk transfer require a separate approval after the measured proposal is
reviewed.
