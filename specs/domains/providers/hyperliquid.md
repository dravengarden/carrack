---
description: Read before changing historical membership, schema transitions, evidence qualification or Hyperliquid backup layouts.
---

# Hyperliquid historical generations

### req-p20001: Expand exact daily plans

Expand a half-open UTC date interval (1–400 days) into required source artifacts.
Require an absolute source root and unique nonempty dataset selection.
Hydromancer all-perpetual fills switch from schema v1 to v2 on 2026-03-21;
missing required daily files fail expansion, not silently shrink coverage.

- Verified-by: `test:providers/hyperliquid/src/generation.rs::expands_daily_membership_and_schema_transition_deterministically`
- Verified-by: `test:providers/hyperliquid/src/generation.rs::missing_daily_membership_fails_closed`

### req-p20002: Keep global, spot and multi-DEX datasets distinct

Global raw fills and one-second candles, all-DEX perpetual books, spot fills
and spot books have separate dataset/schema identities. All-DEX expansion fails
when an observed DEX lacks any requested day.

- Verified-by: `test:providers/hyperliquid/src/generation.rs::expands_global_market_data_and_all_dex_orderbooks`
- Verified-by: `test:providers/hyperliquid/src/generation.rs::all_dex_orderbooks_fail_when_an_observed_dex_misses_one_requested_day`

### req-p20003: Scan by pinned schema

Reject unknown scan schemas. For perpetual fills v2 count distinct
(tx_hash, trade_id, address) and reject sides outside buy/sell; for minute
books check empty bids and convert millisecond block timestamps.

- Verified-by: `test:providers/hyperliquid/src/scanner.rs::queries_pin_provider_semantics_and_reject_unknown_schemas`

### req-p20004: Preserve asset-context observation times

Validate UTC timestamp, market and finite numeric columns; retain sub-minute
sample times. Count invalid rows and duplicate coordinates separately, with
unique timestamps and minute buckets in market evidence.

- Verified-by: `test:providers/hyperliquid/src/scanner.rs::asset_context_rows_pin_time_coin_and_numeric_fields`
- Verified-by: `test:providers/hyperliquid/src/scanner.rs::asset_context_stream_counts_invalid_and_duplicate_rows`

### req-p20005: Availability is evidence, not inferred market lifecycle

Canonicalize market/date coordinates, reject duplicates and noncanonical
source SHA-256. Do not label a partial minute grid complete or infer a
listing/delisting merely from timestamp coverage.

- Verified-by: `test:providers/hyperliquid/src/universe.rs::canonicalizes_market_order_without_inventing_lifecycle`
- Verified-by: `test:providers/hyperliquid/src/universe.rs::partial_grid_must_not_claim_complete`
- Verified-by: `test:providers/hyperliquid/src/universe.rs::rejects_duplicate_coordinates_and_noncanonical_digest`

### req-p20006: Qualification is derived from quality observations

Clean complete evidence qualifies. Dirty provider code, duplicate primary
keys and schema mismatches cause rejection with canonical reason codes.
Incomplete orderbook minute grids reject absent lifecycle evidence.

- Verified-by: `test:providers/hyperliquid/src/quality.rs::complete_clean_evidence_is_qualified`
- Verified-by: `test:providers/hyperliquid/src/quality.rs::defects_derive_one_canonical_rejection`
- Verified-by: `test:providers/hyperliquid/src/quality.rs::partial_orderbook_day_requires_lifecycle_evidence`

### req-p20007: Freeze provider-owned layout records

Resolve the compiled registry by provider, dataset and schema. Derive DEX
and market annotations from artifact identity without reading the body.
Layout v2 records are input-order independent, with time-major and
entity-major access keys for orderbooks; legacy manifests remain readable.

- Verified-by: `test:providers/hyperliquid/src/backup_layout.rs::registers_every_current_generation_schema`
- Verified-by: `test:providers/hyperliquid/src/backup_layout.rs::derives_orderbook_annotations_without_reading_the_body`
- Verified-by: `test:providers/hyperliquid/src/backup_layout.rs::generation_layout_is_input_order_independent`

### req-p20008: Batch official hourly books by market, co-locate by day

Hourly official l2Book artifacts must match the event interval encoded by
the path. Group a market day into a usage batch ordered by hour; day pack
affinity can co-locate different markets. Late members add a new immutable
segment rather than rewriting accepted membership.

- Verified-by: `test:providers/hyperliquid/src/backup_layout.rs::official_hourly_members_share_day_pack_but_batch_by_market`
- Verified-by: `test:providers/hyperliquid/src/backup_layout.rs::official_hourly_path_must_match_the_declared_event_interval`
- Verified-by: `test:providers/hyperliquid/src/backup_layout.rs::late_orderbook_member_creates_a_new_immutable_segment`
