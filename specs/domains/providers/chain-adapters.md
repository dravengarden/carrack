---
description: Read before changing Pump.fun capture selection, decoding or reconciliation.
---

# Pump.fun chain adapter

### req-p30006: Pump.fun finite historical export

Render source-pinned BigQuery exports over half-open date ranges of 1–31 days for successful
transactions with program data logs. Pump AMM inclusion is explicit, and
destination must be a safe GCS Parquet pattern with overwrite disabled.
Freshness probe uses a bounded seven-day window.

- Verified-by: `test:providers/pumpfun/src/historical.rs::renders_date_bounded_successful_event_export`
- Verified-by: `test:providers/pumpfun/src/historical.rs::pump_swap_membership_is_explicit`
- Verified-by: `test:providers/pumpfun/src/historical.rs::rejects_unbounded_or_injectable_plans`
- Verified-by: `test:providers/pumpfun/src/historical.rs::freshness_probe_is_source_pinned_and_time_bounded`

### req-p30007: Pump.fun selection and raw capture scope

Finite exploratory capture pins program/IDL bindings and commitment in its
selection digest; reject embedded endpoint credentials and mutated bindings.
The provider-specific capture classifies subscription acknowledgements and
successful log notifications; failed transactions are counted, not accepted.
This selective development capture is not the opaque production recorder.

- Verified-by: `test:providers/pumpfun/src/realtime.rs::selection_pins_programs_and_exact_subscriptions`
- Verified-by: `test:providers/pumpfun/src/realtime.rs::processed_selection_is_explicit_and_digest_distinct`
- Verified-by: `test:providers/pumpfun/src/realtime.rs::rejects_endpoint_credentials_and_mutated_bindings`
- Verified-by: `test:providers/pumpfun/src/realtime.rs::classifies_acknowledgements_and_successful_notifications`
- Verified-by: `test:providers/pumpfun/src/realtime.rs::failed_transactions_are_aggregated_not_accepted`

### req-p30008: Pump.fun immutable capture evidence

Borrowed and owned log records share a schema and preserve payload text.
The receipt binds selection digest and exact output path, size and SHA-256.
Publish private artifacts without replacement.

- Verified-by: `test:providers/pumpfun/src/capture.rs::borrowed_and_owned_records_share_one_schema`
- Verified-by: `test:providers/pumpfun/src/capture.rs::receipt_binds_selection_and_exact_raw_artifact`
- Verified-by: `test:providers/pumpfun/src/artifact.rs::publishes_private_artifact_without_replacement`
- Verified-by: `test:providers/pumpfun/src/bin/carrack-pumpfun-capture.rs::wrapper_round_trips_exact_payload_text`

### req-p30009: Decode replays without double counting

Exact signature replays emit only one decoded transaction while retaining
source and duplicate counts. A signature replay with changed slot or event
semantics fails closed.

- Verified-by: `test:providers/pumpfun/src/bin/carrack-pumpfun-decode.rs::exact_signature_replays_emit_once_and_remain_counted`
- Verified-by: `test:providers/pumpfun/src/bin/carrack-pumpfun-decode.rs::signature_replays_with_different_semantics_fail_closed`

### req-p30010: Generation binds commitment peers and receipts

Require the processed, confirmed and finalized capture peers; expand each
into its raw artifact, capture receipt, events and decode receipt. Reject
missing peers and changed decoded artifacts after receipt creation.

- Verified-by: `test:providers/pumpfun/src/generation.rs::expands_one_exact_commitment_triple`
- Verified-by: `test:providers/pumpfun/src/generation.rs::rejects_a_missing_commitment_peer`
- Verified-by: `test:providers/pumpfun/src/generation.rs::rejects_decoded_artifact_drift_after_receipt_creation`

### req-p30011: Reconciliation does not invent finality

Analyze matching observations inside the finite overlap. Request finality
only for processed gaps with matching confirmed signatures. Recompute the
audit decision and counters; verify finality against requested slots and
raw response evidence, rather than trusting an aggregate flag.

- Verified-by: `test:providers/pumpfun/src/reconciliation.rs::offline_gap_analysis_requests_only_matching_confirmed_signatures`
- Verified-by: `test:providers/pumpfun/src/reconciliation.rs::source_audit_recomputes_counters_and_decision`
- Verified-by: `test:providers/pumpfun/src/reconciliation.rs::finality_evidence_recomputes_the_aggregate_decision`

### req-p30012: Decode only attributed program events

The Pump.fun decoder attributes program data to the invocation stack, not
merely the presence of a program ID in the transaction. Count foreign
program data separately. Pin wire layouts for create, trade, completion
and AMM migration events.

- Verified-by: `test:providers/pumpfun/src/events.rs::decodes_attributed_create_event_and_ignores_foreign_data`
- Verified-by: `test:providers/pumpfun/src/events.rs::wire_fixture_matches_the_decoder_layout`
- Verified-by: `test:providers/pumpfun/src/events.rs::pinned_layouts_decode_live_mainnet_fixtures`
