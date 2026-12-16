---
description: Read before changing recorder framing, recovery, subscription selection or provider synchronization boundaries.
---

# Opaque recording and finite synchronization

### req-p10001: Preserve opaque records

Hyperliquid recording stores application text and binary bytes without exchange-schema
interpretation. Shared segment records retain kind, wall and monotonic timestamps,
connection UUID and exact payload; CRC32C covers fixed record fields and body.

- Verified-by: `test:crates/carrack-recorder/src/lib.rs::segment_round_trips_exact_payload_bytes`
- Verified-by: `test:crates/carrack-recorder/src/lib.rs::incremental_record_checksum_matches_the_v1_contiguous_encoding`

### req-p10002: Connector-owned wire identity

Bind segment and receipt schemas to the connector contract; reject a foreign
header. The generic v1 selection digest and members retain the deployed JSON
wire names `catalog_digest` and `markets`.

- Verified-by: `test:crates/carrack-recorder/src/lib.rs::writer_refuses_a_header_from_another_connector`
- Verified-by: `test:crates/carrack-recorder/src/lib.rs::generic_header_keeps_the_deployed_v1_wire_names`

### req-p10003: Recover without rewriting complete records

Normal verification rejects truncated records and checksum corruption. Startup
recovery may truncate an incomplete final record of a current segment, recording
the lost byte count; reconstruct a missing sealed receipt from the verified
body. Quarantine corrupt segments rather than block new capture or silently
accept corruption.

- Verified-by: `test:crates/carrack-recorder/src/lib.rs::checksum_corruption_is_rejected`
- Verified-by: `test:crates/carrack-recorder/src/lib.rs::partial_record_is_rejected`
- Verified-by: `test:crates/carrack-recorder/src/lib.rs::startup_recovery_truncates_only_the_incomplete_final_record`
- Verified-by: `test:crates/carrack-recorder/src/lib.rs::startup_recovery_reconstructs_a_missing_sealed_receipt`
- Verified-by: `test:crates/carrack-recorder/src/lib.rs::startup_recovery_quarantines_corruption_without_blocking_new_capture`

### req-p10004: Recorder disk and health guard

Require free-space headroom of at least two segment limits, refuse a filesystem
root as output directory, and stop at the configured low-space boundary. Health
evidence is atomically published and stale startup evidence is removed.

- Verified-by: `test:providers/hyperliquid/src/bin/carrack-hyperliquid-recorder.rs::requires_space_for_two_complete_segments`
- Verified-by: `test:providers/hyperliquid/src/bin/carrack-hyperliquid-recorder.rs::stops_before_headroom_is_consumed`
- Verified-by: `test:providers/hyperliquid/src/bin/carrack-hyperliquid-recorder.rs::rejects_a_filesystem_root_as_the_output_directory`
- Verified-by: `test:providers/hyperliquid/src/bin/carrack-hyperliquid-recorder.rs::health_evidence_is_atomic_and_stale_state_is_removed`

### req-p10005: Separate capture from compression and relay

The checked-in realtime systemd units rotate at 32 MiB or 300 seconds with
2 GiB minimum free space. The separate uploader uses lower CPU and I/O
weights (10 versus 1000), a 112 MiB memory maximum, and credential bindings.
Do not route exchange payloads through schema processing to seal raw segments.
Recorder interruption policy is defined by the [release contract](../../architecture/releases.md).

### req-p10006: Pin realtime membership

Market catalog shards derive from a canonical deduplicated market list.
Explicit selection manifests require canonical ordering and have a content
digest and bounded serialized representation.

- Verified-by: `test:providers/hyperliquid/src/realtime.rs::catalog_sharding_is_deterministic_and_complete`
- Verified-by: `test:providers/hyperliquid/src/realtime.rs::realtime_selection_is_canonical_bounded_and_content_addressed`
- Verified-by: `test:providers/hyperliquid/src/realtime.rs::maximum_canonical_selection_fits_the_manifest_byte_contract`

### req-p10007: Active context is a distinct feed

Use the exact `activeAssetCtx` wire identity. All-perpetual metadata selection
distinguishes native and builder-deployed perpetual markets and rejects
duplicate names or malformed metadata.

- Verified-by: `test:providers/hyperliquid/src/realtime.rs::active_asset_context_feed_has_exact_wire_identity`
- Verified-by: `test:providers/hyperliquid/src/realtime.rs::all_perp_metadata_builds_native_and_builder_context_membership`
- Verified-by: `test:providers/hyperliquid/src/realtime.rs::all_perp_metadata_rejects_duplicates_and_invalid_shapes`

### req-p10008: Discovery is not payload parsing

The current Hyperliquid recorder fetches and parses native, builder and spot
universe metadata at startup, even with a pinned selection. Reject selections
containing markets outside that catalog; without a manifest use the configured
catalog shard. Bootstrap discovery does not authorize parsing incoming
application payloads.

### req-p10009: Recurring synchronization uses frozen inputs

Provider discovery supplies source semantics and immutable membership, not
permission to deploy the next window. Use `specs/domains/transfer/raw-transfer.md`
for frozen policy, phase accounting and exact completion evidence, and
`specs/domains/control-plane/placement-and-catalog.md` for authority.
A qualified derived generation is independent of raw acceptance.

Phase 2 admits only sealed realtime raw windows. A fully accepted pair is
the immutable `segment_stream_receipts` identity (stream, receipt key and
digest, batch task) joined through `batch_task_id` to the exact
`task_materialization_receipts` task, attempt and receipt digest, with a
verified task, accepted matching obligation and exact batch membership.

First activation atomically freezes the enrolled stream's greatest receipt
key and the append frontier of immutable materialization receipts (SQLite
rowid and matching digest). Control appends each receipt, accepts its
obligation and verifies its batch in one D1 transaction. Keep that append
order stable through capture. Reject a changed frontier identity. A batch
discovered before activation but accepted later remains eligible even if
its key has yet to be scanned. Receipt timestamps never define membership.

Capture in canonical key order through the frozen ceiling, scanning at
most 256 segment keys per transaction starting at activation. Copy only
fully accepted pairs within the frozen frontier into immutable
`v2_shadow_baseline_members`. Preview and approval bind a finite maximum
of up to 262,144 pairs. Overflow aborts the offending page and prevents a
seal. After the complete walk, seal immutable member pages of 256 pairs
(except the tail) and their ordered root and count, including an empty
baseline. Intake stays disabled until the seal exists.

A bounded Control reconciler scans at most 256 immutable segment keys
per page and validates accepted pairs. On pairing drift, persist an
enrollment integrity hold before rejecting the page. Do not admit any
pair or advance the cursor on that page. While the hold is open, block
intake, preparation, ordinary and successor reservations, and commit
through indexed hold checks. Keep the full conflict view for diagnostics.
It restarts keyset scan cycles and anti-joins the sealed baseline
and `v2_shadow_intake`. Insert unique new pairs with an
`INTEGER PRIMARY KEY AUTOINCREMENT` intake sequence; use that sequence
for finite selection, not discovery, event or acceptance timestamps. No
V1 receipt triggers or writes. Reject conflicting receipt pairing; no
directory scan, derived data or historical backfill supplies authority.
Provider layouts and source identity remain preserved.

- Verified-by: `test:crates/carrack-transfer/src/segment_materialize.rs::terminal_receipt_is_idempotent_but_not_replaceable`
- Verified-by: `manual:P2-01, P2-03 and P2-04 test atomic frontier capture, paged seal/replay, an in-flight batch across activation, discovery before/materialization after activation, clock skew and late pairs below the previous scan cursor.`
