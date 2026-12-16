---
description: Read before changing OTLP sampling, local spool, regional relay, receipt delivery or Hawk import.
---

# Bounded telemetry spool and import

### req-t10001: Fail closed on invalid sampling configuration

TOML rejects unknown fields. Defaults are 3-second samples, 300-second batches,
256 MiB sealed spool, seven days retention and 256 KiB encoded batch limit.
Default host sampling includes memory; deployed configs must validate.
Reject zero bounds and encoded batch limits above 1 MiB.

- Verified-by: `test:crates/telemetry-spool/src/config.rs::empty_toml_uses_documented_defaults`
- Verified-by: `test:crates/telemetry-spool/src/config.rs::unknown_fields_fail_closed`
- Verified-by: `test:crates/telemetry-spool/src/config.rs::checked_in_deployment_configs_remain_valid`

### req-t10002: Standard OTLP envelopes

The fetcher defaults to OTLP/HTTP on loopback port 4318 at `/v1/metrics`
and `/v1/logs`. Operators must explicitly configure remote receivers.
Encode metrics and logs as standard OTLP protobuf export requests. Journal
collection rejects unsafe unit names and truncates messages at UTF-8 boundaries.

- Verified-by: `test:crates/telemetry-spool/src/bin/carrack-telemetry-fetch.rs::otlp_defaults_use_loopback`
- Verified-by: `test:crates/telemetry-spool/src/metrics.rs::produces_a_decodable_standard_otlp_request`
- Verified-by: `test:crates/telemetry-spool/src/logs.rs::produces_a_decodable_standard_otlp_request`
- Verified-by: `test:crates/telemetry-spool/src/journal.rs::unsafe_units_fail_closed`
- Verified-by: `test:crates/telemetry-spool/src/journal.rs::truncation_preserves_utf8_boundaries`

### req-t10003: Fresh bounded external metrics

Admit configured producer identity and bounded point snapshots, retain
observation timestamps and cumulative work metrics. Missing or stale snapshots
mean inactive producers; reject future observations. Bounded UCUM annotation
units are permitted.

- Verified-by: `test:crates/telemetry-spool/src/external_metrics.rs::reads_bounded_cumulative_work_metrics`
- Verified-by: `test:crates/telemetry-spool/src/external_metrics.rs::accepts_bounded_ucum_annotation_units`
- Verified-by: `test:crates/telemetry-spool/src/external_metrics.rs::ignores_stale_snapshots_from_inactive_producers`
- Verified-by: `test:crates/telemetry-spool/src/external_metrics.rs::rejects_snapshots_from_the_future`

### req-t10004: Seal batches with content identity

Gzip the bounded OTLP body and name it by host, signal, first/last timestamp
and compressed SHA-256. Validate identity before writing; sync the temporary
partial, rename to sealed, then sync the directory.

- Verified-by: `test:crates/telemetry-spool/src/spool.rs::seals_a_decodable_gzip_batch_atomically`
- Verified-by: `test:crates/telemetry-spool/src/spool.rs::rejects_unsafe_identity`

### req-t10005: Spool pressure is lossy only for telemetry

Apply age and byte bounds oldest-first to sealed files. An uploader claims
one file by renaming to `.uploading`; failed claims return to the sealed queue
and startup recovers interrupted uploads. Bounds scan sealed files, not active
claims or incomplete partials.

- Verified-by: `test:crates/telemetry-spool/src/spool.rs::upload_claim_is_recoverable_after_interruption`

### req-t10006: Direct regional object transport

Relay and fetch bind the shared active telemetry R2 descriptor. Require an
official HTTPS R2 origin with no userinfo, port override, path or query; object
clients disable ambient proxies and redirects. Relay credentials come from
environment, systemd bindings or temporary control-plane sessions.

- Verified-by: `test:crates/telemetry-spool/src/transport.rs::telemetry_binds_the_shared_direct_r2_generation`
- Verified-by: `test:crates/telemetry-spool/src/transport.rs::direct_object_endpoint_rejects_indirection_and_embedded_secrets`

### req-t10007: Upload before local spool retirement

Relay one bounded batch at a time using rate-limited chunks. Check compressed
SHA-256 against filename, PUT, then HEAD for exact length and digest metadata.
Persist the regional telemetry receipt before removing the local claim.
Receipt publication is idempotent; HEAD metadata alone is not a readback hash.
Upload diagnostics distinguish verified byte counts from failures using
elapsed milliseconds and bounded outcome codes. Preserve remote HTTP status
without serializing request URLs or credential errors.

- Verified-by: `test:crates/telemetry-spool/src/bin/telemetry-spool-agent.rs::upload_preserves_remote_status_and_elapsed_time`
- Verified-by: `test:crates/telemetry-spool/src/relay.rs::parses_batch_identity_and_persists_receipt_idempotently`

### req-t10008: Hawk verifies body and envelope before import

Reject unsafe object names and missing encoded hashes. For a new import check receipt size,
HEAD metadata, complete compressed SHA-256 and bounded decompressed protobuf
before storing and importing to the signal-specific endpoint.

- Verified-by: `test:crates/telemetry-spool/src/fetch.rs::rejects_path_traversal_and_missing_hash`

### req-t10009: Clio adaptation never rewrites stored evidence

Default OTLP preserves original telemetry envelopes. Optional Clio metrics
mode converts cumulative sums to gauge snapshots with unchanged absolute
values and observation times, zero start time, and unchanged delta sums.

- Verified-by: `test:crates/telemetry-spool/src/fetch.rs::clio_preserves_counter_snapshot_values_and_existing_delta_sums`

### req-t10010: Partial acknowledgement is not successful import

Accept an empty OTLP acknowledgement or a valid response with no rejected
records; reject malformed responses and partial success. Park a partially
acknowledged batch rather than replay automatically since some points may
already be applied. Signal failure diagnostics distinguish newly rejected
counts from previously parked batches and omit raw transport errors.

- Verified-by: `test:crates/telemetry-spool/src/fetch.rs::import_failure_preserves_signal_and_partial_ack_without_raw_errors`
- Verified-by: `test:crates/telemetry-spool/src/fetch.rs::accepts_empty_otlp_ack_and_rejects_partial_success`

### req-t10011: Receipt-indexed import precedes telemetry deletion

The production fetch binary uses receipt-indexed import, separately attempting
metrics and logs. Persist import marker and pending-delete evidence,
acknowledge the control watermark, delete only that telemetry object, then
clean local state. Resume pending deletions after interruption. This is not
authority to delete raw dataset objects. Report the timer outcome with
pool, importer generation and elapsed milliseconds. Successful runs include
imported objects, resumed objects and downloaded bytes.

### req-t10012: Cleanup verifies body and marker

Remove imported cache pairs only when the stored body and import marker
match the expected digest. Preserve conflicts for investigation.

- Verified-by: `test:crates/telemetry-spool/src/fetch.rs::imported_cache_cleanup_removes_only_verified_pairs`
- Verified-by: `test:crates/telemetry-spool/src/fetch.rs::imported_cache_cleanup_preserves_conflicting_body`

### req-t10013: Telemetry yields resources to data acquisition

The checked-in spool service uses a private state directory, dynamic user,
idle I/O scheduling, CPU weight 1, CPU quota 2%, and a 48 MiB memory ceiling.
Telemetry failure or eviction must not be interpreted as raw data acceptance.
