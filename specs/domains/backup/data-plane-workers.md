---
description: Read before changing Crypto Worker, Byte Mover, signed grants, object writes or independent verification.
---

# Finite crypto and sink workers

### req-b40031: Worker authorization is compartmentalized

Internal DO routes must not be public worker routes. Keep routine and
administrative credentials distinct, rejecting normalized bearer or
rotation fingerprint collisions. Crypto and Byte Mover validate route
and grant scope before data-plane operations.

- Verified-by: `test:apps/byte-mover-worker/src/lib.rs::route_parser_isolates_internal_do_paths_admin_and_providers`
- Verified-by: `test:apps/byte-mover-worker/src/lib.rs::byte_mover_route_auth_rejects_local_routine_admin_and_rotation_fingerprint_collisions`
- Verified-by: `test:apps/crypto-worker/src/lib.rs::route_parser_and_v2_key_validators_fail_closed`
- Verified-by: `test:apps/crypto-worker/src/lib.rs::crypto_route_auth_rejects_local_routine_admin_and_rotation_fingerprint_collisions`

### req-b40032: Signed attempts bind exact work

The shared data-plane contract uses signed attempt grants with validated
typed payloads and deadlines; reject tampered grants. Repair-copy grants
bind the source as well as the destination, not just a reusable upload
permission. Seal and decrypt must fail closed at deadline expiry.

Generalized shadow grants bind the enrolled policy/activation, exact
archive/window/generation/reservation/ordinal and current attempt-set revision, frozen
plan and source/winner evidence, scope, key/credential revisions, deadlines
and bounded byte/operation limits. Require tracked V4 grant checks and the
current attested-only keyring issuer; preserve live
lease/placement predicates and stage-result acceptance, never route shadow
work through weaker legacy branches. Separate, typed metadata-marker and
precommit verification capabilities cannot be reused as arbitrary pack or
sink-copy grants. Control persists the exact intent before dispatch; worker
results are evidence, not acceptance authority.

- Verified-by: `test:crates/carrack-cf-data-plane/src/attempt_grant.rs::attempt_grant_round_trip_and_tamper_rejection`
- Verified-by: `test:crates/carrack-cf-data-plane/src/attempt_grant.rs::backup_repair_copy_grant_round_trip_source_binding_and_tamper_rejection`
- Verified-by: `test:apps/crypto-worker/src/r2_pipeline.rs::seal_and_decrypt_deadlines_fail_closed_at_expiry`
- Verified-by: `test:apps/crypto-worker/src/lib.rs::v4_seal_binds_manifest_digest_even_with_matching_whole_pack`
- Verified-by: `manual:P2-05 local Worker tests reject cross-enrollment, abandoned-reservation, stale-revision/attempt, wrong-operation, scope and deadline mismatch; sink-only replacement binds the exact retained ciphertext source.`

### req-b40033: Seal is not independent replica acceptance

Crypto seal verification must bind the frozen manifest digest even when
whole-pack evidence agrees; a signed seal receipt rejects tampering.
Fused frame streaming must match monolithic CARRENC1 across multipart
boundaries. Eviction or I/O failure aborts rather than completes the
multipart write.

- Verified-by: `test:apps/crypto-worker/src/lib.rs::v4_seal_binds_manifest_digest_even_with_matching_whole_pack`
- Verified-by: `test:crates/carrack-cf-data-plane/src/crypto_seal_receipt.rs::crypto_seal_receipt_signs_and_rejects_tampering`
- Verified-by: `test:crates/carrack-cf-data-plane/src/carrenc1_webcrypto.rs::fused_stream_matches_monolithic_carrenc1_across_split_frame_multiparts`
- Verified-by: `test:crates/carrack-cf-data-plane/src/carrenc1_webcrypto.rs::e3_eviction_and_io_failures_abort_multipart_and_never_complete`

### req-b40034: Create-only ciphertext and exact reads

Preserve create-only semantics for S3 single PUT and multipart
completion; single PUT binds SHA-256 checksum. Multipart inventory uses
exact-key filtering. Decryption checks exact total size and interval
for external range reads and rejects a same-length wrong object for
partial or full decrypt.

- Verified-by: `test:apps/crypto-worker/src/r2_pipeline.rs::single_part_s3_put_headers_preserve_create_only_and_sha256_checksum`
- Verified-by: `test:crates/carrack-cf-data-plane/src/s3_create_only.rs::sigv4_complete_multipart_binds_if_none_match_and_parses_xml`
- Verified-by: `test:crates/carrack-cf-data-plane/src/s3_create_only.rs::exact_key_multipart_inventory_uses_bucket_root_and_signed_prefix`
- Verified-by: `test:apps/crypto-worker/src/r2_pipeline.rs::external_span_range_requires_exact_total_and_interval`
- Verified-by: `test:apps/crypto-worker/src/r2_pipeline.rs::header_binding_rejects_same_length_wrong_object_for_partial_and_full_decrypt`

### req-b40035: Byte Mover resumes without double-counting bytes

Contiguous source SHA-256 must tolerate overlapped retries but reject
corruption. Google resumable-upload 308 reconciliation accepts exact
partial or full progress, not regression or overshoot. Final polling
and overlapping retries remain bounded by grant deadline and retry
budget; repair only retries transient source errors.

- Verified-by: `test:apps/byte-mover-worker/src/lib.rs::contiguous_source_sha256_handles_overlapping_retries_and_rejects_corruption`
- Verified-by: `test:apps/byte-mover-worker/src/google_drive.rs::reconcile_308_accepts_full_and_partial_progress_and_rejects_regression_or_overshoot`
- Verified-by: `test:apps/byte-mover-worker/src/google_drive.rs::final_poll_retry_after_and_grant_deadline_fail_closed`
- Verified-by: `test:apps/byte-mover-worker/src/google_drive.rs::overlap_retry_reservation_blocks_resend_after_probe_spends_last_retry`
- Verified-by: `test:apps/byte-mover-worker/src/lib.rs::repair_source_retry_classifier_retries_only_transient_errors`

### req-b40036: Google Drive identity and independent verification

Google publication binds preallocated file ID, exact attempt metadata,
parent and pinned head revision; missing/blank revision is invalid.
Content-Range must match signed total length and exact offsets.
Scrub metadata checks revision, parent, checksum and trash state;
the signed scrub receipt binds revision, verification mode and TTL.

- Verified-by: `test:apps/byte-mover-worker/src/google_drive.rs::require_head_revision_id_fails_closed_when_missing_or_blank`
- Verified-by: `test:apps/byte-mover-worker/src/sink_account_do.rs::gdrive_metadata_attempt_binding_rejects_unrelated_files_and_revision_drift`
- Verified-by: `test:apps/byte-mover-worker/src/sink_account_do.rs::gdrive_preallocated_id_parser_and_first_metadata_binding_block_sibling_hijack`
- Verified-by: `test:apps/byte-mover-worker/src/sink_account_do.rs::gdrive_content_range_requires_exact_offsets_and_signed_total_length`
- Verified-by: `test:apps/byte-mover-worker/src/sink_account_do.rs::scrub_metadata_pins_revision_parent_checksum_and_trash_state`
- Verified-by: `test:crates/carrack-cf-data-plane/src/sink_scrub_receipt.rs::scrub_signature_binds_revision_mode_and_exact_ttl`

### req-b40037: Sink account work is bounded

Canary activity and storage hold require exact invocation and headroom.
Quota classification uses structured errors. Aliyun multipart part count
derives from signed object size and effective part size; create-response
body bounds scale with part count but remain capped.

Every shadow operation retains the same exact Google invocation and
storage/headroom checks as the canary. One account activity and credential
refresh interlock covers both lanes, all datasets and marker/scrub work.
Do not rotate through a live or unresolved retirement decision, or repeat
an ambiguous provider exchange; use exact durable reconciliation and
separately authorized consent when required. No automatic credential-scope
change follows from a new enrollment.

- Verified-by: `test:apps/byte-mover-worker/src/sink_account_do.rs::canary_activity_and_storage_hold_require_exact_invocation_and_headroom`
- Verified-by: `test:apps/byte-mover-worker/src/sink_account_do.rs::quota_errors_are_structured_not_text_matches`
- Verified-by: `test:apps/byte-mover-worker/src/sink_account_do.rs::aliyun_total_parts_derives_from_signed_size_and_effective_part_bytes`
- Verified-by: `test:apps/byte-mover-worker/src/sink_account_do.rs::aliyun_create_response_limit_scales_with_parts_and_stays_bounded`
- Verified-by: `manual:P2-05 proves cross-dataset account serialization, refresh-interlock and ambiguous-operation recovery with synthetic credentials.`

### req-b40038: Keyring export is separate from routine operation

Crypto transport export must include the complete canonical historical
keyring and use a transport key distinct from the normalized archive
wrapper key. A seal or sink receipt is not evidence of recoverable
offline escrow.

- Verified-by: `test:apps/crypto-worker/src/keyring_do/export.rs::transport_export_contains_the_complete_canonical_historical_keyring`
- Verified-by: `test:apps/crypto-worker/src/keyring_do/export.rs::transport_key_must_differ_from_normalized_archive_wrapper`
