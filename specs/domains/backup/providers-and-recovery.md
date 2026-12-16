---
description: Read before changing cloud-drive capability profiles, credential rotation, upload recovery or offline archive recovery.
---

# Cloud-drive adapters and clean-room recovery

### req-b40039: Endpoint and capability generation are independent

The generic driver registry separates endpoint identity from capability
generation. Runtime config keeps provider-owned state behind a generic
boundary; reject pool alias reuse. Adapter capability validation is
against the frozen upload plan, not a newly observed vendor behavior.

- Verified-by: `test:crates/carrack-cloud-drive/src/driver.rs::registry_keeps_endpoint_and_capability_generations_separate`
- Verified-by: `test:crates/carrack-cloud-drive/src/runtime.rs::runtime_config_keeps_provider_state_behind_one_generic_boundary`
- Verified-by: `test:crates/carrack-cloud-drive/src/runtime.rs::runtime_config_rejects_pool_alias_reuse`

### req-b40040: Durable multipart state precedes side effects

Persist the active-part marker before uploading. Atomically commit the
part receipt and state; replay is idempotent and stale snapshots cannot
append a second history. On reopen verify the hash chain and legal state
transitions, not just a self-consistent rehash.

- Verified-by: `test:crates/carrack-cloud-drive/tests/recovery.rs::journal_reopens_and_preserves_the_pre_side_effect_part_marker`
- Verified-by: `test:crates/carrack-cloud-drive/tests/recovery.rs::receipt_and_state_commit_are_atomic_and_idempotent`
- Verified-by: `test:crates/carrack-cloud-drive/tests/recovery.rs::stale_state_cannot_append_a_second_history`
- Verified-by: `test:crates/carrack-cloud-drive/src/journal.rs::load_rejects_a_mutated_hash_chained_body`
- Verified-by: `test:crates/carrack-cloud-drive/src/journal.rs::load_rejects_a_rehashed_illegal_transition`

### req-b40041: Uncertain mutations are reconciled, not guessed

An ambiguous active part requires exact provider observation or
idempotent part support; without either, block. An expired session is
abandoned. Uncertain completion first stats the exact key; adopt only
the same native object ID and planned size, then verify. An absent
object permits completion retry only with an unexpired session and
idempotent complete support.

- Verified-by: `test:crates/carrack-cloud-drive/tests/recovery.rs::ambiguous_non_idempotent_part_requires_exact_observation_or_blocks`
- Verified-by: `test:crates/carrack-cloud-drive/tests/recovery.rs::uncertain_completion_only_adopts_the_same_native_object`

### req-b40042: Aliyun immutable object and range contract

Create-refuse conflicts can adopt only an exact-size candidate, not
certify its contents. Malformed successful mutation responses remain
ambiguous. Remote identity is bound to the registered drive. Range reads
must stay within frozen verified capability; malformed partial content
is remote corruption.

- Verified-by: `test:crates/carrack-cloud-drive-aliyun/src/adapter/tests.rs::refuse_conflict_adopts_only_an_exact_size_candidate`
- Verified-by: `test:crates/carrack-cloud-drive-aliyun/src/adapter/tests.rs::refuse_http_200_exist_record_adopts_the_exact_candidate`
- Verified-by: `test:crates/carrack-cloud-drive-aliyun/src/adapter/tests.rs::malformed_mutation_success_remains_ambiguous`
- Verified-by: `test:crates/carrack-cloud-drive-aliyun/src/adapter/tests.rs::remote_identity_is_bound_to_the_registered_drive`
- Verified-by: `test:crates/carrack-cloud-drive-aliyun/src/adapter/tests.rs::range_reads_cannot_exceed_the_frozen_verified_capability`
- Verified-by: `test:crates/carrack-cloud-drive-aliyun/src/adapter/tests.rs::malformed_partial_content_is_remote_corruption`

### req-b40043: Aliyun transport is bounded and direct

The direct HTTP client does not inherit ambient proxy settings. Signed
data URLs must use approved hosts and must not follow redirects; reuse
grants only until their requested expiry. Serialize control requests
including retry cooldown, without blocking data hosts. Single-attempt
range reads must not silently retry.

- Verified-by: `test:crates/carrack-cloud-drive-aliyun/src/transport.rs::direct_client_ignores_ambient_proxy`
- Verified-by: `test:crates/carrack-cloud-drive-aliyun/src/adapter/tests.rs::unapproved_signed_data_host_is_rejected_before_upload`
- Verified-by: `test:crates/carrack-cloud-drive-aliyun/src/adapter/tests.rs::signed_data_redirect_is_not_followed`
- Verified-by: `test:crates/carrack-cloud-drive-aliyun/src/adapter/tests.rs::download_url_cache_is_valid_only_until_requested_expiry`
- Verified-by: `test:crates/carrack-cloud-drive-aliyun/src/http.rs::provider_control_gate_is_held_across_retry_cooldown`
- Verified-by: `test:crates/carrack-cloud-drive-aliyun/src/http.rs::get_range_single_attempt_never_retries_transient_503`

### req-b40044: Credential state is private and authenticated

Vault state uses AES-256-GCM with authenticated identity, revision and
timestamp; reject wrong key, ciphertext tampering and permissive file or
parent permissions. Use private binary systemd key material and atomic
private-file replacement with file and directory sync; never store
plaintext credential state on disk.

- Verified-by: `test:crates/carrack-cloud-drive-credentials/src/lib.rs::state_survives_restart_without_plaintext_on_disk`
- Verified-by: `test:crates/carrack-cloud-drive-credentials/src/lib.rs::wrong_key_and_ciphertext_tampering_fail_closed`
- Verified-by: `test:crates/carrack-cloud-drive-credentials/src/lib.rs::permissive_parent_and_state_are_rejected`
- Verified-by: `test:crates/carrack-cloud-drive-credentials/src/lib.rs::systemd_key_reader_requires_binary_private_key`

### req-b40045: Refresh rotation is two-phase

Stage the new refresh credential durably before promoting; promote
only after provider accepts the derived access token and retain one
previous active value. Revision compare-and-swap rejects stale rotation.
A pending candidate survives restart. Reuse unexpired access tokens;
credential rejection invalidates the access-token cache, not durable
credential state.

- Verified-by: `test:crates/carrack-cloud-drive-credentials/src/lib.rs::candidate_survives_restart_and_promotion_retains_previous`
- Verified-by: `test:crates/carrack-cloud-drive-credentials/src/lib.rs::stale_rotation_cannot_modify_state`
- Verified-by: `test:crates/carrack-cloud-drive-aliyun/src/oauth.rs::rotated_refresh_is_staged_until_provider_accepts_access_token`
- Verified-by: `test:crates/carrack-cloud-drive-aliyun/src/oauth.rs::pending_candidate_survives_process_restart`
- Verified-by: `test:crates/carrack-cloud-drive-aliyun/src/oauth.rs::provider_failure_does_not_rotate_durable_credential`
- Verified-by: `test:crates/carrack-cloud-drive-aliyun/src/oauth.rs::unexpired_access_token_is_reused_without_refresh_storm`
- Verified-by: `test:crates/carrack-cloud-drive-aliyun/src/oauth.rs::credential_rejection_invalidates_only_the_access_token_cache`

### req-b40046: Issuer identity cannot drift

OpenList refresh requires a parseable stored JWT and retains same
identity across rotation. Distinguish permanent and transient rejection.
Keep OAuth/API and signed data origin allowlists separate in the shared
Worker contract.

- Verified-by: `test:crates/carrack-cloud-drive-aliyun/src/oauth.rs::openlist_refresh_rejects_identity_change`
- Verified-by: `test:crates/carrack-cloud-drive-aliyun/src/oauth.rs::openlist_refresh_rejects_non_jwt_stored_credential`
- Verified-by: `test:crates/carrack-cloud-drive-aliyun/src/oauth.rs::openlist_refresh_classifies_permanent_and_transient_rejections`
- Verified-by: `test:crates/carrack-cf-data-plane/src/sink_byte_movers.rs::url_allowlists_separate_oauth_api_and_data_origins`

### req-b40047: V1 restore follows content-addressed authority

Use the exact production restore authority and its canonical pages;
digest or page drift fails closed. The VFS recovery generation pins
namespace and plan identity, not a mutable provider listing or live
browse projection.

- Verified-by: `test:crates/carrack-backup-contract/tests/authority.rs::production_restore_authority_is_content_addressed_and_rejects_page_drift`
- Verified-by: `test:crates/carrack-backup-vfs/tests/namespace.rs::recovery_generation_seals_the_exact_d1_namespace_root`

### req-b40048: V2 recovery uses canonical signed authority

Validate the independently pinned authority SHA-256, canonical
documents, Ed25519 attestation and committed standard generation.
Cross-check the replica manifest, counted sink binding, key set and
proof of R0; authenticate its signed prepared checkpoint and match
generation, predecessor, logical membership and namespace roots.
An authenticated pack alone does not prove a committed generation.

Expose shadow-window recovery only from an exact committed standard
generation and authenticated marker, verifying independent anchor and
pinned signer/key custody. A standard repair successor additionally binds
the original window and superseded committed roots separately from its
current-head predecessor. Do not relax the canonical authority parser or
accept a prepared or unsigned generation; preserve Phase 1 offline exports.

- Verified-by: `test:crates/carrack-backup-pack/tests/recovery_v2.rs::canonical_recovery_documents_match_independent_golden`
- Verified-by: `manual:P2-06 and P2-09 verify the signed chain, exact supersession, no-D1 restore and legacy golden recovery.`

### req-b40049: Recovery inventory is exact

Canonical object ordinals are D then R, numbered without leading zeros,
with mandatory R0 in the full manifest. Reject duplicate remote file,
name or ciphertext identities. Generation inventory requires exact
ordered extent coverage of each file, with portable paths and
deterministic extent identities; D1 integers stay in its exact range.

- Verified-by: `test:crates/carrack-backup-pack/tests/recovery_v2.rs::canonical_ordinals_and_extent_coverage_fail_closed`
- Verified-by: `test:crates/carrack-backup-pack/tests/recovery_v2.rs::canonical_recovery_documents_match_independent_golden`

### req-b40050: Offline recovery needs independently pinned key custody

A validated keyring export includes historical keys and checkpoint
verifying key. Expected escrow metadata binds archive, each key material
hash, timestamp and status, plus verifying key. A matching key ID alone
is insufficient. Compare exact metadata, including retired keys, before
accepting custody.

- Verified-by: `test:crates/carrack-backup-pack/tests/carrenc1.rs::keyring_export_bundle_roundtrip_redaction_and_ed25519_validation`
- Verified-by: `test:apps/carrack/src/v2_generation_tests.rs::keyring_escrow_requires_all_frozen_metadata`

### req-b40051: Clean-room recovery is exact and fail closed

V2 generation restore accepts renamed ciphertext files by content,
not provider filenames. Missing, extra or corrupted objects or invalid
authority must fail without publishing the target. Successful restore
reconstructs original paths and whole-file SHA-256 from the authenticated
inventory and offline keyring. Verify the pinned keyring digest and
exact key set before decrypting; reconstruct in a private staged directory,
sync the verified tree and only then publish it.

- Verified-by: `test:apps/carrack/src/v2_generation_tests.rs::generation_restore_renamed_objects_and_fail_closed`

### req-b40054: Clean-room drill evidence is independently scoped

API fetch requires distinct, expiring online consent bound to the proof
and exact fetched revisions. Verify the independently pinned fetch
evidence before offline restore. Local and API custody evidence are
not interchangeable; bind the expected custodian and both encrypted
and plaintext authority/keyring digests. The drill isolation check
rejects visible host data, sockets, and mounts outside exact allowed
inputs; ordinary offline restore is not itself isolation evidence.

- Verified-by: `test:apps/carrack/src/v2_drill_evidence.rs::api_fetch_requires_distinct_online_consent_exact_revisions_and_independent_pin`
- Verified-by: `test:apps/carrack/src/v2_drill_evidence.rs::local_and_api_custody_are_not_interchangeable_and_ciphertext_pins_fail_closed`
- Verified-by: `test:apps/carrack/src/v2_drill_isolation.rs::visible_host_data_socket_or_mount_outside_exact_inputs_is_rejected`
