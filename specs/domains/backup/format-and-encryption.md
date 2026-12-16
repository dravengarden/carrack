---
description: Read before changing physical pack encoding, seal verification or archive encryption.
---

# Pack formats and encryption

### req-b40001: V1 recovery is plaintext; V2 encryption is mandatory

Do not confuse backup generation versions with pack wire versions or the
CARRENC1 codec version.

- The implemented legacy production VFS recovery authority accepts only
  `plaintext/v1`, with no key epoch (migration 0095); the CLI rejects other
  restore codecs. Do not assume optional encrypted V1 recovery is supported.
- V2 dataset policy has exactly one encryption mode, `carrenc1_required`,
  for every ArchiveSink, including local sinks. Required sinks lacking
  CARRENC1 support fail policy compilation.
- V2 replica manifest entries must be wire V4 packs with exact CARRENC1
  encoded geometry, key ID and ciphertext digest; the counted proof uses
  codec `carrenc1`. A plaintext staging pack is not a V2 replica.

Initial shadow D/R plans retain V4, zstd level 3, 512 MiB extents, at most
24 objects and 2 GiB planned stored plaintext bytes. Each ciphertext object
is at most 1 GiB inclusive of CARRENC1 overhead. The separate post-commit
metadata marker uses CARRENC1 and a canonical signed metadata body of at
most 2 MiB; it is not a D/R member, and does not weaken V4 pack sealing or
change existing wire formats.

- Verified-by: `test:apps/carrack/src/control.rs::restore_authority_codec_is_explicit_and_fail_closed`
- Verified-by: `test:crates/carrack-backup-contract/tests/dataset_policy.rs::rejects_duplicate_physical_destinations_missing_carrenc1_and_bad_hawk_topology`
- Verified-by: `test:crates/carrack-backup-pack/tests/recovery_v2.rs::canonical_recovery_documents_match_independent_golden`
- Verified-by: `test:crates/carrack-backup-pack/tests/carrenc1.rs::carrenc1_exact_encoded_ceiling_and_alignment_math`
- Verified-by: `test:crates/carrack-backup-pack/tests/v4_seal.rs::native_recheck_rejects_incorrect_stored_evidence_even_when_pack_digest_matches`
- Verified-by: `manual:P2-03 and P2-05 reject oversized plans, altered geometry and metadata grants used as pack grants.`

### req-b40002: Freeze wire compatibility

Keep existing wire formats and canonical encodings distinct: raw V2,
compressible V3 and member-codec V4. Legacy manifests must not acquire V4
fields. Preserve the checked-in CARRENC1 and pack golden-vector contracts
under `contracts/backup/` and the V4 fixture in the pack crate.

- Verified-by: `test:crates/carrack-backup-pack/tests/member_codecs.rs::both_wire_versions_match_golden_vectors`
- Verified-by: `test:crates/carrack-backup-pack/tests/member_codecs.rs::legacy_manifest_encoding_does_not_acquire_v4_fields`
- Verified-by: `test:crates/carrack-backup-pack/tests/carrenc1.rs::carrenc1_matches_webcrypto_golden_vectors_bit_for_bit`
- Verified-by: `test:crates/carrack-backup-pack/tests/v4_seal.rs::v4_golden_seals_without_decoding_zstd`

### req-b40003: Exact pack bytes and member evidence

Pack writers reject short, long or digest-drifted input. An extent writer
binds selected ranges to a full source rehash, not just separately hashed
slices. Recovery verifies header, trailer and footer; extraction must reject
corruption even if a whole-pack hash supplied by a caller matches.

- Verified-by: `test:crates/carrack-backup-pack/tests/pack.rs::writer_rejects_short_long_and_digest_drifted_sources`
- Verified-by: `test:crates/carrack-backup-pack/tests/pack.rs::extent_writer_binds_the_exact_range_to_a_full_source_rehash`
- Verified-by: `test:crates/carrack-backup-pack/tests/pack.rs::recovery_and_extraction_fail_closed_on_corruption`
- Verified-by: `test:crates/carrack-backup-pack/tests/member_codecs.rs::rejects_bad_version_and_plaintext_even_with_matching_whole_pack_hash`

### req-b40004: V4 stored evidence versus decoded evidence

V4 requires stored-frame hashes as well as logical member evidence. Seal
verification can check the frozen stored representation without decoding
Zstd; native extraction must also validate decoded members. Native recheck
rejects inconsistent stored evidence despite a matching whole-pack digest.

- Verified-by: `test:crates/carrack-backup-pack/tests/v4_seal.rs::v4_golden_seals_without_decoding_zstd`
- Verified-by: `test:crates/carrack-backup-pack/tests/v4_seal.rs::native_v4_writer_and_extractor_match_independent_golden`
- Verified-by: `test:crates/carrack-backup-pack/tests/v4_seal.rs::stored_frame_hash_is_mandatory_for_native_append`
- Verified-by: `test:crates/carrack-backup-pack/tests/v4_seal.rs::native_recheck_rejects_incorrect_stored_evidence_even_when_pack_digest_matches`

### req-b40005: CARRENC1 exact geometry

The `aead-framed/v1` wire format uses AES-256-GCM with a 64-byte header,
1,048,560 plaintext bytes per full frame and a 16-byte tag. Full ciphertext
frames are 1 MiB; the encoded size includes header and all frame tags.
Native and WebCrypto encoders must agree bit for bit and enforce the
encoded-size ceiling, including encryption overhead.

- Verified-by: `test:crates/carrack-backup-pack/tests/carrenc1.rs::carrenc1_matches_webcrypto_golden_vectors_bit_for_bit`
- Verified-by: `test:crates/carrack-backup-pack/tests/carrenc1.rs::carrenc1_exact_encoded_ceiling_and_alignment_math`

### req-b40006: Authenticate before consuming frames

Bind the header and exact object geometry even for partial decryption.
The streaming encoder checks the sealed plaintext digest and ordered frame
manifest; a drifted range or mismatched manifest must fail before emitting
ciphertext for that frame. Reject cross-session frame specifications.

- Verified-by: `test:crates/carrack-backup-pack/tests/carrenc1.rs::streaming_frame_api_enforces_sealed_digest_monotonicity_and_bounds`
- Verified-by: `test:crates/carrack-backup-pack/tests/carrenc1.rs::streaming_wrong_range_drift_and_mismatched_manifest_fail_before_ciphertext`
- Verified-by: `test:crates/carrack-backup-pack/tests/carrenc1.rs::decryptor_header_binding_and_single_frame_range_sink`
- Verified-by: `test:crates/carrack-backup-pack/tests/carrenc1.rs::h4_native_cipher_rejects_cross_session_and_wrong_frame_specs`

### req-b40007: Fenced staging identity

V2 physical namespaces remain distinct from legacy staging keys. Dataset
physical root slugs and attempt-unique staging and ciphertext paths bind
storage to the exact collector/generation/attempt where applicable; retries
must not overwrite another attempt's object.

- Verified-by: `test:crates/carrack-backup-pack/tests/carrenc1.rs::staging_key_contracts_isolate_collectors_and_detect_v2_namespace`
- Verified-by: `test:crates/carrack-backup-pack/tests/carrenc1.rs::dataset_physical_root_slug_and_dual_layout_v2_fence`
- Verified-by: `test:crates/carrack-backup-pack/tests/carrenc1.rs::v2_attempt_unique_staging_and_ciphertext_keys_stay_fenced_and_isolated`

### req-b40008: Historical archive keys are permanent

Migration 0111 makes `archive_encryption_keys` append-only: no duplicate
insert/replacement, immutable-column changes or deletion. Status may move
from active to retired_read_only, never back. Never drop or alter the
table or its protective triggers, or include key rows in diagnostic dumps.
Retired keys remain necessary for historical recovery.

Phase 2 migrations, routines and diagnostic tools have zero DDL, trigger
changes, writes (including status changes) or key-row dumps targeting
`archive_encryption_keys`. Use separate scoped attested-key metadata and
retain all independent historical-key custody and canary recovery readers.

- Verified-by: `check:control-check`
- Verified-by: `manual:P2-01 upgrade authorizer rejects any new keyring DDL or write, and preserves the legacy schema and immutable evidence.`
