-- V2 Cloudflare Backup Data Plane (K1): Isolated Crypto Worker Keyring Cutover.
--
-- SAFETY INVARIANTS:
--   1. ZERO DDL, indexes, triggers, or mutations on Migration 0111's
--      archive_encryption_keys (read-only SELECT verification only).
--   2. Starts in mode = 'legacy_only' so deployed releases and rollback
--      releases remain 100% compatible until audited cutover is armed.
--   3. Entering 'cutover_fenced' fences generation writes/commits, replica
--      proofs, recovery receipts, and delete_committed transitions.
--   4. Entering 'crypto_attested_only' requires an explicit verified rebind
--      proving EVERY legacy row in archive_encryption_keys (empty or populated)
--      exists with matching (archive_id, key_id, status) in
--      crypto_attested_archive_keys under the pinned attestation issuer key.

-- ============================================================================
-- 1. Class A singleton: crypto_keyring_cutover_state
-- ============================================================================

CREATE TABLE crypto_keyring_cutover_state (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    mode TEXT NOT NULL CHECK (mode IN ('legacy_only', 'cutover_fenced', 'crypto_attested_only')),
    cutover_epoch INTEGER NOT NULL CHECK (cutover_epoch >= 0),
    attestation_issuer_pubkey_hex TEXT CHECK (
        attestation_issuer_pubkey_hex IS NULL
        OR (
            typeof(attestation_issuer_pubkey_hex) = 'text'
            AND length(attestation_issuer_pubkey_hex) = 66
            AND attestation_issuer_pubkey_hex NOT GLOB '*[^0-9a-f]*'
        )
    ),
    rebind_verified_at_ms INTEGER CHECK (
        rebind_verified_at_ms IS NULL
        OR (typeof(rebind_verified_at_ms) = 'integer' AND rebind_verified_at_ms > 0)
    ),
    rebound_legacy_key_count INTEGER NOT NULL CHECK (rebound_legacy_key_count >= 0),
    rebound_key_id_set_digest_hex TEXT CHECK (
        rebound_key_id_set_digest_hex IS NULL
        OR (
            typeof(rebound_key_id_set_digest_hex) = 'text'
            AND length(rebound_key_id_set_digest_hex) = 64
            AND rebound_key_id_set_digest_hex NOT GLOB '*[^0-9a-f]*'
        )
    ),
    updated_at_ms INTEGER NOT NULL CHECK (typeof(updated_at_ms) = 'integer' AND updated_at_ms >= 0)
);

INSERT INTO crypto_keyring_cutover_state (
    singleton,
    mode,
    cutover_epoch,
    attestation_issuer_pubkey_hex,
    rebind_verified_at_ms,
    rebound_legacy_key_count,
    rebound_key_id_set_digest_hex,
    updated_at_ms
) VALUES (1, 'legacy_only', 0, NULL, NULL, 0, NULL, 0);

CREATE TRIGGER crypto_keyring_cutover_state_no_delete
BEFORE DELETE ON crypto_keyring_cutover_state
BEGIN
    SELECT RAISE(ABORT, 'crypto_keyring_cutover_state singleton cannot be deleted');
END;

CREATE TRIGGER crypto_keyring_cutover_state_fsm_guard
BEFORE UPDATE ON crypto_keyring_cutover_state
WHEN NEW.singleton != 1
  OR NEW.cutover_epoch <= OLD.cutover_epoch
  OR OLD.mode = 'crypto_attested_only'
  OR (OLD.mode = 'legacy_only' AND NEW.mode = 'crypto_attested_only')
  OR (
    OLD.attestation_issuer_pubkey_hex IS NOT NULL
    AND (
        NEW.attestation_issuer_pubkey_hex IS NULL
        OR NEW.attestation_issuer_pubkey_hex != OLD.attestation_issuer_pubkey_hex
    )
  )
  OR (
    NEW.mode = 'crypto_attested_only'
    AND (
        NEW.attestation_issuer_pubkey_hex IS NULL
        OR NEW.rebind_verified_at_ms IS NULL
        OR NEW.rebound_legacy_key_count != (SELECT COUNT(*) FROM archive_encryption_keys)
        OR (NEW.rebound_legacy_key_count > 0 AND NEW.rebound_key_id_set_digest_hex IS NULL)
        OR EXISTS (
            SELECT 1 FROM archive_encryption_keys aek
             WHERE NOT EXISTS (
                 SELECT 1 FROM crypto_attested_archive_keys cak
                  WHERE cak.archive_id = aek.archive_id
                    AND cak.key_id = aek.key_id
                    AND cak.status = aek.status
                    AND cak.issuer_pubkey_hex = NEW.attestation_issuer_pubkey_hex
             )
        )
    )
  )
BEGIN
    SELECT RAISE(ABORT, 'crypto_keyring_cutover_state transition violates K1 cutover fence or whole-database rebind verification');
END;

-- ============================================================================
-- 2. Class C permanent append-only metadata: crypto_attested_archive_keys
--    (Zero raw or wrapped key material — metadata + Crypto Worker attestation.)
-- ============================================================================

CREATE TABLE crypto_attested_archive_keys (
    archive_id TEXT NOT NULL CHECK (
        typeof(archive_id) = 'text'
        AND length(trim(archive_id)) > 0
        AND length(CAST(archive_id AS BLOB)) <= 128
        AND instr(CAST(archive_id AS BLOB), X'00') = 0
        AND archive_id NOT GLOB '*[' || char(1) || '-' || char(31) || char(127) || ']*'
    ),
    key_id TEXT NOT NULL PRIMARY KEY CHECK (
        typeof(key_id) = 'text'
        AND length(key_id) = 16
        AND key_id NOT GLOB '*[^0-9a-f]*'
    ),
    status TEXT NOT NULL CHECK (status IN ('active', 'retired_read_only')),
    created_at_ms INTEGER NOT NULL CHECK (typeof(created_at_ms) = 'integer' AND created_at_ms > 0),
    attested_at_ms INTEGER NOT NULL CHECK (typeof(attested_at_ms) = 'integer' AND attested_at_ms > 0),
    key_origin TEXT NOT NULL CHECK (
        key_origin IN ('crypto_worker_generated', 'legacy_rebound', 'offline_rehydrated')
    ),
    issuer_pubkey_hex TEXT NOT NULL CHECK (
        typeof(issuer_pubkey_hex) = 'text'
        AND length(issuer_pubkey_hex) = 66
        AND issuer_pubkey_hex NOT GLOB '*[^0-9a-f]*'
    ),
    attestation_signature_hex TEXT NOT NULL CHECK (
        typeof(attestation_signature_hex) = 'text'
        AND length(attestation_signature_hex) = 128
        AND attestation_signature_hex NOT GLOB '*[^0-9a-f]*'
    )
) WITHOUT ROWID;

CREATE INDEX crypto_attested_archive_keys_archive_status
    ON crypto_attested_archive_keys(archive_id, status);

CREATE TRIGGER crypto_attested_archive_keys_no_duplicate_insert
BEFORE INSERT ON crypto_attested_archive_keys
WHEN EXISTS (SELECT 1 FROM crypto_attested_archive_keys WHERE key_id = NEW.key_id)
BEGIN
    SELECT RAISE(ABORT, 'crypto_attested_archive_keys is append-only; duplicate or replacement insert forbidden');
END;

CREATE TRIGGER crypto_attested_archive_keys_require_pinned_issuer
BEFORE INSERT ON crypto_attested_archive_keys
WHEN NOT EXISTS (
    SELECT 1 FROM crypto_keyring_cutover_state s
     WHERE s.singleton = 1
       AND s.attestation_issuer_pubkey_hex IS NOT NULL
       AND s.attestation_issuer_pubkey_hex = NEW.issuer_pubkey_hex
)
BEGIN
    SELECT RAISE(ABORT, 'crypto_attested_archive_keys requires issuer_pubkey_hex matching pinned crypto_keyring_cutover_state issuer');
END;

CREATE TRIGGER crypto_attested_archive_keys_no_immutable_update
BEFORE UPDATE ON crypto_attested_archive_keys
WHEN NEW.archive_id IS NOT OLD.archive_id
  OR NEW.key_id IS NOT OLD.key_id
  OR NEW.created_at_ms IS NOT OLD.created_at_ms
  OR NEW.attested_at_ms IS NOT OLD.attested_at_ms
  OR NEW.key_origin IS NOT OLD.key_origin
  OR NEW.issuer_pubkey_hex IS NOT OLD.issuer_pubkey_hex
  OR NEW.attestation_signature_hex IS NOT OLD.attestation_signature_hex
  OR OLD.status != 'active'
  OR NEW.status != 'retired_read_only'
BEGIN
    SELECT RAISE(ABORT, 'crypto_attested_archive_keys immutable columns and retired status cannot be modified');
END;

CREATE TRIGGER crypto_attested_archive_keys_no_delete
BEFORE DELETE ON crypto_attested_archive_keys
BEGIN
    SELECT RAISE(ABORT, 'crypto_attested_archive_keys is append-only; delete forbidden');
END;

-- ============================================================================
-- 3. Switch Migration 0113 keyring validation triggers to cutover-aware checks
--    and fence generation commits + delete_committed during cutover_fenced.
-- ============================================================================

DROP TRIGGER archive_generations_v2_policy_and_keyring_guard;

CREATE TRIGGER archive_generations_v2_policy_and_keyring_guard
BEFORE INSERT ON archive_generations_v2
WHEN (SELECT mode FROM crypto_keyring_cutover_state WHERE singleton = 1) = 'cutover_fenced'
  OR (
    NEW.generation_kind IN ('standard', 'physical_layout_repack')
    AND (
        json_array_length(NEW.key_ids_json) < 1
        OR NOT EXISTS (
            SELECT 1
              FROM dataset_policy_activations act
              JOIN policy_and_topology_revisions rev
                ON rev.record_kind = 'effective_dataset_policy'
               AND rev.content_digest_hex = act.policy_content_digest_hex
             WHERE act.dataset_id = NEW.dataset_id
               AND act.activation_seq = NEW.activation_seq
               AND CAST(json_extract(rev.payload_json, '$.policy.backup.min_authoritative_replicas') AS INTEGER) >= 1
        )
        OR EXISTS (
            SELECT 1 FROM json_each(NEW.key_ids_json) k
             WHERE typeof(k.value) != 'text'
                OR NOT (
                    (
                        (SELECT mode FROM crypto_keyring_cutover_state WHERE singleton = 1) = 'legacy_only'
                        AND EXISTS (
                            SELECT 1 FROM archive_encryption_keys aek
                             WHERE aek.archive_id = NEW.archive_id
                               AND aek.key_id = k.value
                        )
                    )
                    OR (
                        (SELECT mode FROM crypto_keyring_cutover_state WHERE singleton = 1) = 'crypto_attested_only'
                        AND EXISTS (
                            SELECT 1 FROM crypto_attested_archive_keys cak
                             WHERE cak.archive_id = NEW.archive_id
                               AND cak.key_id = k.value
                               AND cak.issuer_pubkey_hex = (
                                   SELECT attestation_issuer_pubkey_hex
                                     FROM crypto_keyring_cutover_state
                                    WHERE singleton = 1
                               )
                        )
                    )
                )
        )
    )
)
  OR (
    NEW.generation_kind = 'discard_only'
    AND NOT EXISTS (
        SELECT 1
          FROM dataset_policy_activations act
          JOIN policy_and_topology_revisions rev
            ON rev.record_kind = 'effective_dataset_policy'
           AND rev.content_digest_hex = act.policy_content_digest_hex
         WHERE act.dataset_id = NEW.dataset_id
           AND act.activation_seq = NEW.activation_seq
           AND CAST(json_extract(rev.payload_json, '$.policy.backup.min_authoritative_replicas') AS INTEGER) = 0
           AND json_extract(rev.payload_json, '$.policy.replayability') != 'unreplayable_realtime'
    )
)
BEGIN
    SELECT RAISE(ABORT, 'archive_generations_v2 violates policy replica mode or archive_encryption_keys binding');
END;

CREATE TRIGGER archive_generations_v2_cutover_fence_update
BEFORE UPDATE ON archive_generations_v2
WHEN (SELECT mode FROM crypto_keyring_cutover_state WHERE singleton = 1) = 'cutover_fenced'
BEGIN
    SELECT RAISE(ABORT, 'archive_generations_v2 updates are fenced during keyring cutover');
END;

DROP TRIGGER replica_proofs_v2_generation_sink_keyring_guard;

CREATE TRIGGER replica_proofs_v2_generation_sink_keyring_guard
BEFORE INSERT ON replica_proofs_v2
WHEN (SELECT mode FROM crypto_keyring_cutover_state WHERE singleton = 1) = 'cutover_fenced'
  OR ABS(NEW.verified_at_ms - CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)) > 60000
  OR NOT EXISTS (
    SELECT 1 FROM archive_generations_v2 g
     WHERE g.dataset_id = NEW.dataset_id
       AND g.generation_seq = NEW.generation_seq
       AND g.generation_kind IN ('standard', 'physical_layout_repack')
       AND g.physical_root_slug = NEW.physical_root_slug
       AND g.reserved_checkpoint_sha256 = NEW.reserved_checkpoint_sha256
       AND g.namespace_root_sha256 = NEW.namespace_root_sha256
       AND g.logical_membership_root_sha256 = NEW.logical_membership_root_sha256
       AND g.key_id_set_digest_hex = NEW.key_id_set_digest_hex
       AND (
           (
               (SELECT mode FROM crypto_keyring_cutover_state WHERE singleton = 1) = 'legacy_only'
               AND EXISTS (
                   SELECT 1 FROM archive_encryption_keys aek
                    WHERE aek.archive_id = g.archive_id AND aek.key_id = NEW.key_id
               )
           )
           OR (
               (SELECT mode FROM crypto_keyring_cutover_state WHERE singleton = 1) = 'crypto_attested_only'
               AND EXISTS (
                   SELECT 1 FROM crypto_attested_archive_keys cak
                    WHERE cak.archive_id = g.archive_id
                      AND cak.key_id = NEW.key_id
                      AND cak.issuer_pubkey_hex = (
                          SELECT attestation_issuer_pubkey_hex
                            FROM crypto_keyring_cutover_state
                           WHERE singleton = 1
                      )
               )
           )
       )
       AND NOT EXISTS (
           SELECT 1 FROM json_each(NEW.key_ids_json) rk
            WHERE typeof(rk.value) != 'text'
               OR NOT (
                   (
                       (SELECT mode FROM crypto_keyring_cutover_state WHERE singleton = 1) = 'legacy_only'
                       AND EXISTS (
                           SELECT 1 FROM archive_encryption_keys aek
                            WHERE aek.archive_id = g.archive_id AND aek.key_id = rk.value
                       )
                   )
                   OR (
                       (SELECT mode FROM crypto_keyring_cutover_state WHERE singleton = 1) = 'crypto_attested_only'
                       AND EXISTS (
                           SELECT 1 FROM crypto_attested_archive_keys cak
                            WHERE cak.archive_id = g.archive_id
                              AND cak.key_id = rk.value
                              AND cak.issuer_pubkey_hex = (
                                  SELECT attestation_issuer_pubkey_hex
                                    FROM crypto_keyring_cutover_state
                                   WHERE singleton = 1
                              )
                       )
                   )
               )
       )
       AND NOT EXISTS (
           SELECT 1 FROM json_each(g.key_ids_json) gk
            WHERE NOT EXISTS (
                SELECT 1 FROM json_each(NEW.key_ids_json) rk WHERE rk.value = gk.value
            )
       )
)
  OR NOT EXISTS (
    SELECT 1 FROM v2_archive_sink_inventory s
     WHERE s.sink_id = NEW.sink_id
       AND s.account_id = NEW.account_id
       AND s.endpoint_generation = NEW.endpoint_generation
       AND s.authority_class = 'authoritative_backup'
       AND s.carrenc1_supported = 1
)
BEGIN
    SELECT RAISE(ABORT, 'replica_proofs_v2 failed generation root, authoritative CARRENC1 sink, or archive_encryption_keys verification');
END;

DROP TRIGGER recovery_verification_receipts_validate_insert;

CREATE TRIGGER recovery_verification_receipts_validate_insert
BEFORE INSERT ON recovery_verification_receipts
WHEN (SELECT mode FROM crypto_keyring_cutover_state WHERE singleton = 1) = 'cutover_fenced'
  OR ABS(NEW.verified_at_ms - CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)) > 60000
  OR EXISTS (
    SELECT 1 FROM json_each(NEW.key_ids_json) k
     WHERE typeof(k.value) != 'text'
        OR NOT (
            (
                (SELECT mode FROM crypto_keyring_cutover_state WHERE singleton = 1) = 'legacy_only'
                AND EXISTS (
                    SELECT 1 FROM archive_encryption_keys aek
                     WHERE aek.archive_id = NEW.archive_id AND aek.key_id = k.value
                )
            )
            OR (
                (SELECT mode FROM crypto_keyring_cutover_state WHERE singleton = 1) = 'crypto_attested_only'
                AND EXISTS (
                    SELECT 1 FROM crypto_attested_archive_keys cak
                     WHERE cak.archive_id = NEW.archive_id
                       AND cak.key_id = k.value
                       AND cak.issuer_pubkey_hex = (
                           SELECT attestation_issuer_pubkey_hex
                             FROM crypto_keyring_cutover_state
                            WHERE singleton = 1
                       )
                )
            )
        )
)
  OR (
    NEW.receipt_kind = 'key_backup_verified_receipt'
    AND (
        EXISTS (
            SELECT 1 FROM json_each(NEW.offline_failure_domains_json) d
             WHERE typeof(d.value) != 'text'
                OR length(trim(d.value)) = 0
                OR lower(trim(d.value)) IN ('cloudflare', 'hawk')
        )
        OR (
            SELECT COUNT(DISTINCT lower(trim(d.value)))
              FROM json_each(NEW.offline_failure_domains_json) d
        ) < 2
    )
)
  OR (
    NEW.receipt_kind IN ('api_clean_restore', 'local_dir_restore')
    AND NOT EXISTS (
        SELECT 1
          FROM archive_generations_v2 g
          JOIN replica_proofs_v2 rp
            ON rp.dataset_id = g.dataset_id
           AND rp.generation_seq = g.generation_seq
          JOIN v2_archive_sink_inventory s
            ON s.sink_id = rp.sink_id
           AND s.account_id = rp.account_id
           AND s.endpoint_generation = rp.endpoint_generation
         WHERE g.archive_id = NEW.archive_id
           AND g.generation_seq = NEW.generation_seq
           AND g.state = 'committed'
           AND rp.sink_id = NEW.sink_id
           AND rp.endpoint_generation = NEW.endpoint_generation
           AND rp.reserved_checkpoint_sha256 = NEW.checkpoint_sha256
           AND rp.namespace_root_sha256 = NEW.namespace_root_sha256
           AND rp.replica_root_sha256 = NEW.replica_root_sha256
           AND rp.key_id_set_digest_hex = NEW.key_id_set_digest_hex
    )
)
BEGIN
    SELECT RAISE(ABORT, 'recovery_verification_receipts failed keyring, offline domain isolation, or sink identity verification');
END;

CREATE TRIGGER staging_copies_cutover_fence_delete_committed
BEFORE UPDATE ON staging_copies
WHEN NEW.state = 'delete_committed'
  AND (SELECT mode FROM crypto_keyring_cutover_state WHERE singleton = 1) = 'cutover_fenced'
BEGIN
    SELECT RAISE(ABORT, 'staging_copies delete_committed is fenced during keyring cutover');
END;

CREATE TRIGGER ingest_copy_deletions_cutover_fence_delete_committed
BEFORE UPDATE ON ingest_copy_deletions
WHEN NEW.state = 'delete_committed'
  AND (SELECT mode FROM crypto_keyring_cutover_state WHERE singleton = 1) = 'cutover_fenced'
BEGIN
    SELECT RAISE(ABORT, 'ingest_copy_deletions delete_committed is fenced during keyring cutover');
END;
