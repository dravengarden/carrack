-- V2 Phase 2a (Slice 2a-3): Linearized delete_committed Authority, Orthogonal
-- credential_health, Compact Generation/Proof/Discard/Recovery Receipt Tables,
-- Class C staging_copies + Class B bounded ingest_copy_deletions, Co-Located
-- Extended Hold Scopes (sink, consumer_lease), and Active Copy References.
--
-- SAFETY INVARIANTS:
--   1. ZERO DDL, indexes, triggers, or mutations on Migration 0111's
--      archive_encryption_keys (read-only SELECT verification only).
--   2. NEVER DROP or rebuild retention_holds (dataset_retention_owners.hold_id
--      in Migration 0111 holds an active FK referencing retention_holds); extend
--      hold scopes cleanly via co-located v2_extended_holds sharing
--      control_hold_state.hold_epoch.
--   3. NEVER weaken Migration 0111's Phase 1 cutover-fence protection on
--      dataset_retention_owners.hold_id: datasets whose cutover hold remains
--      active stay blocked from delete_committed until Phase 3's dedicated
--      audited cutover-completion release.
--   4. Every trigger stays well below Cloudflare D1's SQLITE_MAX_EXPR_DEPTH=100.

-- ============================================================================
-- 1. Orthogonal credential_health (Class A — WITHOUT ROWID, zero secrets!)
-- ============================================================================

CREATE TABLE credential_health (
    grant_id TEXT PRIMARY KEY NOT NULL CHECK (
        typeof(grant_id) = 'text'
        AND length(grant_id) BETWEEN 1 AND 128
        AND grant_id NOT IN ('.', '..')
        AND grant_id NOT GLOB '*[^A-Za-z0-9._:-]*'
    ),
    sink_id TEXT NOT NULL REFERENCES v2_archive_sink_inventory(sink_id),
    observed_by_executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    observed_by_executor_generation INTEGER NOT NULL CHECK (
        typeof(observed_by_executor_generation) = 'integer'
        AND observed_by_executor_generation > 0
    ),
    grant_revision INTEGER NOT NULL CHECK (
        typeof(grant_revision) = 'integer' AND grant_revision > 0
    ),
    account_id TEXT NOT NULL CHECK (
        typeof(account_id) = 'text'
        AND length(trim(account_id)) > 0
        AND length(CAST(account_id AS BLOB)) <= 128
        AND instr(CAST(account_id AS BLOB), X'00') = 0
    ),
    endpoint_generation TEXT NOT NULL CHECK (
        typeof(endpoint_generation) = 'text'
        AND length(trim(endpoint_generation)) > 0
        AND length(CAST(endpoint_generation AS BLOB)) <= 128
        AND instr(CAST(endpoint_generation AS BLOB), X'00') = 0
    ),
    auth_state TEXT NOT NULL CHECK (
        typeof(auth_state) = 'text'
        AND auth_state IN (
            'healthy',
            'probe_pending',
            'rotation_outcome_unknown',
            'degraded_transient',
            'reauthorization_required'
        )
    ),
    last_probe_ok_at_ms INTEGER CHECK (
        last_probe_ok_at_ms IS NULL
        OR (typeof(last_probe_ok_at_ms) = 'integer' AND last_probe_ok_at_ms > 0)
    ),
    refresh_expires_at_ms INTEGER CHECK (
        refresh_expires_at_ms IS NULL
        OR (typeof(refresh_expires_at_ms) = 'integer' AND refresh_expires_at_ms > 0)
    ),
    observer_seen_at_ms INTEGER NOT NULL CHECK (
        typeof(observer_seen_at_ms) = 'integer' AND observer_seen_at_ms > 0
    ),
    probe_max_age_ms INTEGER NOT NULL CHECK (
        typeof(probe_max_age_ms) = 'integer'
        AND probe_max_age_ms BETWEEN 60000 AND 86400000
    ),
    grant_count_on_client INTEGER NOT NULL CHECK (
        typeof(grant_count_on_client) = 'integer' AND grant_count_on_client >= 0
    ),
    volume_uuid_matched INTEGER NOT NULL CHECK (
        typeof(volume_uuid_matched) = 'integer' AND volume_uuid_matched IN (0, 1)
    ),
    last_error_code TEXT CHECK (
        last_error_code IS NULL
        OR (
            typeof(last_error_code) = 'text'
            AND length(trim(last_error_code)) > 0
            AND length(CAST(last_error_code AS BLOB)) <= 128
            AND instr(CAST(last_error_code AS BLOB), X'00') = 0
            AND last_error_code NOT GLOB '*[' || char(1) || '-' || char(31) || char(127) || ']*'
        )
    ),
    last_observation_request_id TEXT NOT NULL CHECK (
        typeof(last_observation_request_id) = 'text'
        AND length(last_observation_request_id) = 64
        AND last_observation_request_id NOT GLOB '*[^0-9a-f]*'
    ),
    updated_at_ms INTEGER NOT NULL CHECK (
        typeof(updated_at_ms) = 'integer' AND updated_at_ms > 0
    ),
    CHECK (
        auth_state != 'healthy'
        OR (last_probe_ok_at_ms IS NOT NULL AND last_probe_ok_at_ms <= observer_seen_at_ms)
    )
) WITHOUT ROWID;

CREATE INDEX credential_health_sink_state_idx
    ON credential_health(sink_id, auth_state, observer_seen_at_ms);

CREATE TRIGGER credential_health_no_duplicate_insert
BEFORE INSERT ON credential_health
WHEN EXISTS (SELECT 1 FROM credential_health WHERE grant_id = NEW.grant_id)
BEGIN
    SELECT RAISE(ABORT, 'credential_health rejects replacement insert; use monotonic UPDATE');
END;

CREATE TRIGGER credential_health_insert_hawk_and_sink_guard
BEFORE INSERT ON credential_health
WHEN NEW.observer_seen_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER) + 5000
  OR NOT EXISTS (
    SELECT 1 FROM executors e
     WHERE e.executor_id = NEW.observed_by_executor_id
       AND e.kind = 'hawk'
       AND e.status != 'revoked'
)
  OR NOT EXISTS (
    SELECT 1 FROM v2_archive_sink_inventory s
     WHERE s.sink_id = NEW.sink_id
       AND s.account_id = NEW.account_id
       AND s.endpoint_generation = NEW.endpoint_generation
       AND (
           NEW.auth_state != 'healthy'
           OR s.transport_class != 'local_archive'
           OR NEW.volume_uuid_matched = 1
       )
)
BEGIN
    SELECT RAISE(ABORT, 'credential_health insert requires active Hawk observer, matching sink identity, and volume_uuid_matched for healthy local_archive');
END;

CREATE TRIGGER credential_health_update_anti_replay
BEFORE UPDATE ON credential_health
WHEN NEW.observer_seen_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER) + 5000
  OR NEW.grant_id IS NOT OLD.grant_id
  OR NEW.sink_id IS NOT OLD.sink_id
  OR NEW.grant_revision < OLD.grant_revision
  OR NEW.observer_seen_at_ms < OLD.observer_seen_at_ms
  OR (NEW.grant_revision = OLD.grant_revision AND NEW.observer_seen_at_ms <= OLD.observer_seen_at_ms)
  OR (
      OLD.last_probe_ok_at_ms IS NOT NULL
      AND (NEW.last_probe_ok_at_ms IS NULL OR NEW.last_probe_ok_at_ms < OLD.last_probe_ok_at_ms)
  )
  OR NOT EXISTS (
      SELECT 1 FROM executors e
       WHERE e.executor_id = NEW.observed_by_executor_id
         AND e.kind = 'hawk'
         AND e.status != 'revoked'
  )
  OR NOT EXISTS (
      SELECT 1 FROM v2_archive_sink_inventory s
       WHERE s.sink_id = NEW.sink_id
         AND s.account_id = NEW.account_id
         AND s.endpoint_generation = NEW.endpoint_generation
         AND (
             NEW.auth_state != 'healthy'
             OR s.transport_class != 'local_archive'
             OR NEW.volume_uuid_matched = 1
         )
  )
BEGIN
    SELECT RAISE(ABORT, 'credential_health update rejected: immutable identity, anti-replay monotonicity, Hawk observer, or sink/volume check failed');
END;

CREATE TRIGGER credential_health_no_delete
BEFORE DELETE ON credential_health
BEGIN
    SELECT RAISE(ABORT, 'credential_health rows cannot be deleted');
END;

-- ============================================================================
-- 2. Compact Archive Generations, Replica Proofs, Discard & Recovery Receipts
-- ============================================================================

CREATE TABLE archive_generations_v2 (
    dataset_id TEXT NOT NULL REFERENCES datasets(dataset_id),
    generation_seq INTEGER NOT NULL CHECK (
        typeof(generation_seq) = 'integer' AND generation_seq > 0
    ),
    generation_id TEXT NOT NULL UNIQUE CHECK (
        typeof(generation_id) = 'text'
        AND length(generation_id) BETWEEN 1 AND 128
        AND generation_id NOT IN ('.', '..')
        AND generation_id NOT GLOB '*[^A-Za-z0-9._-]*'
    ),
    predecessor_generation_seq INTEGER NOT NULL CHECK (
        typeof(predecessor_generation_seq) = 'integer'
        AND predecessor_generation_seq = generation_seq - 1
    ),
    generation_kind TEXT NOT NULL CHECK (
        typeof(generation_kind) = 'text'
        AND generation_kind IN ('standard', 'physical_layout_repack', 'discard_only')
    ),
    archive_id TEXT NOT NULL CHECK (
        typeof(archive_id) = 'text'
        AND length(trim(archive_id)) > 0
        AND length(CAST(archive_id AS BLOB)) <= 128
        AND instr(CAST(archive_id AS BLOB), X'00') = 0
    ),
    physical_root_slug TEXT NOT NULL CHECK (
        typeof(physical_root_slug) = 'text'
        AND length(physical_root_slug) BETWEEN 1 AND 63
        AND substr(physical_root_slug, 1, 1) GLOB '[a-z0-9]'
        AND physical_root_slug NOT GLOB '*[^a-z0-9._-]*'
        AND physical_root_slug != 'v2'
    ),
    activation_seq INTEGER NOT NULL CHECK (
        typeof(activation_seq) = 'integer' AND activation_seq > 0
    ),
    catalog_ids_json TEXT NOT NULL CHECK (
        typeof(catalog_ids_json) = 'text'
        AND json_valid(catalog_ids_json)
        AND json_type(catalog_ids_json) = 'array'
        AND instr(CAST(catalog_ids_json AS BLOB), X'00') = 0
    ),
    state TEXT NOT NULL CHECK (
        typeof(state) = 'text' AND state IN ('reserved', 'committed')
    ),
    reserved_checkpoint_sha256 TEXT NOT NULL CHECK (
        typeof(reserved_checkpoint_sha256) = 'text'
        AND length(reserved_checkpoint_sha256) = 64
        AND reserved_checkpoint_sha256 NOT GLOB '*[^0-9a-f]*'
    ),
    namespace_root_sha256 TEXT NOT NULL CHECK (
        typeof(namespace_root_sha256) = 'text'
        AND length(namespace_root_sha256) = 64
        AND namespace_root_sha256 NOT GLOB '*[^0-9a-f]*'
    ),
    logical_membership_root_sha256 TEXT NOT NULL CHECK (
        typeof(logical_membership_root_sha256) = 'text'
        AND length(logical_membership_root_sha256) = 64
        AND logical_membership_root_sha256 NOT GLOB '*[^0-9a-f]*'
    ),
    key_ids_json TEXT NOT NULL CHECK (
        typeof(key_ids_json) = 'text'
        AND json_valid(key_ids_json)
        AND json_type(key_ids_json) = 'array'
        AND instr(CAST(key_ids_json AS BLOB), X'00') = 0
    ),
    key_id_set_digest_hex TEXT NOT NULL CHECK (
        typeof(key_id_set_digest_hex) = 'text'
        AND length(key_id_set_digest_hex) = 64
        AND key_id_set_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    commit_attestation_sha256 TEXT CHECK (
        commit_attestation_sha256 IS NULL
        OR (
            typeof(commit_attestation_sha256) = 'text'
            AND length(commit_attestation_sha256) = 64
            AND commit_attestation_sha256 NOT GLOB '*[^0-9a-f]*'
        )
    ),
    commit_attestation_sig_b64 TEXT CHECK (
        commit_attestation_sig_b64 IS NULL
        OR (
            typeof(commit_attestation_sig_b64) = 'text'
            AND length(trim(commit_attestation_sig_b64)) >= 32
            AND length(CAST(commit_attestation_sig_b64 AS BLOB)) <= 256
            AND instr(CAST(commit_attestation_sig_b64 AS BLOB), X'00') = 0
        )
    ),
    commit_attestation_signer_key_id TEXT CHECK (
        commit_attestation_signer_key_id IS NULL
        OR (
            typeof(commit_attestation_signer_key_id) = 'text'
            AND length(trim(commit_attestation_signer_key_id)) > 0
            AND length(CAST(commit_attestation_signer_key_id AS BLOB)) <= 128
            AND instr(CAST(commit_attestation_signer_key_id AS BLOB), X'00') = 0
        )
    ),
    reserved_at_ms INTEGER NOT NULL CHECK (
        typeof(reserved_at_ms) = 'integer' AND reserved_at_ms > 0
    ),
    committed_at_ms INTEGER CHECK (
        (state = 'reserved' AND committed_at_ms IS NULL AND commit_attestation_sha256 IS NULL
         AND commit_attestation_sig_b64 IS NULL AND commit_attestation_signer_key_id IS NULL)
        OR (state = 'committed' AND typeof(committed_at_ms) = 'integer' AND committed_at_ms >= reserved_at_ms
            AND commit_attestation_sha256 IS NOT NULL AND commit_attestation_sig_b64 IS NOT NULL
            AND commit_attestation_signer_key_id IS NOT NULL)
    ),
    PRIMARY KEY (dataset_id, generation_seq),
    FOREIGN KEY (dataset_id, activation_seq)
        REFERENCES dataset_policy_activations(dataset_id, activation_seq),
    CHECK (generation_kind != 'discard_only' OR state = 'reserved'),
    CHECK (generation_kind != 'physical_layout_repack' OR predecessor_generation_seq >= 1)
) WITHOUT ROWID;

CREATE TRIGGER archive_generations_v2_no_duplicate_insert
BEFORE INSERT ON archive_generations_v2
WHEN EXISTS (
    SELECT 1 FROM archive_generations_v2 g
     WHERE (g.dataset_id = NEW.dataset_id AND g.generation_seq = NEW.generation_seq)
        OR g.generation_id = NEW.generation_id
)
BEGIN
    SELECT RAISE(ABORT, 'archive_generations_v2 is append-only; duplicate or replacement insert forbidden');
END;

CREATE TRIGGER archive_generations_v2_predecessor_guard
BEFORE INSERT ON archive_generations_v2
WHEN ABS(NEW.reserved_at_ms - CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)) > 60000
  OR (
    NEW.predecessor_generation_seq > 0
    AND NOT EXISTS (
        SELECT 1 FROM archive_generations_v2 prev
         WHERE prev.dataset_id = NEW.dataset_id
           AND prev.generation_seq = NEW.predecessor_generation_seq
           AND NEW.reserved_at_ms >= prev.reserved_at_ms
           AND (
               NEW.generation_kind != 'physical_layout_repack'
               OR (
                   prev.namespace_root_sha256 = NEW.namespace_root_sha256
                   AND prev.logical_membership_root_sha256 = NEW.logical_membership_root_sha256
               )
           )
    )
)
  OR NOT EXISTS (
    SELECT 1 FROM dataset_policy_activations act
     WHERE act.dataset_id = NEW.dataset_id
       AND act.activation_seq = NEW.activation_seq
       AND act.archive_id = NEW.archive_id
       AND act.physical_root_slug = NEW.physical_root_slug
       AND NEW.reserved_at_ms >= act.activated_at_ms
)
BEGIN
    SELECT RAISE(ABORT, 'archive_generations_v2 predecessor, repack root equality, or activation identity mismatch');
END;

CREATE TRIGGER archive_generations_v2_policy_and_keyring_guard
BEFORE INSERT ON archive_generations_v2
WHEN (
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
                OR NOT EXISTS (
                    SELECT 1 FROM archive_encryption_keys aek
                     WHERE aek.archive_id = NEW.archive_id
                       AND aek.key_id = k.value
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

CREATE TRIGGER archive_generations_v2_commit_transition_only
BEFORE UPDATE ON archive_generations_v2
WHEN OLD.state != 'reserved'
  OR NEW.state != 'committed'
  OR OLD.generation_kind NOT IN ('standard', 'physical_layout_repack')
  OR NEW.dataset_id IS NOT OLD.dataset_id
  OR NEW.generation_seq IS NOT OLD.generation_seq
  OR NEW.generation_id IS NOT OLD.generation_id
  OR NEW.predecessor_generation_seq IS NOT OLD.predecessor_generation_seq
  OR NEW.generation_kind IS NOT OLD.generation_kind
  OR NEW.archive_id IS NOT OLD.archive_id
  OR NEW.physical_root_slug IS NOT OLD.physical_root_slug
  OR NEW.activation_seq IS NOT OLD.activation_seq
  OR NEW.catalog_ids_json IS NOT OLD.catalog_ids_json
  OR NEW.reserved_checkpoint_sha256 IS NOT OLD.reserved_checkpoint_sha256
  OR NEW.namespace_root_sha256 IS NOT OLD.namespace_root_sha256
  OR NEW.logical_membership_root_sha256 IS NOT OLD.logical_membership_root_sha256
  OR NEW.key_ids_json IS NOT OLD.key_ids_json
  OR NEW.key_id_set_digest_hex IS NOT OLD.key_id_set_digest_hex
  OR NEW.reserved_at_ms IS NOT OLD.reserved_at_ms
  OR NEW.committed_at_ms IS NULL
  OR ABS(NEW.committed_at_ms - CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)) > 60000
BEGIN
    SELECT RAISE(ABORT, 'archive_generations_v2 allows only reserved -> committed attestation transition');
END;

CREATE TRIGGER archive_generations_v2_no_delete
BEFORE DELETE ON archive_generations_v2
BEGIN
    SELECT RAISE(ABORT, 'archive_generations_v2 is append-only; delete forbidden');
END;

CREATE TABLE replica_proofs_v2 (
    proof_id TEXT PRIMARY KEY NOT NULL CHECK (
        typeof(proof_id) = 'text'
        AND length(proof_id) BETWEEN 1 AND 128
        AND proof_id NOT IN ('.', '..')
        AND proof_id NOT GLOB '*[^A-Za-z0-9._:-]*'
    ),
    dataset_id TEXT NOT NULL,
    generation_seq INTEGER NOT NULL,
    sink_id TEXT NOT NULL REFERENCES v2_archive_sink_inventory(sink_id),
    account_id TEXT NOT NULL CHECK (
        typeof(account_id) = 'text'
        AND length(trim(account_id)) > 0
        AND length(CAST(account_id AS BLOB)) <= 128
        AND instr(CAST(account_id AS BLOB), X'00') = 0
    ),
    physical_root_slug TEXT NOT NULL CHECK (
        typeof(physical_root_slug) = 'text'
        AND length(physical_root_slug) BETWEEN 1 AND 63
        AND substr(physical_root_slug, 1, 1) GLOB '[a-z0-9]'
        AND physical_root_slug NOT GLOB '*[^a-z0-9._-]*'
        AND physical_root_slug != 'v2'
    ),
    endpoint_generation TEXT NOT NULL CHECK (
        typeof(endpoint_generation) = 'text'
        AND length(trim(endpoint_generation)) > 0
        AND length(CAST(endpoint_generation AS BLOB)) <= 128
        AND instr(CAST(endpoint_generation AS BLOB), X'00') = 0
    ),
    codec TEXT NOT NULL CHECK (typeof(codec) = 'text' AND codec = 'carrenc1'),
    reserved_checkpoint_sha256 TEXT NOT NULL CHECK (
        typeof(reserved_checkpoint_sha256) = 'text'
        AND length(reserved_checkpoint_sha256) = 64
        AND reserved_checkpoint_sha256 NOT GLOB '*[^0-9a-f]*'
    ),
    namespace_root_sha256 TEXT NOT NULL CHECK (
        typeof(namespace_root_sha256) = 'text'
        AND length(namespace_root_sha256) = 64
        AND namespace_root_sha256 NOT GLOB '*[^0-9a-f]*'
    ),
    logical_membership_root_sha256 TEXT NOT NULL CHECK (
        typeof(logical_membership_root_sha256) = 'text'
        AND length(logical_membership_root_sha256) = 64
        AND logical_membership_root_sha256 NOT GLOB '*[^0-9a-f]*'
    ),
    replica_root_sha256 TEXT NOT NULL CHECK (
        typeof(replica_root_sha256) = 'text'
        AND length(replica_root_sha256) = 64
        AND replica_root_sha256 NOT GLOB '*[^0-9a-f]*'
    ),
    key_id TEXT NOT NULL CHECK (
        typeof(key_id) = 'text'
        AND length(key_id) = 16
        AND key_id NOT GLOB '*[^0-9a-f]*'
    ),
    key_ids_json TEXT NOT NULL CHECK (
        typeof(key_ids_json) = 'text'
        AND json_valid(key_ids_json)
        AND json_type(key_ids_json) = 'array'
        AND json_array_length(key_ids_json) >= 1
        AND instr(CAST(key_ids_json AS BLOB), X'00') = 0
    ),
    key_id_set_digest_hex TEXT NOT NULL CHECK (
        typeof(key_id_set_digest_hex) = 'text'
        AND length(key_id_set_digest_hex) = 64
        AND key_id_set_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    encoded_bytes INTEGER NOT NULL CHECK (
        typeof(encoded_bytes) = 'integer' AND encoded_bytes > 0
    ),
    cipher_sha256 TEXT NOT NULL CHECK (
        typeof(cipher_sha256) = 'text'
        AND length(cipher_sha256) = 64
        AND cipher_sha256 NOT GLOB '*[^0-9a-f]*'
    ),
    provider_file_id TEXT NOT NULL CHECK (
        typeof(provider_file_id) = 'text'
        AND length(trim(provider_file_id)) > 0
        AND length(CAST(provider_file_id AS BLOB)) <= 256
        AND instr(CAST(provider_file_id AS BLOB), X'00') = 0
    ),
    provider_version TEXT NOT NULL CHECK (
        typeof(provider_version) = 'text'
        AND length(trim(provider_version)) > 0
        AND length(CAST(provider_version AS BLOB)) <= 128
        AND instr(CAST(provider_version AS BLOB), X'00') = 0
    ),
    verified_at_ms INTEGER NOT NULL CHECK (
        typeof(verified_at_ms) = 'integer' AND verified_at_ms > 0
    ),
    UNIQUE (dataset_id, generation_seq, sink_id, endpoint_generation),
    FOREIGN KEY (dataset_id, generation_seq)
        REFERENCES archive_generations_v2(dataset_id, generation_seq)
) WITHOUT ROWID;

CREATE INDEX replica_proofs_v2_gen_sink_idx
    ON replica_proofs_v2(dataset_id, generation_seq, sink_id);

CREATE TRIGGER replica_proofs_v2_no_duplicate_insert
BEFORE INSERT ON replica_proofs_v2
WHEN EXISTS (
    SELECT 1 FROM replica_proofs_v2 rp
     WHERE rp.proof_id = NEW.proof_id
        OR (
            rp.dataset_id = NEW.dataset_id
            AND rp.generation_seq = NEW.generation_seq
            AND rp.sink_id = NEW.sink_id
            AND rp.endpoint_generation = NEW.endpoint_generation
        )
)
BEGIN
    SELECT RAISE(ABORT, 'replica_proofs_v2 is append-only; duplicate or replacement insert forbidden');
END;

CREATE TRIGGER replica_proofs_v2_generation_sink_keyring_guard
BEFORE INSERT ON replica_proofs_v2
WHEN ABS(NEW.verified_at_ms - CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)) > 60000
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
       AND EXISTS (
           SELECT 1 FROM archive_encryption_keys aek
            WHERE aek.archive_id = g.archive_id AND aek.key_id = NEW.key_id
       )
       AND NOT EXISTS (
           SELECT 1 FROM json_each(NEW.key_ids_json) rk
            WHERE typeof(rk.value) != 'text'
               OR NOT EXISTS (
                   SELECT 1 FROM archive_encryption_keys aek
                    WHERE aek.archive_id = g.archive_id AND aek.key_id = rk.value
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

CREATE TRIGGER replica_proofs_v2_no_update
BEFORE UPDATE ON replica_proofs_v2
BEGIN
    SELECT RAISE(ABORT, 'replica_proofs_v2 is immutable; update forbidden');
END;

CREATE TRIGGER replica_proofs_v2_no_delete
BEFORE DELETE ON replica_proofs_v2
BEGIN
    SELECT RAISE(ABORT, 'replica_proofs_v2 is append-only; delete forbidden');
END;

CREATE TABLE discard_evidence_receipts (
    receipt_id TEXT PRIMARY KEY NOT NULL CHECK (
        typeof(receipt_id) = 'text'
        AND length(receipt_id) BETWEEN 1 AND 128
        AND receipt_id NOT IN ('.', '..')
        AND receipt_id NOT GLOB '*[^A-Za-z0-9._:-]*'
    ),
    dataset_id TEXT NOT NULL,
    generation_seq INTEGER NOT NULL,
    discard_mode TEXT NOT NULL CHECK (
        typeof(discard_mode) = 'text'
        AND discard_mode IN ('derived_recomputable', 'replayable_upstream')
    ),
    state TEXT NOT NULL CHECK (typeof(state) = 'text' AND state = 'accepted'),
    parent_dataset_id TEXT,
    parent_generation_seq INTEGER,
    parent_generation_root_sha256 TEXT CHECK (
        parent_generation_root_sha256 IS NULL
        OR (
            typeof(parent_generation_root_sha256) = 'text'
            AND length(parent_generation_root_sha256) = 64
            AND parent_generation_root_sha256 NOT GLOB '*[^0-9a-f]*'
        )
    ),
    transform_config_digest_hex TEXT CHECK (
        transform_config_digest_hex IS NULL
        OR (
            typeof(transform_config_digest_hex) = 'text'
            AND length(transform_config_digest_hex) = 64
            AND transform_config_digest_hex NOT GLOB '*[^0-9a-f]*'
        )
    ),
    lineage_proof_sha256 TEXT CHECK (
        lineage_proof_sha256 IS NULL
        OR (
            typeof(lineage_proof_sha256) = 'text'
            AND length(lineage_proof_sha256) = 64
            AND lineage_proof_sha256 NOT GLOB '*[^0-9a-f]*'
        )
    ),
    output_root_sha256 TEXT NOT NULL CHECK (
        typeof(output_root_sha256) = 'text'
        AND length(output_root_sha256) = 64
        AND output_root_sha256 NOT GLOB '*[^0-9a-f]*'
    ),
    upstream_version_manifest_sha256 TEXT CHECK (
        upstream_version_manifest_sha256 IS NULL
        OR (
            typeof(upstream_version_manifest_sha256) = 'text'
            AND length(upstream_version_manifest_sha256) = 64
            AND upstream_version_manifest_sha256 NOT GLOB '*[^0-9a-f]*'
        )
    ),
    upstream_retention_horizon_ms INTEGER CHECK (
        upstream_retention_horizon_ms IS NULL
        OR (typeof(upstream_retention_horizon_ms) = 'integer' AND upstream_retention_horizon_ms > 0)
    ),
    delivery_ack_sinks_json TEXT NOT NULL CHECK (
        typeof(delivery_ack_sinks_json) = 'text'
        AND json_valid(delivery_ack_sinks_json)
        AND json_type(delivery_ack_sinks_json) = 'array'
        AND instr(CAST(delivery_ack_sinks_json AS BLOB), X'00') = 0
    ),
    accepted_by TEXT NOT NULL CHECK (
        typeof(accepted_by) = 'text'
        AND length(trim(accepted_by)) > 0
        AND length(CAST(accepted_by AS BLOB)) <= 128
        AND instr(CAST(accepted_by AS BLOB), X'00') = 0
    ),
    accepted_at_ms INTEGER NOT NULL CHECK (
        typeof(accepted_at_ms) = 'integer' AND accepted_at_ms > 0
    ),
    FOREIGN KEY (dataset_id, generation_seq)
        REFERENCES archive_generations_v2(dataset_id, generation_seq),
    CHECK (
        (
            discard_mode = 'derived_recomputable'
            AND parent_dataset_id IS NOT NULL
            AND parent_generation_seq IS NOT NULL AND parent_generation_seq > 0
            AND parent_generation_root_sha256 IS NOT NULL
            AND transform_config_digest_hex IS NOT NULL
            AND lineage_proof_sha256 IS NOT NULL
            AND upstream_version_manifest_sha256 IS NULL
            AND upstream_retention_horizon_ms IS NULL
        )
        OR (
            discard_mode = 'replayable_upstream'
            AND parent_dataset_id IS NULL
            AND parent_generation_seq IS NULL
            AND parent_generation_root_sha256 IS NULL
            AND transform_config_digest_hex IS NULL
            AND lineage_proof_sha256 IS NULL
            AND upstream_version_manifest_sha256 IS NOT NULL
            AND upstream_retention_horizon_ms IS NOT NULL
            AND upstream_retention_horizon_ms > accepted_at_ms
        )
    )
) WITHOUT ROWID;

CREATE INDEX discard_evidence_receipts_dataset_gen_idx
    ON discard_evidence_receipts(dataset_id, generation_seq, discard_mode);

CREATE TRIGGER discard_evidence_receipts_no_duplicate_insert
BEFORE INSERT ON discard_evidence_receipts
WHEN EXISTS (SELECT 1 FROM discard_evidence_receipts WHERE receipt_id = NEW.receipt_id)
BEGIN
    SELECT RAISE(ABORT, 'discard_evidence_receipts is append-only; duplicate or replacement insert forbidden');
END;

CREATE TRIGGER discard_evidence_receipts_validate_insert
BEFORE INSERT ON discard_evidence_receipts
WHEN ABS(NEW.accepted_at_ms - CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)) > 60000
  OR NOT EXISTS (
    SELECT 1 FROM archive_generations_v2 g
     WHERE g.dataset_id = NEW.dataset_id
       AND g.generation_seq = NEW.generation_seq
       AND g.state = 'reserved'
       AND g.generation_kind = 'discard_only'
       AND g.logical_membership_root_sha256 = NEW.output_root_sha256
       AND NEW.accepted_at_ms >= g.reserved_at_ms
)
  OR NEW.accepted_at_ms < COALESCE(
      (SELECT MAX(m.recorded_at_ms)
         FROM archive_generation_members_v2 m
        WHERE m.dataset_id = NEW.dataset_id
          AND m.generation_seq = NEW.generation_seq),
      0
  )
  OR (
    NEW.discard_mode = 'derived_recomputable'
    AND NOT EXISTS (
        SELECT 1 FROM archive_generations_v2 pg
         WHERE pg.dataset_id = NEW.parent_dataset_id
           AND pg.generation_seq = NEW.parent_generation_seq
           AND pg.state = 'committed'
           AND pg.logical_membership_root_sha256 = NEW.parent_generation_root_sha256
    )
)
BEGIN
    SELECT RAISE(ABORT, 'discard_evidence_receipts failed discard_only generation or committed parent root verification');
END;

CREATE TRIGGER discard_evidence_receipts_no_update
BEFORE UPDATE ON discard_evidence_receipts
BEGIN
    SELECT RAISE(ABORT, 'discard_evidence_receipts is immutable; update forbidden');
END;

CREATE TRIGGER discard_evidence_receipts_no_delete
BEFORE DELETE ON discard_evidence_receipts
BEGIN
    SELECT RAISE(ABORT, 'discard_evidence_receipts is append-only; delete forbidden');
END;

CREATE TABLE recovery_verification_receipts (
    receipt_id TEXT PRIMARY KEY NOT NULL CHECK (
        typeof(receipt_id) = 'text'
        AND length(receipt_id) BETWEEN 1 AND 128
        AND receipt_id NOT IN ('.', '..')
        AND receipt_id NOT GLOB '*[^A-Za-z0-9._:-]*'
    ),
    receipt_kind TEXT NOT NULL CHECK (
        typeof(receipt_kind) = 'text'
        AND receipt_kind IN ('key_backup_verified_receipt', 'api_clean_restore', 'local_dir_restore')
    ),
    archive_id TEXT NOT NULL CHECK (
        typeof(archive_id) = 'text'
        AND length(trim(archive_id)) > 0
        AND length(CAST(archive_id AS BLOB)) <= 128
        AND instr(CAST(archive_id AS BLOB), X'00') = 0
    ),
    key_id_set_digest_hex TEXT NOT NULL CHECK (
        typeof(key_id_set_digest_hex) = 'text'
        AND length(key_id_set_digest_hex) = 64
        AND key_id_set_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    key_ids_json TEXT NOT NULL CHECK (
        typeof(key_ids_json) = 'text'
        AND json_valid(key_ids_json)
        AND json_type(key_ids_json) = 'array'
        AND json_array_length(key_ids_json) >= 1
        AND instr(CAST(key_ids_json AS BLOB), X'00') = 0
    ),
    export_bundle_sha256 TEXT CHECK (
        export_bundle_sha256 IS NULL
        OR (
            typeof(export_bundle_sha256) = 'text'
            AND length(export_bundle_sha256) = 64
            AND export_bundle_sha256 NOT GLOB '*[^0-9a-f]*'
        )
    ),
    offline_copy_count INTEGER CHECK (
        offline_copy_count IS NULL
        OR (typeof(offline_copy_count) = 'integer' AND offline_copy_count >= 2)
    ),
    offline_failure_domains_json TEXT CHECK (
        offline_failure_domains_json IS NULL
        OR (
            typeof(offline_failure_domains_json) = 'text'
            AND json_valid(offline_failure_domains_json)
            AND json_type(offline_failure_domains_json) = 'array'
            AND json_array_length(offline_failure_domains_json) >= 2
            AND instr(CAST(offline_failure_domains_json AS BLOB), X'00') = 0
        )
    ),
    generation_seq INTEGER CHECK (
        generation_seq IS NULL
        OR (typeof(generation_seq) = 'integer' AND generation_seq > 0)
    ),
    sink_id TEXT REFERENCES v2_archive_sink_inventory(sink_id),
    endpoint_generation TEXT CHECK (
        endpoint_generation IS NULL
        OR (
            typeof(endpoint_generation) = 'text'
            AND length(trim(endpoint_generation)) > 0
            AND length(CAST(endpoint_generation AS BLOB)) <= 128
            AND instr(CAST(endpoint_generation AS BLOB), X'00') = 0
        )
    ),
    grant_id TEXT CHECK (
        grant_id IS NULL
        OR (
            typeof(grant_id) = 'text'
            AND length(trim(grant_id)) > 0
            AND length(CAST(grant_id AS BLOB)) <= 128
            AND instr(CAST(grant_id AS BLOB), X'00') = 0
        )
    ),
    driver_revision TEXT CHECK (
        driver_revision IS NULL
        OR (
            typeof(driver_revision) = 'text'
            AND length(trim(driver_revision)) > 0
            AND length(CAST(driver_revision AS BLOB)) <= 128
            AND instr(CAST(driver_revision AS BLOB), X'00') = 0
        )
    ),
    checkpoint_sha256 TEXT CHECK (
        checkpoint_sha256 IS NULL
        OR (
            typeof(checkpoint_sha256) = 'text'
            AND length(checkpoint_sha256) = 64
            AND checkpoint_sha256 NOT GLOB '*[^0-9a-f]*'
        )
    ),
    namespace_root_sha256 TEXT CHECK (
        namespace_root_sha256 IS NULL
        OR (
            typeof(namespace_root_sha256) = 'text'
            AND length(namespace_root_sha256) = 64
            AND namespace_root_sha256 NOT GLOB '*[^0-9a-f]*'
        )
    ),
    replica_root_sha256 TEXT CHECK (
        replica_root_sha256 IS NULL
        OR (
            typeof(replica_root_sha256) = 'text'
            AND length(replica_root_sha256) = 64
            AND replica_root_sha256 NOT GLOB '*[^0-9a-f]*'
        )
    ),
    verified_by TEXT NOT NULL CHECK (
        typeof(verified_by) = 'text'
        AND length(trim(verified_by)) > 0
        AND length(CAST(verified_by AS BLOB)) <= 128
        AND instr(CAST(verified_by AS BLOB), X'00') = 0
    ),
    audit_reason TEXT NOT NULL CHECK (
        typeof(audit_reason) = 'text'
        AND length(trim(audit_reason)) >= 8
        AND length(CAST(audit_reason AS BLOB)) <= 512
        AND instr(CAST(audit_reason AS BLOB), X'00') = 0
        AND audit_reason NOT GLOB '*[' || char(1) || '-' || char(31) || char(127) || ']*'
    ),
    verified_at_ms INTEGER NOT NULL CHECK (
        typeof(verified_at_ms) = 'integer' AND verified_at_ms > 0
    ),
    expires_at_ms INTEGER CHECK (
        expires_at_ms IS NULL
        OR (typeof(expires_at_ms) = 'integer' AND expires_at_ms > verified_at_ms)
    ),
    CHECK (
        (
            receipt_kind = 'key_backup_verified_receipt'
            AND export_bundle_sha256 IS NOT NULL
            AND offline_copy_count >= 2
            AND offline_failure_domains_json IS NOT NULL
            AND generation_seq IS NULL
            AND sink_id IS NULL
            AND endpoint_generation IS NULL
            AND expires_at_ms IS NULL
        )
        OR (
            receipt_kind IN ('api_clean_restore', 'local_dir_restore')
            AND generation_seq IS NOT NULL
            AND sink_id IS NOT NULL
            AND endpoint_generation IS NOT NULL
            AND driver_revision IS NOT NULL
            AND checkpoint_sha256 IS NOT NULL
            AND namespace_root_sha256 IS NOT NULL
            AND replica_root_sha256 IS NOT NULL
            AND expires_at_ms IS NOT NULL
            AND (receipt_kind != 'api_clean_restore' OR grant_id IS NOT NULL)
        )
    )
) WITHOUT ROWID;

CREATE INDEX recovery_verification_receipts_lookup_idx
    ON recovery_verification_receipts(receipt_kind, archive_id, sink_id, endpoint_generation, expires_at_ms);

CREATE TRIGGER recovery_verification_receipts_no_duplicate_insert
BEFORE INSERT ON recovery_verification_receipts
WHEN EXISTS (SELECT 1 FROM recovery_verification_receipts WHERE receipt_id = NEW.receipt_id)
BEGIN
    SELECT RAISE(ABORT, 'recovery_verification_receipts is append-only; duplicate or replacement insert forbidden');
END;

CREATE TRIGGER recovery_verification_receipts_validate_insert
BEFORE INSERT ON recovery_verification_receipts
WHEN ABS(NEW.verified_at_ms - CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)) > 60000
  OR EXISTS (
    SELECT 1 FROM json_each(NEW.key_ids_json) k
     WHERE typeof(k.value) != 'text'
        OR NOT EXISTS (
            SELECT 1 FROM archive_encryption_keys aek
             WHERE aek.archive_id = NEW.archive_id AND aek.key_id = k.value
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

CREATE TRIGGER recovery_verification_receipts_no_update
BEFORE UPDATE ON recovery_verification_receipts
BEGIN
    SELECT RAISE(ABORT, 'recovery_verification_receipts is immutable; update forbidden');
END;

CREATE TRIGGER recovery_verification_receipts_no_delete
BEFORE DELETE ON recovery_verification_receipts
BEGIN
    SELECT RAISE(ABORT, 'recovery_verification_receipts is append-only; delete forbidden');
END;

-- ============================================================================
-- 3. Class C staging_copies + repack_coverage_links & Class B ingest_copy_deletions
-- ============================================================================

CREATE TABLE staging_copies (
    physical_key TEXT NOT NULL CHECK (
        typeof(physical_key) = 'text'
        AND length(trim(physical_key)) > 0
        AND length(CAST(physical_key AS BLOB)) <= 512
        AND instr(CAST(physical_key AS BLOB), X'00') = 0
        AND physical_key NOT GLOB '*[' || char(1) || '-' || char(31) || char(127) || ']*'
    ),
    incarnation_id TEXT NOT NULL CHECK (
        typeof(incarnation_id) = 'text'
        AND length(incarnation_id) BETWEEN 1 AND 128
        AND incarnation_id NOT IN ('.', '..')
        AND incarnation_id NOT GLOB '*[^A-Za-z0-9._:-]*'
    ),
    dataset_id TEXT NOT NULL REFERENCES datasets(dataset_id),
    storage_pool_id TEXT NOT NULL REFERENCES storage_pools(storage_pool_id),
    generation_seq INTEGER NOT NULL CHECK (
        typeof(generation_seq) = 'integer' AND generation_seq > 0
    ),
    artifact_id TEXT CHECK (
        artifact_id IS NULL
        OR (
            typeof(artifact_id) = 'text'
            AND length(trim(artifact_id)) > 0
            AND length(CAST(artifact_id AS BLOB)) <= 128
            AND instr(CAST(artifact_id AS BLOB), X'00') = 0
        )
    ),
    artifact_copy_id TEXT CHECK (
        artifact_copy_id IS NULL
        OR (
            typeof(artifact_copy_id) = 'text'
            AND length(trim(artifact_copy_id)) > 0
            AND length(CAST(artifact_copy_id AS BLOB)) <= 128
            AND instr(CAST(artifact_copy_id AS BLOB), X'00') = 0
        )
    ),
    source_task_id TEXT REFERENCES tasks(task_id),
    bound_activation_seq INTEGER NOT NULL CHECK (
        typeof(bound_activation_seq) = 'integer' AND bound_activation_seq > 0
    ),
    compaction_input_manifest_root_sha256 TEXT CHECK (
        compaction_input_manifest_root_sha256 IS NULL
        OR (
            typeof(compaction_input_manifest_root_sha256) = 'text'
            AND length(compaction_input_manifest_root_sha256) = 64
            AND compaction_input_manifest_root_sha256 NOT GLOB '*[^0-9a-f]*'
        )
    ),
    encoded_bytes INTEGER NOT NULL CHECK (
        typeof(encoded_bytes) = 'integer' AND encoded_bytes > 0
    ),
    cipher_sha256 TEXT NOT NULL CHECK (
        typeof(cipher_sha256) = 'text'
        AND length(cipher_sha256) = 64
        AND cipher_sha256 NOT GLOB '*[^0-9a-f]*'
    ),
    state TEXT NOT NULL CHECK (
        typeof(state) = 'text'
        AND state IN ('active', 'delete_requested', 'delete_committed', 'deletion_verified')
    ),
    deletion_protection INTEGER NOT NULL DEFAULT 0 CHECK (
        typeof(deletion_protection) = 'integer' AND deletion_protection IN (0, 1)
    ),
    hold_epoch INTEGER CHECK (
        hold_epoch IS NULL OR (typeof(hold_epoch) = 'integer' AND hold_epoch >= 0)
    ),
    policy_epoch INTEGER CHECK (
        policy_epoch IS NULL OR (typeof(policy_epoch) = 'integer' AND policy_epoch >= 0)
    ),
    last_prerequisite_accepted_at_ms INTEGER CHECK (
        last_prerequisite_accepted_at_ms IS NULL
        OR (typeof(last_prerequisite_accepted_at_ms) = 'integer' AND last_prerequisite_accepted_at_ms > 0)
    ),
    warm_cache_expires_at_ms INTEGER NOT NULL CHECK (
        typeof(warm_cache_expires_at_ms) = 'integer' AND warm_cache_expires_at_ms >= created_at_ms
    ),
    pressure_evict_eligible INTEGER NOT NULL DEFAULT 0 CHECK (
        typeof(pressure_evict_eligible) = 'integer' AND pressure_evict_eligible IN (0, 1)
    ),
    deciding_activation_seq INTEGER CHECK (
        deciding_activation_seq IS NULL
        OR (typeof(deciding_activation_seq) = 'integer' AND deciding_activation_seq >= bound_activation_seq)
    ),
    deciding_policy_digest TEXT CHECK (
        deciding_policy_digest IS NULL
        OR (
            typeof(deciding_policy_digest) = 'text'
            AND length(deciding_policy_digest) = 64
            AND deciding_policy_digest NOT GLOB '*[^0-9a-f]*'
        )
    ),
    delete_branch TEXT CHECK (
        delete_branch IS NULL
        OR (typeof(delete_branch) = 'text' AND delete_branch IN ('quorum_satisfied', 'discard_authorized'))
    ),
    delete_committed_at_ms INTEGER CHECK (
        delete_committed_at_ms IS NULL
        OR (typeof(delete_committed_at_ms) = 'integer' AND delete_committed_at_ms > 0)
    ),
    commit_request_id TEXT CHECK (
        commit_request_id IS NULL
        OR (
            typeof(commit_request_id) = 'text'
            AND length(commit_request_id) = 64
            AND commit_request_id NOT GLOB '*[^0-9a-f]*'
        )
    ),
    deletion_verified_at_ms INTEGER CHECK (
        deletion_verified_at_ms IS NULL
        OR (typeof(deletion_verified_at_ms) = 'integer' AND deletion_verified_at_ms >= delete_committed_at_ms)
    ),
    verify_request_id TEXT CHECK (
        verify_request_id IS NULL
        OR (
            typeof(verify_request_id) = 'text'
            AND length(verify_request_id) = 64
            AND verify_request_id NOT GLOB '*[^0-9a-f]*'
        )
    ),
    deletion_absence_evidence_sha256 TEXT CHECK (
        deletion_absence_evidence_sha256 IS NULL
        OR (
            typeof(deletion_absence_evidence_sha256) = 'text'
            AND length(deletion_absence_evidence_sha256) = 64
            AND deletion_absence_evidence_sha256 NOT GLOB '*[^0-9a-f]*'
        )
    ),
    created_at_ms INTEGER NOT NULL CHECK (
        typeof(created_at_ms) = 'integer' AND created_at_ms > 0
    ),
    updated_at_ms INTEGER NOT NULL CHECK (
        typeof(updated_at_ms) = 'integer' AND updated_at_ms >= created_at_ms
    ),
    PRIMARY KEY (physical_key, incarnation_id),
    FOREIGN KEY (dataset_id, generation_seq)
        REFERENCES archive_generations_v2(dataset_id, generation_seq),
    FOREIGN KEY (dataset_id, bound_activation_seq)
        REFERENCES dataset_policy_activations(dataset_id, activation_seq),
    FOREIGN KEY (dataset_id, deciding_activation_seq)
        REFERENCES dataset_policy_activations(dataset_id, activation_seq),
    CHECK (
        (state IN ('active', 'delete_requested')
         AND deciding_activation_seq IS NULL AND deciding_policy_digest IS NULL
         AND delete_branch IS NULL AND delete_committed_at_ms IS NULL
         AND commit_request_id IS NULL AND deletion_verified_at_ms IS NULL
         AND verify_request_id IS NULL AND deletion_absence_evidence_sha256 IS NULL)
        OR (state = 'delete_committed'
            AND hold_epoch IS NOT NULL AND policy_epoch IS NOT NULL
            AND last_prerequisite_accepted_at_ms IS NOT NULL
            AND deciding_activation_seq IS NOT NULL AND deciding_policy_digest IS NOT NULL
            AND delete_branch IS NOT NULL AND delete_committed_at_ms IS NOT NULL
            AND commit_request_id IS NOT NULL AND deletion_verified_at_ms IS NULL
            AND verify_request_id IS NULL AND deletion_absence_evidence_sha256 IS NULL)
        OR (state = 'deletion_verified'
            AND deciding_activation_seq IS NOT NULL AND deciding_policy_digest IS NOT NULL
            AND delete_branch IS NOT NULL AND delete_committed_at_ms IS NOT NULL
            AND commit_request_id IS NOT NULL AND deletion_verified_at_ms IS NOT NULL
            AND verify_request_id IS NOT NULL AND deletion_absence_evidence_sha256 IS NOT NULL)
    )
) WITHOUT ROWID;

CREATE INDEX staging_copies_reconcile_idx
    ON staging_copies(state, dataset_id, physical_key, incarnation_id);

CREATE INDEX staging_copies_dataset_gen_idx
    ON staging_copies(dataset_id, generation_seq, state);

CREATE TRIGGER staging_copies_insert_guard
BEFORE INSERT ON staging_copies
WHEN NEW.state != 'active'
  OR EXISTS (
      SELECT 1 FROM staging_copies s
       WHERE s.physical_key = NEW.physical_key AND s.incarnation_id = NEW.incarnation_id
  )
BEGIN
    SELECT RAISE(ABORT, 'staging_copies inserts must start active and cannot overwrite existing rows');
END;

CREATE TRIGGER staging_copies_insert_binding_guard
BEFORE INSERT ON staging_copies
WHEN ABS(NEW.created_at_ms - CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)) > 60000
  OR EXISTS (
    SELECT 1 FROM discard_evidence_receipts der
     WHERE der.dataset_id = NEW.dataset_id
       AND der.generation_seq = NEW.generation_seq
)
  OR NOT EXISTS (
      SELECT 1
        FROM archive_generations_v2 g
        JOIN dataset_active_policies dap
          ON dap.dataset_id = NEW.dataset_id
        JOIN dataset_policy_activations act
          ON act.dataset_id = NEW.dataset_id
         AND act.activation_seq = NEW.bound_activation_seq
        JOIN policy_and_topology_revisions rev
          ON rev.record_kind = 'effective_dataset_policy'
         AND rev.content_digest_hex = act.policy_content_digest_hex
       WHERE g.dataset_id = NEW.dataset_id
         AND g.generation_seq = NEW.generation_seq
         AND g.state = 'reserved'
         AND g.activation_seq = NEW.bound_activation_seq
         AND dap.active_activation_seq = NEW.bound_activation_seq
         AND NEW.created_at_ms >= g.reserved_at_ms
         AND NEW.warm_cache_expires_at_ms >= NEW.created_at_ms
             + COALESCE(
                 CAST(json_extract(rev.payload_json, '$.resolved_tunable_bounds.warm_cache_ttl_ms.min') AS INTEGER),
                 0
             )
  )
BEGIN
    SELECT RAISE(ABORT, 'staging_copies insert requires reserved generation, matching active bound_activation_seq, non-backdated created_at_ms, and policy warm_cache floor');
END;

CREATE TRIGGER staging_copies_no_delete
BEFORE DELETE ON staging_copies
BEGIN
    SELECT RAISE(ABORT, 'staging_copies is permanent Class C authority; delete forbidden');
END;

CREATE TABLE repack_coverage_links (
    physical_key TEXT NOT NULL,
    incarnation_id TEXT NOT NULL,
    dataset_id TEXT NOT NULL,
    original_generation_seq INTEGER NOT NULL CHECK (
        typeof(original_generation_seq) = 'integer' AND original_generation_seq > 0
    ),
    successor_generation_seq INTEGER NOT NULL CHECK (
        typeof(successor_generation_seq) = 'integer'
        AND successor_generation_seq > original_generation_seq
    ),
    logical_membership_root_sha256 TEXT NOT NULL CHECK (
        typeof(logical_membership_root_sha256) = 'text'
        AND length(logical_membership_root_sha256) = 64
        AND logical_membership_root_sha256 NOT GLOB '*[^0-9a-f]*'
    ),
    linked_at_ms INTEGER NOT NULL CHECK (
        typeof(linked_at_ms) = 'integer' AND linked_at_ms > 0
    ),
    PRIMARY KEY (physical_key, incarnation_id, successor_generation_seq),
    FOREIGN KEY (physical_key, incarnation_id)
        REFERENCES staging_copies(physical_key, incarnation_id),
    FOREIGN KEY (dataset_id, original_generation_seq)
        REFERENCES archive_generations_v2(dataset_id, generation_seq),
    FOREIGN KEY (dataset_id, successor_generation_seq)
        REFERENCES archive_generations_v2(dataset_id, generation_seq)
) WITHOUT ROWID;

CREATE TRIGGER repack_coverage_links_insert_guard
BEFORE INSERT ON repack_coverage_links
WHEN EXISTS (
    SELECT 1 FROM repack_coverage_links l
     WHERE l.physical_key = NEW.physical_key
       AND l.incarnation_id = NEW.incarnation_id
       AND l.successor_generation_seq = NEW.successor_generation_seq
)
  OR NOT EXISTS (
    SELECT 1
      FROM staging_copies sc
      JOIN archive_generations_v2 orig
        ON orig.dataset_id = NEW.dataset_id
       AND orig.generation_seq = NEW.original_generation_seq
      JOIN archive_generations_v2 succ
        ON succ.dataset_id = NEW.dataset_id
       AND succ.generation_seq = NEW.successor_generation_seq
     WHERE sc.physical_key = NEW.physical_key
       AND sc.incarnation_id = NEW.incarnation_id
       AND sc.dataset_id = NEW.dataset_id
       AND sc.generation_seq = NEW.original_generation_seq
       AND succ.generation_kind = 'physical_layout_repack'
       AND orig.logical_membership_root_sha256 = NEW.logical_membership_root_sha256
       AND succ.logical_membership_root_sha256 = NEW.logical_membership_root_sha256
       AND orig.namespace_root_sha256 = succ.namespace_root_sha256
)
BEGIN
    SELECT RAISE(ABORT, 'repack_coverage_links requires matching staging copy and physical_layout_repack successor with equal roots');
END;

CREATE TRIGGER repack_coverage_links_no_update
BEFORE UPDATE ON repack_coverage_links
BEGIN
    SELECT RAISE(ABORT, 'repack_coverage_links is immutable; update forbidden');
END;

CREATE TRIGGER repack_coverage_links_no_delete
BEFORE DELETE ON repack_coverage_links
BEGIN
    SELECT RAISE(ABORT, 'repack_coverage_links is append-only; delete forbidden');
END;

CREATE TABLE ingest_copy_deletions (
    physical_key TEXT NOT NULL CHECK (
        typeof(physical_key) = 'text'
        AND length(trim(physical_key)) > 0
        AND length(CAST(physical_key AS BLOB)) <= 512
        AND instr(CAST(physical_key AS BLOB), X'00') = 0
        AND physical_key NOT GLOB '*[' || char(1) || '-' || char(31) || char(127) || ']*'
    ),
    incarnation_id TEXT NOT NULL CHECK (
        typeof(incarnation_id) = 'text'
        AND length(incarnation_id) BETWEEN 1 AND 128
        AND incarnation_id NOT IN ('.', '..')
        AND incarnation_id NOT GLOB '*[^A-Za-z0-9._:-]*'
    ),
    dataset_id TEXT NOT NULL REFERENCES datasets(dataset_id),
    storage_pool_id TEXT NOT NULL REFERENCES storage_pools(storage_pool_id),
    executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    executor_generation INTEGER NOT NULL CHECK (
        typeof(executor_generation) = 'integer' AND executor_generation > 0
    ),
    generation_seq INTEGER NOT NULL CHECK (
        typeof(generation_seq) = 'integer' AND generation_seq > 0
    ),
    artifact_id TEXT CHECK (
        artifact_id IS NULL
        OR (
            typeof(artifact_id) = 'text'
            AND length(trim(artifact_id)) > 0
            AND length(CAST(artifact_id AS BLOB)) <= 128
            AND instr(CAST(artifact_id AS BLOB), X'00') = 0
        )
    ),
    artifact_copy_id TEXT CHECK (
        artifact_copy_id IS NULL
        OR (
            typeof(artifact_copy_id) = 'text'
            AND length(trim(artifact_copy_id)) > 0
            AND length(CAST(artifact_copy_id AS BLOB)) <= 128
            AND instr(CAST(artifact_copy_id AS BLOB), X'00') = 0
        )
    ),
    source_task_id TEXT REFERENCES tasks(task_id),
    bound_activation_seq INTEGER NOT NULL CHECK (
        typeof(bound_activation_seq) = 'integer' AND bound_activation_seq > 0
    ),
    r2_etag TEXT NOT NULL CHECK (
        typeof(r2_etag) = 'text'
        AND length(trim(r2_etag)) > 0
        AND length(CAST(r2_etag AS BLOB)) <= 256
        AND instr(CAST(r2_etag AS BLOB), X'00') = 0
    ),
    encoded_bytes INTEGER NOT NULL CHECK (
        typeof(encoded_bytes) = 'integer' AND encoded_bytes > 0
    ),
    cipher_sha256 TEXT NOT NULL CHECK (
        typeof(cipher_sha256) = 'text'
        AND length(cipher_sha256) = 64
        AND cipher_sha256 NOT GLOB '*[^0-9a-f]*'
    ),
    state TEXT NOT NULL CHECK (
        typeof(state) = 'text'
        AND state IN ('active', 'delete_requested', 'delete_committed', 'deletion_verified')
    ),
    deletion_protection INTEGER NOT NULL DEFAULT 0 CHECK (
        typeof(deletion_protection) = 'integer' AND deletion_protection IN (0, 1)
    ),
    hold_epoch INTEGER CHECK (
        hold_epoch IS NULL OR (typeof(hold_epoch) = 'integer' AND hold_epoch >= 0)
    ),
    policy_epoch INTEGER CHECK (
        policy_epoch IS NULL OR (typeof(policy_epoch) = 'integer' AND policy_epoch >= 0)
    ),
    last_prerequisite_accepted_at_ms INTEGER CHECK (
        last_prerequisite_accepted_at_ms IS NULL
        OR (typeof(last_prerequisite_accepted_at_ms) = 'integer' AND last_prerequisite_accepted_at_ms > 0)
    ),
    warm_cache_expires_at_ms INTEGER NOT NULL CHECK (
        typeof(warm_cache_expires_at_ms) = 'integer' AND warm_cache_expires_at_ms >= created_at_ms
    ),
    pressure_evict_eligible INTEGER NOT NULL DEFAULT 0 CHECK (
        typeof(pressure_evict_eligible) = 'integer' AND pressure_evict_eligible IN (0, 1)
    ),
    deciding_activation_seq INTEGER CHECK (
        deciding_activation_seq IS NULL
        OR (typeof(deciding_activation_seq) = 'integer' AND deciding_activation_seq >= bound_activation_seq)
    ),
    deciding_policy_digest TEXT CHECK (
        deciding_policy_digest IS NULL
        OR (
            typeof(deciding_policy_digest) = 'text'
            AND length(deciding_policy_digest) = 64
            AND deciding_policy_digest NOT GLOB '*[^0-9a-f]*'
        )
    ),
    delete_branch TEXT CHECK (
        delete_branch IS NULL
        OR (typeof(delete_branch) = 'text' AND delete_branch IN ('quorum_satisfied', 'discard_authorized'))
    ),
    delete_committed_at_ms INTEGER CHECK (
        delete_committed_at_ms IS NULL
        OR (typeof(delete_committed_at_ms) = 'integer' AND delete_committed_at_ms > 0)
    ),
    commit_request_id TEXT CHECK (
        commit_request_id IS NULL
        OR (
            typeof(commit_request_id) = 'text'
            AND length(commit_request_id) = 64
            AND commit_request_id NOT GLOB '*[^0-9a-f]*'
        )
    ),
    deletion_verified_at_ms INTEGER CHECK (
        deletion_verified_at_ms IS NULL
        OR (typeof(deletion_verified_at_ms) = 'integer' AND deletion_verified_at_ms >= delete_committed_at_ms)
    ),
    verify_request_id TEXT CHECK (
        verify_request_id IS NULL
        OR (
            typeof(verify_request_id) = 'text'
            AND length(verify_request_id) = 64
            AND verify_request_id NOT GLOB '*[^0-9a-f]*'
        )
    ),
    deletion_absence_evidence_sha256 TEXT CHECK (
        deletion_absence_evidence_sha256 IS NULL
        OR (
            typeof(deletion_absence_evidence_sha256) = 'text'
            AND length(deletion_absence_evidence_sha256) = 64
            AND deletion_absence_evidence_sha256 NOT GLOB '*[^0-9a-f]*'
        )
    ),
    created_at_ms INTEGER NOT NULL CHECK (
        typeof(created_at_ms) = 'integer' AND created_at_ms > 0
    ),
    updated_at_ms INTEGER NOT NULL CHECK (
        typeof(updated_at_ms) = 'integer' AND updated_at_ms >= created_at_ms
    ),
    PRIMARY KEY (physical_key, incarnation_id),
    FOREIGN KEY (dataset_id, generation_seq)
        REFERENCES archive_generations_v2(dataset_id, generation_seq),
    FOREIGN KEY (dataset_id, bound_activation_seq)
        REFERENCES dataset_policy_activations(dataset_id, activation_seq),
    FOREIGN KEY (dataset_id, deciding_activation_seq)
        REFERENCES dataset_policy_activations(dataset_id, activation_seq),
    CHECK (
        (state IN ('active', 'delete_requested')
         AND deciding_activation_seq IS NULL AND deciding_policy_digest IS NULL
         AND delete_branch IS NULL AND delete_committed_at_ms IS NULL
         AND commit_request_id IS NULL AND deletion_verified_at_ms IS NULL
         AND verify_request_id IS NULL AND deletion_absence_evidence_sha256 IS NULL)
        OR (state = 'delete_committed'
            AND hold_epoch IS NOT NULL AND policy_epoch IS NOT NULL
            AND last_prerequisite_accepted_at_ms IS NOT NULL
            AND deciding_activation_seq IS NOT NULL AND deciding_policy_digest IS NOT NULL
            AND delete_branch IS NOT NULL AND delete_committed_at_ms IS NOT NULL
            AND commit_request_id IS NOT NULL AND deletion_verified_at_ms IS NULL
            AND verify_request_id IS NULL AND deletion_absence_evidence_sha256 IS NULL)
        OR (state = 'deletion_verified'
            AND deciding_activation_seq IS NOT NULL AND deciding_policy_digest IS NOT NULL
            AND delete_branch IS NOT NULL AND delete_committed_at_ms IS NOT NULL
            AND commit_request_id IS NOT NULL AND deletion_verified_at_ms IS NOT NULL
            AND verify_request_id IS NOT NULL AND deletion_absence_evidence_sha256 IS NOT NULL)
    )
) WITHOUT ROWID;

CREATE INDEX ingest_copy_deletions_reconcile_idx
    ON ingest_copy_deletions(state, dataset_id, physical_key, incarnation_id);

CREATE INDEX ingest_copy_deletions_verified_compact_idx
    ON ingest_copy_deletions(state, deletion_verified_at_ms, physical_key, incarnation_id);

CREATE TRIGGER ingest_copy_deletions_insert_guard
BEFORE INSERT ON ingest_copy_deletions
WHEN NEW.state != 'active'
  OR EXISTS (
      SELECT 1 FROM ingest_copy_deletions d
       WHERE d.physical_key = NEW.physical_key AND d.incarnation_id = NEW.incarnation_id
  )
BEGIN
    SELECT RAISE(ABORT, 'ingest_copy_deletions inserts must start active and cannot overwrite existing rows');
END;

CREATE TRIGGER ingest_copy_deletions_insert_binding_guard
BEFORE INSERT ON ingest_copy_deletions
WHEN ABS(NEW.created_at_ms - CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)) > 60000
  OR EXISTS (
    SELECT 1 FROM discard_evidence_receipts der
     WHERE der.dataset_id = NEW.dataset_id
       AND der.generation_seq = NEW.generation_seq
)
  OR NOT EXISTS (
      SELECT 1
        FROM archive_generations_v2 g
        JOIN dataset_active_policies dap
          ON dap.dataset_id = NEW.dataset_id
        JOIN dataset_policy_activations act
          ON act.dataset_id = NEW.dataset_id
         AND act.activation_seq = NEW.bound_activation_seq
        JOIN policy_and_topology_revisions rev
          ON rev.record_kind = 'effective_dataset_policy'
         AND rev.content_digest_hex = act.policy_content_digest_hex
       WHERE g.dataset_id = NEW.dataset_id
         AND g.generation_seq = NEW.generation_seq
         AND g.state = 'reserved'
         AND g.activation_seq = NEW.bound_activation_seq
         AND dap.active_activation_seq = NEW.bound_activation_seq
         AND NEW.created_at_ms >= g.reserved_at_ms
         AND NEW.warm_cache_expires_at_ms >= NEW.created_at_ms
             + COALESCE(
                 CAST(json_extract(rev.payload_json, '$.resolved_tunable_bounds.warm_cache_ttl_ms.min') AS INTEGER),
                 0
             )
  )
BEGIN
    SELECT RAISE(ABORT, 'ingest_copy_deletions insert requires reserved generation, matching active bound_activation_seq, non-backdated created_at_ms, and policy warm_cache floor');
END;

-- Class C append-only per-copy generation membership ledger sealed while the
-- target generation is still in 'reserved' state (no post-commit pack smuggling).
CREATE TABLE archive_generation_members_v2 (
    dataset_id TEXT NOT NULL,
    generation_seq INTEGER NOT NULL CHECK (
        typeof(generation_seq) = 'integer' AND generation_seq > 0
    ),
    copy_table TEXT NOT NULL CHECK (
        typeof(copy_table) = 'text'
        AND copy_table IN ('staging_copies', 'ingest_copy_deletions')
    ),
    physical_key TEXT NOT NULL CHECK (
        typeof(physical_key) = 'text'
        AND length(trim(physical_key)) > 0
        AND length(CAST(physical_key AS BLOB)) <= 512
        AND instr(CAST(physical_key AS BLOB), X'00') = 0
    ),
    incarnation_id TEXT NOT NULL CHECK (
        typeof(incarnation_id) = 'text'
        AND length(incarnation_id) BETWEEN 1 AND 128
        AND incarnation_id NOT GLOB '*[^A-Za-z0-9._:-]*'
    ),
    encoded_bytes INTEGER NOT NULL CHECK (
        typeof(encoded_bytes) = 'integer' AND encoded_bytes > 0
    ),
    cipher_sha256 TEXT NOT NULL CHECK (
        typeof(cipher_sha256) = 'text'
        AND length(cipher_sha256) = 64
        AND cipher_sha256 NOT GLOB '*[^0-9a-f]*'
    ),
    recorded_at_ms INTEGER NOT NULL CHECK (
        typeof(recorded_at_ms) = 'integer' AND recorded_at_ms > 0
    ),
    PRIMARY KEY (dataset_id, generation_seq, copy_table, physical_key, incarnation_id),
    FOREIGN KEY (dataset_id, generation_seq)
        REFERENCES archive_generations_v2(dataset_id, generation_seq)
) WITHOUT ROWID;

CREATE TRIGGER archive_generation_members_v2_insert_guard
BEFORE INSERT ON archive_generation_members_v2
WHEN ABS(NEW.recorded_at_ms - CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)) > 60000
  OR EXISTS (
    SELECT 1 FROM discard_evidence_receipts der
     WHERE der.dataset_id = NEW.dataset_id
       AND der.generation_seq = NEW.generation_seq
)
  OR EXISTS (
    SELECT 1 FROM archive_generation_members_v2 m
     WHERE m.dataset_id = NEW.dataset_id
       AND m.generation_seq = NEW.generation_seq
       AND m.copy_table = NEW.copy_table
       AND m.physical_key = NEW.physical_key
       AND m.incarnation_id = NEW.incarnation_id
)
  OR NOT EXISTS (
    SELECT 1 FROM archive_generations_v2 g
     WHERE g.dataset_id = NEW.dataset_id
       AND g.generation_seq = NEW.generation_seq
       AND g.state = 'reserved'
)
  OR (
    NEW.copy_table = 'staging_copies'
    AND NOT EXISTS (
        SELECT 1 FROM staging_copies sc
         WHERE sc.physical_key = NEW.physical_key
           AND sc.incarnation_id = NEW.incarnation_id
           AND sc.dataset_id = NEW.dataset_id
           AND sc.generation_seq = NEW.generation_seq
           AND sc.encoded_bytes = NEW.encoded_bytes
           AND sc.cipher_sha256 = NEW.cipher_sha256
    )
)
  OR (
    NEW.copy_table = 'ingest_copy_deletions'
    AND NOT EXISTS (
        SELECT 1 FROM ingest_copy_deletions icd
         WHERE icd.physical_key = NEW.physical_key
           AND icd.incarnation_id = NEW.incarnation_id
           AND icd.dataset_id = NEW.dataset_id
           AND icd.generation_seq = NEW.generation_seq
           AND icd.encoded_bytes = NEW.encoded_bytes
           AND icd.cipher_sha256 = NEW.cipher_sha256
    )
)
BEGIN
    SELECT RAISE(ABORT, 'archive_generation_members_v2 requires reserved generation and exact matching copy digest');
END;

CREATE TRIGGER archive_generation_members_v2_no_update
BEFORE UPDATE ON archive_generation_members_v2
BEGIN
    SELECT RAISE(ABORT, 'archive_generation_members_v2 is immutable; update forbidden');
END;

CREATE TRIGGER archive_generation_members_v2_no_delete
BEFORE DELETE ON archive_generation_members_v2
BEGIN
    SELECT RAISE(ABORT, 'archive_generation_members_v2 is append-only; delete forbidden');
END;

CREATE TRIGGER ingest_copy_deletions_compact_only_after_verified
BEFORE DELETE ON ingest_copy_deletions
WHEN OLD.state != 'deletion_verified'
  OR OLD.deletion_verified_at_ms IS NULL
BEGIN
    SELECT RAISE(ABORT, 'ingest_copy_deletions rows may only be compacted after deletion_verified');
END;

-- ============================================================================
-- 4. Co-Located Extended Hold Scopes (sink, consumer_lease) & Active Copy Refs
-- ============================================================================

CREATE TABLE v2_extended_holds (
    v2_hold_id TEXT PRIMARY KEY NOT NULL CHECK (
        typeof(v2_hold_id) = 'text'
        AND length(v2_hold_id) BETWEEN 1 AND 128
        AND v2_hold_id NOT IN ('.', '..')
        AND v2_hold_id NOT GLOB '*[^A-Za-z0-9._:-]*'
    ),
    scope_kind TEXT NOT NULL CHECK (
        typeof(scope_kind) = 'text'
        AND scope_kind IN ('sink', 'consumer_lease')
    ),
    scope_id TEXT NOT NULL CHECK (
        typeof(scope_id) = 'text'
        AND length(trim(scope_id)) > 0
        AND length(CAST(scope_id AS BLOB)) <= 768
        AND instr(CAST(scope_id AS BLOB), X'00') = 0
    ),
    dataset_id TEXT REFERENCES datasets(dataset_id),
    target_copy_table TEXT CHECK (
        target_copy_table IS NULL
        OR (typeof(target_copy_table) = 'text' AND target_copy_table IN ('staging_copies', 'ingest_copy_deletions'))
    ),
    target_physical_key TEXT CHECK (
        target_physical_key IS NULL
        OR (
            typeof(target_physical_key) = 'text'
            AND length(trim(target_physical_key)) > 0
            AND length(CAST(target_physical_key AS BLOB)) <= 512
            AND instr(CAST(target_physical_key AS BLOB), X'00') = 0
        )
    ),
    target_incarnation_id TEXT CHECK (
        target_incarnation_id IS NULL
        OR (
            typeof(target_incarnation_id) = 'text'
            AND length(target_incarnation_id) BETWEEN 1 AND 128
            AND target_incarnation_id NOT GLOB '*[^A-Za-z0-9._:-]*'
        )
    ),
    delivery_sink_id TEXT CHECK (
        delivery_sink_id IS NULL
        OR (
            typeof(delivery_sink_id) = 'text'
            AND length(delivery_sink_id) BETWEEN 1 AND 128
            AND delivery_sink_id NOT GLOB '*[^A-Za-z0-9._-]*'
        )
    ),
    reason TEXT NOT NULL CHECK (
        typeof(reason) = 'text'
        AND length(trim(reason)) >= 4
        AND length(CAST(reason AS BLOB)) <= 512
        AND instr(CAST(reason AS BLOB), X'00') = 0
        AND reason NOT GLOB '*[' || char(1) || '-' || char(31) || char(127) || ']*'
    ),
    created_by TEXT NOT NULL CHECK (
        typeof(created_by) = 'text'
        AND length(trim(created_by)) > 0
        AND length(CAST(created_by AS BLOB)) <= 128
        AND instr(CAST(created_by AS BLOB), X'00') = 0
    ),
    created_at_ms INTEGER NOT NULL CHECK (
        typeof(created_at_ms) = 'integer' AND created_at_ms > 0
    ),
    expires_at_ms INTEGER CHECK (
        expires_at_ms IS NULL
        OR (typeof(expires_at_ms) = 'integer' AND expires_at_ms > created_at_ms)
    ),
    released_at_ms INTEGER CHECK (
        released_at_ms IS NULL
        OR (typeof(released_at_ms) = 'integer' AND released_at_ms >= created_at_ms)
    ),
    CHECK (
        (
            scope_kind = 'sink'
            AND dataset_id IS NULL
            AND target_copy_table IS NULL
            AND target_physical_key IS NULL
            AND target_incarnation_id IS NULL
            AND delivery_sink_id IS NULL
        )
        OR (
            scope_kind = 'consumer_lease'
            AND dataset_id IS NOT NULL
            AND target_copy_table IS NOT NULL
            AND target_physical_key IS NOT NULL
            AND target_incarnation_id IS NOT NULL
            AND expires_at_ms IS NOT NULL
            AND scope_id = target_copy_table || ':' || target_physical_key || ':' || target_incarnation_id
        )
    )
) WITHOUT ROWID;

CREATE INDEX v2_extended_holds_scope_idx
    ON v2_extended_holds(scope_kind, scope_id, released_at_ms, expires_at_ms);

CREATE INDEX v2_extended_holds_copy_idx
    ON v2_extended_holds(target_copy_table, target_physical_key, target_incarnation_id, released_at_ms, expires_at_ms);

CREATE TRIGGER v2_extended_holds_no_duplicate_insert
BEFORE INSERT ON v2_extended_holds
WHEN EXISTS (SELECT 1 FROM v2_extended_holds WHERE v2_hold_id = NEW.v2_hold_id)
BEGIN
    SELECT RAISE(ABORT, 'v2_extended_holds rejects duplicate or replacement insert');
END;

CREATE TRIGGER v2_extended_holds_insert_target_guard
BEFORE INSERT ON v2_extended_holds
WHEN (
    NEW.scope_kind = 'sink'
    AND NOT EXISTS (
        SELECT 1 FROM v2_archive_sink_inventory s WHERE s.sink_id = NEW.scope_id
    )
)
  OR (
    NEW.scope_kind = 'consumer_lease'
    AND NEW.target_copy_table = 'staging_copies'
    AND NOT EXISTS (
        SELECT 1 FROM staging_copies sc
         WHERE sc.physical_key = NEW.target_physical_key
           AND sc.incarnation_id = NEW.target_incarnation_id
           AND sc.dataset_id = NEW.dataset_id
           AND sc.state NOT IN ('delete_committed', 'deletion_verified')
    )
)
  OR (
    NEW.scope_kind = 'consumer_lease'
    AND NEW.target_copy_table = 'ingest_copy_deletions'
    AND NOT EXISTS (
        SELECT 1 FROM ingest_copy_deletions icd
         WHERE icd.physical_key = NEW.target_physical_key
           AND icd.incarnation_id = NEW.target_incarnation_id
           AND icd.dataset_id = NEW.dataset_id
           AND icd.state NOT IN ('delete_committed', 'deletion_verified')
    )
)
  OR (
    NEW.scope_kind = 'consumer_lease'
    AND NEW.delivery_sink_id IS NOT NULL
    AND EXISTS (
        SELECT 1 FROM dataset_policy_revocation_fences f
         WHERE f.dataset_id = NEW.dataset_id
           AND f.reader_kind = 'delivery_sink'
           AND f.reader_id = NEW.delivery_sink_id
           AND f.state = 'fenced_pending_reconcile'
    )
)
BEGIN
    SELECT RAISE(ABORT, 'v2_extended_holds target missing, reader fenced, or copy already delete_committed');
END;

CREATE TRIGGER v2_extended_holds_update_guard
BEFORE UPDATE ON v2_extended_holds
WHEN NEW.v2_hold_id IS NOT OLD.v2_hold_id
  OR NEW.scope_kind IS NOT OLD.scope_kind
  OR NEW.scope_id IS NOT OLD.scope_id
  OR NEW.dataset_id IS NOT OLD.dataset_id
  OR NEW.target_copy_table IS NOT OLD.target_copy_table
  OR NEW.target_physical_key IS NOT OLD.target_physical_key
  OR NEW.target_incarnation_id IS NOT OLD.target_incarnation_id
  OR NEW.delivery_sink_id IS NOT OLD.delivery_sink_id
  OR NEW.created_by IS NOT OLD.created_by
  OR NEW.created_at_ms IS NOT OLD.created_at_ms
  OR (
      OLD.scope_kind = 'consumer_lease'
      AND (NEW.released_at_ms IS NULL AND (OLD.released_at_ms IS NOT NULL OR NEW.expires_at_ms IS NOT OLD.expires_at_ms))
      AND (
          (OLD.target_copy_table = 'staging_copies'
           AND EXISTS (
               SELECT 1 FROM staging_copies sc
                WHERE sc.physical_key = OLD.target_physical_key
                  AND sc.incarnation_id = OLD.target_incarnation_id
                  AND sc.state IN ('delete_committed', 'deletion_verified')
           ))
          OR (OLD.target_copy_table = 'ingest_copy_deletions'
              AND EXISTS (
                  SELECT 1 FROM ingest_copy_deletions icd
                   WHERE icd.physical_key = OLD.target_physical_key
                     AND icd.incarnation_id = OLD.target_incarnation_id
                     AND icd.state IN ('delete_committed', 'deletion_verified')
              ))
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'v2_extended_holds immutable columns or post-delete_committed consumer_lease reactivation forbidden');
END;

CREATE TRIGGER v2_extended_holds_no_delete_active
BEFORE DELETE ON v2_extended_holds
WHEN OLD.released_at_ms IS NULL
BEGIN
    SELECT RAISE(ABORT, 'v2_extended_holds active rows must be released before deletion');
END;

CREATE TRIGGER v2_extended_holds_bump_hold_epoch_insert
AFTER INSERT ON v2_extended_holds
BEGIN
    UPDATE control_hold_state
       SET hold_epoch = hold_epoch + 1,
           updated_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
     WHERE singleton = 1;
END;

CREATE TRIGGER v2_extended_holds_bump_hold_epoch_update
AFTER UPDATE OF released_at_ms, expires_at_ms ON v2_extended_holds
BEGIN
    UPDATE control_hold_state
       SET hold_epoch = hold_epoch + 1,
           updated_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
     WHERE singleton = 1;
END;

CREATE TRIGGER v2_extended_holds_bump_hold_epoch_delete
AFTER DELETE ON v2_extended_holds
BEGIN
    UPDATE control_hold_state
       SET hold_epoch = hold_epoch + 1,
           updated_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
     WHERE singleton = 1;
END;

CREATE TABLE v2_copy_active_references (
    ref_id TEXT PRIMARY KEY NOT NULL CHECK (
        typeof(ref_id) = 'text'
        AND length(ref_id) BETWEEN 1 AND 128
        AND ref_id NOT IN ('.', '..')
        AND ref_id NOT GLOB '*[^A-Za-z0-9._:-]*'
    ),
    copy_table TEXT NOT NULL CHECK (
        typeof(copy_table) = 'text'
        AND copy_table IN ('staging_copies', 'ingest_copy_deletions')
    ),
    physical_key TEXT NOT NULL CHECK (
        typeof(physical_key) = 'text'
        AND length(trim(physical_key)) > 0
        AND length(CAST(physical_key AS BLOB)) <= 512
        AND instr(CAST(physical_key AS BLOB), X'00') = 0
    ),
    incarnation_id TEXT NOT NULL CHECK (
        typeof(incarnation_id) = 'text'
        AND length(incarnation_id) BETWEEN 1 AND 128
        AND incarnation_id NOT GLOB '*[^A-Za-z0-9._:-]*'
    ),
    ref_kind TEXT NOT NULL CHECK (
        typeof(ref_kind) = 'text'
        AND ref_kind IN ('task_lease', 'materialization_claim', 'backup_lease')
    ),
    task_id TEXT NOT NULL REFERENCES tasks(task_id),
    holder_executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    lease_expires_at_ms INTEGER NOT NULL CHECK (
        typeof(lease_expires_at_ms) = 'integer' AND lease_expires_at_ms > created_at_ms
    ),
    released_at_ms INTEGER CHECK (
        released_at_ms IS NULL
        OR (typeof(released_at_ms) = 'integer' AND released_at_ms >= created_at_ms)
    ),
    created_at_ms INTEGER NOT NULL CHECK (
        typeof(created_at_ms) = 'integer' AND created_at_ms > 0
    )
) WITHOUT ROWID;

CREATE INDEX v2_copy_active_references_copy_idx
    ON v2_copy_active_references(copy_table, physical_key, incarnation_id, released_at_ms, lease_expires_at_ms);

CREATE TRIGGER v2_copy_active_references_insert_guard
BEFORE INSERT ON v2_copy_active_references
WHEN (
    NEW.copy_table = 'staging_copies'
    AND NOT EXISTS (
        SELECT 1 FROM staging_copies sc
         WHERE sc.physical_key = NEW.physical_key
           AND sc.incarnation_id = NEW.incarnation_id
           AND sc.state NOT IN ('delete_committed', 'deletion_verified')
    )
)
  OR (
    NEW.copy_table = 'ingest_copy_deletions'
    AND NOT EXISTS (
        SELECT 1 FROM ingest_copy_deletions icd
         WHERE icd.physical_key = NEW.physical_key
           AND icd.incarnation_id = NEW.incarnation_id
           AND icd.state NOT IN ('delete_committed', 'deletion_verified')
    )
)
BEGIN
    SELECT RAISE(ABORT, 'v2_copy_active_references cannot bind missing or delete_committed copy');
END;

CREATE TRIGGER v2_copy_active_references_no_duplicate_insert
BEFORE INSERT ON v2_copy_active_references
WHEN EXISTS (SELECT 1 FROM v2_copy_active_references WHERE ref_id = NEW.ref_id)
BEGIN
    SELECT RAISE(ABORT, 'v2_copy_active_references rejects duplicate or replacement insert');
END;

CREATE TRIGGER v2_copy_active_references_update_guard
BEFORE UPDATE ON v2_copy_active_references
WHEN NEW.ref_id IS NOT OLD.ref_id
  OR NEW.copy_table IS NOT OLD.copy_table
  OR NEW.physical_key IS NOT OLD.physical_key
  OR NEW.incarnation_id IS NOT OLD.incarnation_id
  OR NEW.ref_kind IS NOT OLD.ref_kind
  OR NEW.task_id IS NOT OLD.task_id
  OR NEW.holder_executor_id IS NOT OLD.holder_executor_id
  OR NEW.created_at_ms IS NOT OLD.created_at_ms
  OR (
      (NEW.released_at_ms IS NULL AND (OLD.released_at_ms IS NOT NULL OR NEW.lease_expires_at_ms IS NOT OLD.lease_expires_at_ms))
      AND (
          (OLD.copy_table = 'staging_copies'
           AND EXISTS (
               SELECT 1 FROM staging_copies sc
                WHERE sc.physical_key = OLD.physical_key
                  AND sc.incarnation_id = OLD.incarnation_id
                  AND sc.state IN ('delete_committed', 'deletion_verified')
           ))
          OR (OLD.copy_table = 'ingest_copy_deletions'
              AND EXISTS (
                  SELECT 1 FROM ingest_copy_deletions icd
                   WHERE icd.physical_key = OLD.physical_key
                     AND icd.incarnation_id = OLD.incarnation_id
                     AND icd.state IN ('delete_committed', 'deletion_verified')
              ))
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'v2_copy_active_references immutable columns or post-delete_committed reactivation forbidden');
END;

CREATE TRIGGER v2_copy_active_references_no_delete_active
BEFORE DELETE ON v2_copy_active_references
WHEN OLD.released_at_ms IS NULL
BEGIN
    SELECT RAISE(ABORT, 'v2_copy_active_references active rows must be released before deletion');
END;

CREATE TRIGGER artifact_copy_leases_block_v2_delete_committed_insert
BEFORE INSERT ON artifact_copy_leases
WHEN EXISTS (
    SELECT 1 FROM staging_copies sc
     WHERE sc.artifact_copy_id = NEW.artifact_copy_id
       AND sc.state IN ('delete_committed', 'deletion_verified')
)
  OR EXISTS (
    SELECT 1 FROM ingest_copy_deletions icd
     WHERE icd.artifact_copy_id = NEW.artifact_copy_id
       AND icd.state IN ('delete_committed', 'deletion_verified')
)
BEGIN
    SELECT RAISE(ABORT, 'artifact_copy_leases cannot bind V2 copy already in delete_committed or deletion_verified');
END;

CREATE TRIGGER materialization_obligations_block_v2_delete_committed_insert
BEFORE INSERT ON materialization_obligations
WHEN NEW.state IN ('pending', 'claimed')
  AND (
      EXISTS (
          SELECT 1 FROM staging_copies sc
           WHERE sc.physical_key = NEW.reference_key
             AND sc.state IN ('delete_committed', 'deletion_verified')
      )
      OR EXISTS (
          SELECT 1 FROM ingest_copy_deletions icd
           WHERE icd.physical_key = NEW.reference_key
             AND icd.state IN ('delete_committed', 'deletion_verified')
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'materialization_obligations cannot claim V2 copy already in delete_committed or deletion_verified');
END;

-- ============================================================================
-- 5. Live Qualifying Replica Authority View (Dimension 8 + Keyring + Sinks)
-- ============================================================================

CREATE VIEW v2_live_qualifying_replicas AS
SELECT
    g.dataset_id,
    g.generation_seq,
    g.archive_id,
    rp.proof_id,
    rp.sink_id,
    rp.account_id,
    s.physical_destination_key,
    rp.endpoint_generation,
    s.transport_class,
    s.failure_domain,
    s.is_non_deletable_or_local,
    s.uses_managed_third_party_issuer,
    rp.verified_at_ms,
    MAX(
        g.committed_at_ms,
        rp.verified_at_ms,
        COALESCE(
            (
                SELECT MIN(kbr.verified_at_ms)
                  FROM recovery_verification_receipts kbr
                 WHERE kbr.receipt_kind = 'key_backup_verified_receipt'
                   AND kbr.archive_id = g.archive_id
                   AND NOT EXISTS (
                       SELECT 1 FROM json_each(rp.key_ids_json) rk
                        WHERE NOT EXISTS (
                            SELECT 1 FROM json_each(kbr.key_ids_json) bk WHERE bk.value = rk.value
                        )
                   )
            ),
            g.committed_at_ms
        ),
        COALESCE(
            (
                SELECT MIN(ldr.verified_at_ms)
                  FROM recovery_verification_receipts ldr
                 WHERE ldr.receipt_kind = 'local_dir_restore'
                   AND ldr.archive_id = g.archive_id
                   AND ldr.generation_seq = g.generation_seq
                   AND ldr.sink_id = s.sink_id
                   AND ldr.endpoint_generation = s.endpoint_generation
                   AND ldr.checkpoint_sha256 = rp.reserved_checkpoint_sha256
                   AND ldr.namespace_root_sha256 = rp.namespace_root_sha256
                   AND ldr.replica_root_sha256 = rp.replica_root_sha256
                   AND ldr.key_id_set_digest_hex = rp.key_id_set_digest_hex
                   AND ldr.expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
            ),
            g.committed_at_ms
        ),
        COALESCE(
            (
                SELECT MIN(acr.verified_at_ms)
                  FROM recovery_verification_receipts acr
                 WHERE s.transport_class != 'local_archive'
                   AND acr.receipt_kind = 'api_clean_restore'
                   AND acr.archive_id = g.archive_id
                   AND acr.generation_seq = g.generation_seq
                   AND acr.sink_id = s.sink_id
                   AND acr.endpoint_generation = s.endpoint_generation
                   AND acr.checkpoint_sha256 = rp.reserved_checkpoint_sha256
                   AND acr.namespace_root_sha256 = rp.namespace_root_sha256
                   AND acr.replica_root_sha256 = rp.replica_root_sha256
                   AND acr.key_id_set_digest_hex = rp.key_id_set_digest_hex
                   AND acr.expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
            ),
            g.committed_at_ms
        )
    ) AS evidence_accepted_at_ms
FROM archive_generations_v2 g
JOIN replica_proofs_v2 rp
  ON rp.dataset_id = g.dataset_id
 AND rp.generation_seq = g.generation_seq
JOIN v2_archive_sink_inventory s
  ON s.sink_id = rp.sink_id
 AND s.account_id = rp.account_id
 AND s.endpoint_generation = rp.endpoint_generation
WHERE g.state = 'committed'
  AND g.commit_attestation_sha256 IS NOT NULL
  AND g.generation_kind IN ('standard', 'physical_layout_repack')
  AND rp.codec = 'carrenc1'
  AND rp.physical_root_slug = g.physical_root_slug
  AND rp.reserved_checkpoint_sha256 = g.reserved_checkpoint_sha256
  AND rp.namespace_root_sha256 = g.namespace_root_sha256
  AND rp.logical_membership_root_sha256 = g.logical_membership_root_sha256
  AND rp.key_id_set_digest_hex = g.key_id_set_digest_hex
  AND s.authority_class = 'authoritative_backup'
  AND s.carrenc1_supported = 1
  AND s.status = 'active'
  AND (CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER) - s.observed_at_ms) <= s.observation_ttl_ms
  AND NOT EXISTS (
      SELECT 1 FROM v2_extended_holds sh
       WHERE sh.scope_kind = 'sink'
         AND sh.scope_id = s.sink_id
         AND sh.released_at_ms IS NULL
         AND (
             sh.expires_at_ms IS NULL
             OR sh.expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
         )
  )
  AND NOT EXISTS (
      SELECT 1 FROM credential_health bad_ch
       WHERE bad_ch.sink_id = s.sink_id
         AND bad_ch.auth_state IN ('rotation_outcome_unknown', 'reauthorization_required')
  )
  AND EXISTS (
      SELECT 1 FROM credential_health ch
       WHERE ch.sink_id = s.sink_id
         AND ch.account_id = s.account_id
         AND ch.endpoint_generation = s.endpoint_generation
         AND ch.auth_state = 'healthy'
         AND ch.last_probe_ok_at_ms IS NOT NULL
         AND (CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER) - ch.last_probe_ok_at_ms) <= MIN(ch.probe_max_age_ms, s.observation_ttl_ms)
         AND (CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER) - ch.observer_seen_at_ms) <= MIN(ch.probe_max_age_ms, s.observation_ttl_ms)
         AND (s.transport_class != 'local_archive' OR ch.volume_uuid_matched = 1)
         AND (
             s.transport_class = 'local_archive'
             OR (
                 (s.uses_managed_third_party_issuer = 0 OR ch.refresh_expires_at_ms IS NOT NULL)
                 AND (
                     ch.refresh_expires_at_ms IS NULL
                     OR ch.refresh_expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
                 )
             )
         )
  )
  AND EXISTS (
      SELECT 1 FROM recovery_verification_receipts kbr
       WHERE kbr.receipt_kind = 'key_backup_verified_receipt'
         AND kbr.archive_id = g.archive_id
         AND NOT EXISTS (
             SELECT 1 FROM json_each(rp.key_ids_json) rk
              WHERE NOT EXISTS (
                  SELECT 1 FROM json_each(kbr.key_ids_json) bk WHERE bk.value = rk.value
              )
         )
  )
  AND EXISTS (
      SELECT 1 FROM recovery_verification_receipts ldr
       WHERE ldr.receipt_kind = 'local_dir_restore'
         AND ldr.archive_id = g.archive_id
         AND ldr.generation_seq = g.generation_seq
         AND ldr.sink_id = s.sink_id
         AND ldr.endpoint_generation = s.endpoint_generation
         AND ldr.checkpoint_sha256 = rp.reserved_checkpoint_sha256
         AND ldr.namespace_root_sha256 = rp.namespace_root_sha256
         AND ldr.replica_root_sha256 = rp.replica_root_sha256
         AND ldr.key_id_set_digest_hex = rp.key_id_set_digest_hex
         AND ldr.expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
  )
  AND (
      s.transport_class = 'local_archive'
      OR EXISTS (
          SELECT 1 FROM recovery_verification_receipts acr
           WHERE acr.receipt_kind = 'api_clean_restore'
             AND acr.archive_id = g.archive_id
             AND acr.generation_seq = g.generation_seq
             AND acr.sink_id = s.sink_id
             AND acr.endpoint_generation = s.endpoint_generation
             AND acr.checkpoint_sha256 = rp.reserved_checkpoint_sha256
             AND acr.namespace_root_sha256 = rp.namespace_root_sha256
             AND acr.replica_root_sha256 = rp.replica_root_sha256
             AND acr.key_id_set_digest_hex = rp.key_id_set_digest_hex
             AND acr.expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
      )
  );

-- ============================================================================
-- 6. Low-Depth Linearized delete_committed Triggers on staging_copies
-- ============================================================================

CREATE TRIGGER staging_copies_immutable_cols_guard
BEFORE UPDATE ON staging_copies
WHEN NEW.physical_key IS NOT OLD.physical_key
  OR NEW.incarnation_id IS NOT OLD.incarnation_id
  OR NEW.dataset_id IS NOT OLD.dataset_id
  OR NEW.storage_pool_id IS NOT OLD.storage_pool_id
  OR NEW.generation_seq IS NOT OLD.generation_seq
  OR NEW.artifact_id IS NOT OLD.artifact_id
  OR NEW.artifact_copy_id IS NOT OLD.artifact_copy_id
  OR NEW.source_task_id IS NOT OLD.source_task_id
  OR NEW.bound_activation_seq IS NOT OLD.bound_activation_seq
  OR NEW.compaction_input_manifest_root_sha256 IS NOT OLD.compaction_input_manifest_root_sha256
  OR NEW.encoded_bytes IS NOT OLD.encoded_bytes
  OR NEW.cipher_sha256 IS NOT OLD.cipher_sha256
  OR NEW.warm_cache_expires_at_ms IS NOT OLD.warm_cache_expires_at_ms
  OR NEW.created_at_ms IS NOT OLD.created_at_ms
BEGIN
    SELECT RAISE(ABORT, 'staging_copies immutable columns cannot be modified');
END;

CREATE TRIGGER staging_copies_fsm_guard
BEFORE UPDATE ON staging_copies
WHEN OLD.state = 'deletion_verified'
  OR (OLD.deletion_protection = 1 AND NEW.deletion_protection != 1)
  OR (OLD.state = 'active' AND NEW.state NOT IN ('active', 'delete_requested'))
  OR (OLD.state = 'delete_requested' AND NEW.state NOT IN ('active', 'delete_requested', 'delete_committed'))
  OR (OLD.state = 'delete_committed' AND NEW.state != 'deletion_verified')
  OR (
      NEW.state = 'delete_requested'
      AND NEW.last_prerequisite_accepted_at_ms IS NOT NULL
      AND (
          NEW.last_prerequisite_accepted_at_ms < OLD.created_at_ms
          OR NEW.last_prerequisite_accepted_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER) + 60000
      )
  )
  OR (
      NEW.state = 'delete_committed'
      AND (
          NEW.last_prerequisite_accepted_at_ms IS NOT OLD.last_prerequisite_accepted_at_ms
          OR NEW.deletion_protection IS NOT OLD.deletion_protection
      )
  )
  OR (
      OLD.state = 'delete_committed'
      AND (
          NEW.deletion_protection IS NOT OLD.deletion_protection
          OR NEW.hold_epoch IS NOT OLD.hold_epoch
          OR NEW.policy_epoch IS NOT OLD.policy_epoch
          OR NEW.last_prerequisite_accepted_at_ms IS NOT OLD.last_prerequisite_accepted_at_ms
          OR NEW.pressure_evict_eligible IS NOT OLD.pressure_evict_eligible
          OR NEW.deciding_activation_seq IS NOT OLD.deciding_activation_seq
          OR NEW.deciding_policy_digest IS NOT OLD.deciding_policy_digest
          OR NEW.delete_branch IS NOT OLD.delete_branch
          OR NEW.delete_committed_at_ms IS NOT OLD.delete_committed_at_ms
          OR NEW.commit_request_id IS NOT OLD.commit_request_id
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'staging_copies illegal state transition');
END;

CREATE TRIGGER staging_copies_delete_committed_membership_guard
BEFORE UPDATE OF state ON staging_copies
WHEN NEW.state = 'delete_committed'
  AND NOT EXISTS (
      SELECT 1 FROM archive_generation_members_v2 gm
       WHERE gm.dataset_id = NEW.dataset_id
         AND gm.generation_seq = NEW.generation_seq
         AND gm.copy_table = 'staging_copies'
         AND gm.physical_key = NEW.physical_key
         AND gm.incarnation_id = NEW.incarnation_id
         AND gm.encoded_bytes = NEW.encoded_bytes
         AND gm.cipher_sha256 = NEW.cipher_sha256
  )
BEGIN
    SELECT RAISE(ABORT, 'staging_copies delete_committed requires sealed archive_generation_members_v2 membership proof');
END;

CREATE TRIGGER staging_copies_delete_committed_owner_epochs_clock
BEFORE UPDATE OF state ON staging_copies
WHEN NEW.state = 'delete_committed'
  AND (
      OLD.state != 'delete_requested'
      OR OLD.deletion_protection != 0
      OR NEW.deletion_protection != 0
      OR NEW.hold_epoch IS NOT (SELECT hold_epoch FROM control_hold_state WHERE singleton = 1)
      OR NEW.policy_epoch IS NOT (SELECT policy_epoch FROM control_hold_state WHERE singleton = 1)
      OR NOT EXISTS (
          SELECT 1 FROM dataset_retention_owners o
           WHERE o.dataset_id = NEW.dataset_id
             AND o.retention_owner = 'v2_quorum_controller'
      )
      OR (
          CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER) < NEW.warm_cache_expires_at_ms
          AND (
              NEW.pressure_evict_eligible != 1
              OR (
                  COALESCE(
                      (SELECT SUM(sc2.encoded_bytes)
                         FROM staging_copies sc2
                        WHERE sc2.state IN ('active', 'delete_requested')
                          AND sc2.dataset_id = NEW.dataset_id),
                      0
                  )
                  + COALESCE(
                      (SELECT SUM(icd2.encoded_bytes)
                         FROM ingest_copy_deletions icd2
                        WHERE icd2.state IN ('active', 'delete_requested')
                          AND icd2.dataset_id = NEW.dataset_id),
                      0
                  )
              ) <= COALESCE(
                  (
                      SELECT COALESCE(
                          (SELECT CAST(json_extract(tc.tunables_json, '$.max_staging_bytes') AS INTEGER)
                             FROM dataset_tunable_configs tc
                            WHERE tc.dataset_id = dap.dataset_id
                              AND tc.activation_seq = dap.active_activation_seq
                              AND tc.allowed_envelope_digest_hex = dap.active_allowed_envelope_digest_hex),
                          CAST(json_extract(rev.payload_json, '$.policy.retention.max_staging_bytes') AS INTEGER)
                      )
                        FROM dataset_active_policies dap
                        JOIN policy_and_topology_revisions rev
                          ON rev.record_kind = 'effective_dataset_policy'
                         AND rev.content_digest_hex = dap.active_policy_content_digest_hex
                       WHERE dap.dataset_id = NEW.dataset_id
                  ),
                  9223372036854775807
              )
          )
      )
      OR NEW.deciding_activation_seq IS NOT (
          SELECT MAX(gov.activation_seq)
            FROM dataset_policy_activations gov
           WHERE gov.dataset_id = NEW.dataset_id
             AND (
                 gov.activation_seq = COALESCE(
                     (
                         SELECT MAX(ovr.activation_seq)
                           FROM dataset_policy_activations ovr
                           JOIN archive_generations_v2 g
                             ON g.dataset_id = NEW.dataset_id AND g.generation_seq = NEW.generation_seq
                          WHERE ovr.dataset_id = NEW.dataset_id
                            AND ovr.activation_seq > NEW.bound_activation_seq
                            AND ovr.retrospective_scope_json IS NOT NULL
                            AND ovr.approval_ref IS NOT NULL
                            AND EXISTS (
                                SELECT 1 FROM dataset_policy_approvals ap
                                 WHERE ap.approval_ref = ovr.approval_ref
                                   AND ap.dataset_id = ovr.dataset_id
                                   AND ap.retrospective_scope_digest_hex = ovr.retrospective_scope_digest_hex
                            )
                            AND (
                                json_extract(ovr.retrospective_scope_json, '$.min_generation_number') IS NULL
                                OR NEW.generation_seq BETWEEN CAST(json_extract(ovr.retrospective_scope_json, '$.min_generation_number') AS INTEGER)
                                                          AND CAST(json_extract(ovr.retrospective_scope_json, '$.max_generation_number') AS INTEGER)
                            )
                            AND (
                                json_extract(ovr.retrospective_scope_json, '$.explicit_generation_ids') IS NULL
                                OR json_array_length(ovr.retrospective_scope_json, '$.explicit_generation_ids') = 0
                                OR EXISTS (
                                    SELECT 1 FROM json_each(ovr.retrospective_scope_json, '$.explicit_generation_ids') eg
                                     WHERE eg.value = g.generation_id
                                )
                            )
                            AND (
                                json_extract(ovr.retrospective_scope_json, '$.max_copy_created_at_ms') IS NULL
                                OR NEW.created_at_ms <= CAST(json_extract(ovr.retrospective_scope_json, '$.max_copy_created_at_ms') AS INTEGER)
                            )
                     ),
                     NEW.bound_activation_seq
                 )
                 OR (
                     gov.activation_seq > COALESCE(
                         (
                             SELECT MAX(ovr.activation_seq)
                               FROM dataset_policy_activations ovr
                               JOIN archive_generations_v2 g
                                 ON g.dataset_id = NEW.dataset_id AND g.generation_seq = NEW.generation_seq
                              WHERE ovr.dataset_id = NEW.dataset_id
                                AND ovr.activation_seq > NEW.bound_activation_seq
                                AND ovr.retrospective_scope_json IS NOT NULL
                                AND ovr.approval_ref IS NOT NULL
                                AND EXISTS (
                                    SELECT 1 FROM dataset_policy_approvals ap
                                     WHERE ap.approval_ref = ovr.approval_ref
                                       AND ap.dataset_id = ovr.dataset_id
                                       AND ap.retrospective_scope_digest_hex = ovr.retrospective_scope_digest_hex
                                )
                                AND (
                                    json_extract(ovr.retrospective_scope_json, '$.min_generation_number') IS NULL
                                    OR NEW.generation_seq BETWEEN CAST(json_extract(ovr.retrospective_scope_json, '$.min_generation_number') AS INTEGER)
                                                              AND CAST(json_extract(ovr.retrospective_scope_json, '$.max_generation_number') AS INTEGER)
                                )
                                AND (
                                    json_extract(ovr.retrospective_scope_json, '$.explicit_generation_ids') IS NULL
                                    OR json_array_length(ovr.retrospective_scope_json, '$.explicit_generation_ids') = 0
                                    OR EXISTS (
                                        SELECT 1 FROM json_each(ovr.retrospective_scope_json, '$.explicit_generation_ids') eg
                                         WHERE eg.value = g.generation_id
                                    )
                                )
                                AND (
                                    json_extract(ovr.retrospective_scope_json, '$.max_copy_created_at_ms') IS NULL
                                    OR NEW.created_at_ms <= CAST(json_extract(ovr.retrospective_scope_json, '$.max_copy_created_at_ms') AS INTEGER)
                                )
                         ),
                         NEW.bound_activation_seq
                     )
                     AND gov.change_class = 'safety_tightening_existing_principals'
                 )
             )
      )
      OR NOT EXISTS (
          SELECT 1 FROM dataset_policy_activations da
           WHERE da.dataset_id = NEW.dataset_id
             AND da.activation_seq = NEW.deciding_activation_seq
             AND da.policy_content_digest_hex = NEW.deciding_policy_digest
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'staging_copies delete_committed failed owner, live epoch, warm-cache, or canonical deciding policy check');
END;

CREATE TRIGGER staging_copies_delete_committed_safety_delay_and_protection
BEFORE UPDATE OF state ON staging_copies
WHEN NEW.state = 'delete_committed'
  AND EXISTS (
      SELECT 1
        FROM dataset_policy_activations gov
        JOIN policy_and_topology_revisions rev
          ON rev.record_kind = 'effective_dataset_policy'
         AND rev.content_digest_hex = gov.policy_content_digest_hex
       WHERE gov.dataset_id = NEW.dataset_id
         AND (
             gov.activation_seq = COALESCE(
                 (
                     SELECT MAX(ovr.activation_seq)
                       FROM dataset_policy_activations ovr
                       JOIN archive_generations_v2 g
                         ON g.dataset_id = NEW.dataset_id AND g.generation_seq = NEW.generation_seq
                      WHERE ovr.dataset_id = NEW.dataset_id
                        AND ovr.activation_seq > NEW.bound_activation_seq
                        AND ovr.retrospective_scope_json IS NOT NULL
                        AND ovr.approval_ref IS NOT NULL
                        AND EXISTS (
                            SELECT 1 FROM dataset_policy_approvals ap
                             WHERE ap.approval_ref = ovr.approval_ref
                               AND ap.dataset_id = ovr.dataset_id
                               AND ap.retrospective_scope_digest_hex = ovr.retrospective_scope_digest_hex
                        )
                        AND (
                            json_extract(ovr.retrospective_scope_json, '$.min_generation_number') IS NULL
                            OR NEW.generation_seq BETWEEN CAST(json_extract(ovr.retrospective_scope_json, '$.min_generation_number') AS INTEGER)
                                                      AND CAST(json_extract(ovr.retrospective_scope_json, '$.max_generation_number') AS INTEGER)
                        )
                        AND (
                            json_extract(ovr.retrospective_scope_json, '$.explicit_generation_ids') IS NULL
                            OR json_array_length(ovr.retrospective_scope_json, '$.explicit_generation_ids') = 0
                            OR EXISTS (
                                SELECT 1 FROM json_each(ovr.retrospective_scope_json, '$.explicit_generation_ids') eg
                                 WHERE eg.value = g.generation_id
                            )
                        )
                        AND (
                            json_extract(ovr.retrospective_scope_json, '$.max_copy_created_at_ms') IS NULL
                            OR NEW.created_at_ms <= CAST(json_extract(ovr.retrospective_scope_json, '$.max_copy_created_at_ms') AS INTEGER)
                        )
                 ),
                 NEW.bound_activation_seq
             )
             OR (
                 gov.activation_seq > COALESCE(
                     (
                         SELECT MAX(ovr.activation_seq)
                           FROM dataset_policy_activations ovr
                           JOIN archive_generations_v2 g
                             ON g.dataset_id = NEW.dataset_id AND g.generation_seq = NEW.generation_seq
                          WHERE ovr.dataset_id = NEW.dataset_id
                            AND ovr.activation_seq > NEW.bound_activation_seq
                            AND ovr.retrospective_scope_json IS NOT NULL
                            AND ovr.approval_ref IS NOT NULL
                            AND EXISTS (
                                SELECT 1 FROM dataset_policy_approvals ap
                                 WHERE ap.approval_ref = ovr.approval_ref
                                   AND ap.dataset_id = ovr.dataset_id
                                   AND ap.retrospective_scope_digest_hex = ovr.retrospective_scope_digest_hex
                            )
                            AND (
                                json_extract(ovr.retrospective_scope_json, '$.min_generation_number') IS NULL
                                OR NEW.generation_seq BETWEEN CAST(json_extract(ovr.retrospective_scope_json, '$.min_generation_number') AS INTEGER)
                                                          AND CAST(json_extract(ovr.retrospective_scope_json, '$.max_generation_number') AS INTEGER)
                            )
                            AND (
                                json_extract(ovr.retrospective_scope_json, '$.explicit_generation_ids') IS NULL
                                OR json_array_length(ovr.retrospective_scope_json, '$.explicit_generation_ids') = 0
                                OR EXISTS (
                                    SELECT 1 FROM json_each(ovr.retrospective_scope_json, '$.explicit_generation_ids') eg
                                     WHERE eg.value = g.generation_id
                                )
                            )
                            AND (
                                json_extract(ovr.retrospective_scope_json, '$.max_copy_created_at_ms') IS NULL
                                OR NEW.created_at_ms <= CAST(json_extract(ovr.retrospective_scope_json, '$.max_copy_created_at_ms') AS INTEGER)
                            )
                     ),
                     NEW.bound_activation_seq
                 )
                 AND gov.change_class = 'safety_tightening_existing_principals'
             )
         )
         AND (
             CAST(json_extract(rev.payload_json, '$.policy.retention.deletion_protection') AS INTEGER) != 0
             OR CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
                < NEW.last_prerequisite_accepted_at_ms
                  + CAST(json_extract(rev.payload_json, '$.policy.retention.safety_delay_ms') AS INTEGER)
         )
  )
BEGIN
    SELECT RAISE(ABORT, 'staging_copies delete_committed blocked by governing policy deletion_protection or safety_delay_ms');
END;

CREATE TRIGGER staging_copies_delete_committed_holds_and_refs
BEFORE UPDATE OF state ON staging_copies
WHEN NEW.state = 'delete_committed'
  AND (
      EXISTS (
          SELECT 1 FROM retention_holds h
           WHERE h.released_at_ms IS NULL
             AND (
                 h.expires_at_ms IS NULL
                 OR h.expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
             )
             AND (
                 (h.scope_kind = 'global' AND h.scope_id = '*')
                 OR (h.scope_kind = 'dataset' AND h.scope_id = NEW.dataset_id)
                 OR (h.scope_kind = 'artifact' AND NEW.artifact_id IS NOT NULL AND h.scope_id = NEW.artifact_id)
                 OR (h.scope_kind = 'artifact_copy' AND NEW.artifact_copy_id IS NOT NULL AND h.scope_id = NEW.artifact_copy_id)
                 OR (h.scope_kind = 'task' AND (
                     (NEW.source_task_id IS NOT NULL AND h.scope_id = NEW.source_task_id)
                     OR EXISTS (
                         SELECT 1 FROM v2_copy_active_references r
                          WHERE r.copy_table = 'staging_copies'
                            AND r.physical_key = NEW.physical_key
                            AND r.incarnation_id = NEW.incarnation_id
                            AND r.task_id = h.scope_id
                     )
                     OR (NEW.artifact_copy_id IS NOT NULL AND EXISTS (
                         SELECT 1 FROM artifact_copy_leases acl
                          WHERE acl.artifact_copy_id = NEW.artifact_copy_id
                            AND acl.task_id = h.scope_id
                     ))
                 ))
             )
      )
      OR EXISTS (
          SELECT 1 FROM v2_extended_holds eh
           WHERE eh.scope_kind = 'consumer_lease'
             AND eh.target_copy_table = 'staging_copies'
             AND eh.target_physical_key = NEW.physical_key
             AND eh.target_incarnation_id = NEW.incarnation_id
             AND eh.released_at_ms IS NULL
             AND (
                 eh.expires_at_ms IS NULL
                 OR eh.expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
             )
      )
      OR EXISTS (
          SELECT 1 FROM v2_copy_active_references ref
           WHERE ref.copy_table = 'staging_copies'
             AND ref.physical_key = NEW.physical_key
             AND ref.incarnation_id = NEW.incarnation_id
             AND ref.released_at_ms IS NULL
             AND ref.lease_expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
      )
      OR (
          NEW.artifact_copy_id IS NOT NULL
          AND EXISTS (
              SELECT 1 FROM artifact_copy_leases acl
               WHERE acl.artifact_copy_id = NEW.artifact_copy_id
                 AND acl.released_at_ms IS NULL
                 AND acl.lease_expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
          )
      )
      OR EXISTS (
          SELECT 1 FROM materialization_obligations mo
           WHERE mo.state IN ('pending', 'claimed')
             AND mo.reference_key = NEW.physical_key
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'staging_copies delete_committed blocked by active hold, consumer_lease, or active task/materialization reference');
END;

CREATE TRIGGER staging_copies_delete_committed_branch_quorum
BEFORE UPDATE OF state ON staging_copies
WHEN NEW.state = 'delete_committed'
  AND NEW.delete_branch = 'quorum_satisfied'
  AND EXISTS (
      SELECT 1
        FROM dataset_policy_activations gov
        JOIN policy_and_topology_revisions rev
          ON rev.record_kind = 'effective_dataset_policy'
         AND rev.content_digest_hex = gov.policy_content_digest_hex
       WHERE gov.dataset_id = NEW.dataset_id
         AND gov.activation_seq >= NEW.bound_activation_seq
         AND (
             gov.activation_seq = NEW.deciding_activation_seq
             OR (
                 gov.activation_seq <= NEW.deciding_activation_seq
                 AND (
                     gov.activation_seq = NEW.bound_activation_seq
                     OR gov.change_class = 'safety_tightening_existing_principals'
                     OR (
                         gov.retrospective_scope_json IS NOT NULL
                         AND gov.approval_ref IS NOT NULL
                         AND EXISTS (
                             SELECT 1 FROM dataset_policy_approvals ap
                              WHERE ap.approval_ref = gov.approval_ref
                                AND ap.dataset_id = gov.dataset_id
                                AND ap.retrospective_scope_digest_hex = gov.retrospective_scope_digest_hex
                         )
                         AND (
                             json_extract(gov.retrospective_scope_json, '$.min_generation_number') IS NULL
                             OR NEW.generation_seq BETWEEN CAST(json_extract(gov.retrospective_scope_json, '$.min_generation_number') AS INTEGER)
                                                       AND CAST(json_extract(gov.retrospective_scope_json, '$.max_generation_number') AS INTEGER)
                         )
                         AND (
                             json_extract(gov.retrospective_scope_json, '$.explicit_generation_ids') IS NULL
                             OR json_array_length(gov.retrospective_scope_json, '$.explicit_generation_ids') = 0
                             OR EXISTS (
                                 SELECT 1
                                   FROM archive_generations_v2 gg
                                   JOIN json_each(gov.retrospective_scope_json, '$.explicit_generation_ids') eg
                                     ON eg.value = gg.generation_id
                                  WHERE gg.dataset_id = NEW.dataset_id
                                    AND gg.generation_seq = NEW.generation_seq
                             )
                         )
                         AND (
                             json_extract(gov.retrospective_scope_json, '$.max_copy_created_at_ms') IS NULL
                             OR NEW.created_at_ms <= CAST(json_extract(gov.retrospective_scope_json, '$.max_copy_created_at_ms') AS INTEGER)
                         )
                     )
                 )
                 AND NOT EXISTS (
                     SELECT 1
                       FROM dataset_policy_activations ovr
                       JOIN archive_generations_v2 g
                         ON g.dataset_id = NEW.dataset_id AND g.generation_seq = NEW.generation_seq
                      WHERE ovr.dataset_id = NEW.dataset_id
                        AND ovr.activation_seq > gov.activation_seq
                        AND ovr.activation_seq <= NEW.deciding_activation_seq
                        AND ovr.retrospective_scope_json IS NOT NULL
                        AND ovr.approval_ref IS NOT NULL
                        AND EXISTS (
                            SELECT 1 FROM dataset_policy_approvals ap
                             WHERE ap.approval_ref = ovr.approval_ref
                               AND ap.dataset_id = ovr.dataset_id
                               AND ap.retrospective_scope_digest_hex = ovr.retrospective_scope_digest_hex
                        )
                        AND (
                            json_extract(ovr.retrospective_scope_json, '$.min_generation_number') IS NULL
                            OR NEW.generation_seq BETWEEN CAST(json_extract(ovr.retrospective_scope_json, '$.min_generation_number') AS INTEGER)
                                                      AND CAST(json_extract(ovr.retrospective_scope_json, '$.max_generation_number') AS INTEGER)
                        )
                        AND (
                            json_extract(ovr.retrospective_scope_json, '$.explicit_generation_ids') IS NULL
                            OR json_array_length(ovr.retrospective_scope_json, '$.explicit_generation_ids') = 0
                            OR EXISTS (
                                SELECT 1 FROM json_each(ovr.retrospective_scope_json, '$.explicit_generation_ids') eg
                                 WHERE eg.value = g.generation_id
                            )
                        )
                        AND (
                            json_extract(ovr.retrospective_scope_json, '$.max_copy_created_at_ms') IS NULL
                            OR NEW.created_at_ms <= CAST(json_extract(ovr.retrospective_scope_json, '$.max_copy_created_at_ms') AS INTEGER)
                        )
                 )
             )
         )
         AND (
             CAST(json_extract(rev.payload_json, '$.policy.backup.min_authoritative_replicas') AS INTEGER) < 1
             OR NOT EXISTS (
                 SELECT 1 FROM archive_generations_v2 tg
                  WHERE tg.dataset_id = NEW.dataset_id
                    AND (
                        tg.generation_seq = NEW.generation_seq
                        OR EXISTS (
                            SELECT 1 FROM repack_coverage_links rl
                             WHERE rl.physical_key = NEW.physical_key
                               AND rl.incarnation_id = NEW.incarnation_id
                               AND rl.dataset_id = NEW.dataset_id
                               AND rl.successor_generation_seq = tg.generation_seq
                        )
                    )
                    AND EXISTS (
                        SELECT 1
                          FROM v2_live_qualifying_replicas q
                         WHERE q.dataset_id = tg.dataset_id
                           AND q.generation_seq = tg.generation_seq
                           AND (
                               q.uses_managed_third_party_issuer = 0
                               OR CAST(json_extract(rev.payload_json, '$.policy.backup.allow_managed_third_party_issuer') AS INTEGER) = 1
                           )
                           AND EXISTS (
                               SELECT 1 FROM json_each(rev.payload_json, '$.approved_sink_principals') ap
                                WHERE json_extract(ap.value, '$.sink_id') = q.sink_id
                                  AND json_extract(ap.value, '$.account_id') = q.account_id
                                  AND json_extract(ap.value, '$.endpoint_generation') = q.endpoint_generation
                                  AND json_extract(ap.value, '$.physical_destination_key') = q.physical_destination_key
                           )
                        GROUP BY q.dataset_id, q.generation_seq
                        HAVING COUNT(DISTINCT q.physical_destination_key)
                               >= CAST(json_extract(rev.payload_json, '$.policy.backup.min_authoritative_replicas') AS INTEGER)
                           AND COUNT(DISTINCT q.failure_domain)
                               >= CAST(json_extract(rev.payload_json, '$.policy.backup.min_distinct_failure_domains') AS INTEGER)
                           AND COUNT(DISTINCT CASE WHEN q.is_non_deletable_or_local = 1 THEN q.failure_domain END)
                               >= CAST(json_extract(rev.payload_json, '$.policy.backup.min_non_deletable_or_local_domains') AS INTEGER)
                           AND COUNT(DISTINCT CASE
                                   WHEN EXISTS (
                                       SELECT 1 FROM json_each(rev.payload_json, '$.policy.backup.required_sinks') rs
                                        WHERE rs.value = q.sink_id
                                   ) THEN q.sink_id
                               END)
                               >= COALESCE(
                                   (SELECT COUNT(DISTINCT rs.value)
                                      FROM json_each(rev.payload_json, '$.policy.backup.required_sinks') rs),
                                   0
                               )
                           AND CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
                               >= MAX(NEW.last_prerequisite_accepted_at_ms, MAX(q.evidence_accepted_at_ms))
                                  + CAST(json_extract(rev.payload_json, '$.policy.retention.safety_delay_ms') AS INTEGER)
                    )
             )
         )
  )
BEGIN
    SELECT RAISE(ABORT, 'staging_copies delete_committed failed Branch A QuorumSatisfied gate');
END;

CREATE TRIGGER staging_copies_delete_committed_branch_discard
BEFORE UPDATE OF state ON staging_copies
WHEN NEW.state = 'delete_committed'
  AND NEW.delete_branch = 'discard_authorized'
  AND EXISTS (
      SELECT 1
        FROM dataset_policy_activations gov
        JOIN policy_and_topology_revisions rev
          ON rev.record_kind = 'effective_dataset_policy'
         AND rev.content_digest_hex = gov.policy_content_digest_hex
       WHERE gov.dataset_id = NEW.dataset_id
         AND gov.activation_seq >= NEW.bound_activation_seq
         AND (
             gov.activation_seq = NEW.deciding_activation_seq
             OR (
                 gov.activation_seq <= NEW.deciding_activation_seq
                 AND (
                     gov.activation_seq = NEW.bound_activation_seq
                     OR gov.change_class = 'safety_tightening_existing_principals'
                     OR (
                         gov.retrospective_scope_json IS NOT NULL
                         AND gov.approval_ref IS NOT NULL
                         AND EXISTS (
                             SELECT 1 FROM dataset_policy_approvals ap
                              WHERE ap.approval_ref = gov.approval_ref
                                AND ap.dataset_id = gov.dataset_id
                                AND ap.retrospective_scope_digest_hex = gov.retrospective_scope_digest_hex
                         )
                         AND (
                             json_extract(gov.retrospective_scope_json, '$.min_generation_number') IS NULL
                             OR NEW.generation_seq BETWEEN CAST(json_extract(gov.retrospective_scope_json, '$.min_generation_number') AS INTEGER)
                                                       AND CAST(json_extract(gov.retrospective_scope_json, '$.max_generation_number') AS INTEGER)
                         )
                         AND (
                             json_extract(gov.retrospective_scope_json, '$.explicit_generation_ids') IS NULL
                             OR json_array_length(gov.retrospective_scope_json, '$.explicit_generation_ids') = 0
                             OR EXISTS (
                                 SELECT 1
                                   FROM archive_generations_v2 gg
                                   JOIN json_each(gov.retrospective_scope_json, '$.explicit_generation_ids') eg
                                     ON eg.value = gg.generation_id
                                  WHERE gg.dataset_id = NEW.dataset_id
                                    AND gg.generation_seq = NEW.generation_seq
                             )
                         )
                         AND (
                             json_extract(gov.retrospective_scope_json, '$.max_copy_created_at_ms') IS NULL
                             OR NEW.created_at_ms <= CAST(json_extract(gov.retrospective_scope_json, '$.max_copy_created_at_ms') AS INTEGER)
                         )
                     )
                 )
                 AND NOT EXISTS (
                     SELECT 1
                       FROM dataset_policy_activations ovr
                       JOIN archive_generations_v2 g
                         ON g.dataset_id = NEW.dataset_id AND g.generation_seq = NEW.generation_seq
                      WHERE ovr.dataset_id = NEW.dataset_id
                        AND ovr.activation_seq > gov.activation_seq
                        AND ovr.activation_seq <= NEW.deciding_activation_seq
                        AND ovr.retrospective_scope_json IS NOT NULL
                        AND ovr.approval_ref IS NOT NULL
                        AND EXISTS (
                            SELECT 1 FROM dataset_policy_approvals ap
                             WHERE ap.approval_ref = ovr.approval_ref
                               AND ap.dataset_id = ovr.dataset_id
                               AND ap.retrospective_scope_digest_hex = ovr.retrospective_scope_digest_hex
                        )
                        AND (
                            json_extract(ovr.retrospective_scope_json, '$.min_generation_number') IS NULL
                            OR NEW.generation_seq BETWEEN CAST(json_extract(ovr.retrospective_scope_json, '$.min_generation_number') AS INTEGER)
                                                      AND CAST(json_extract(ovr.retrospective_scope_json, '$.max_generation_number') AS INTEGER)
                        )
                        AND (
                            json_extract(ovr.retrospective_scope_json, '$.explicit_generation_ids') IS NULL
                            OR json_array_length(ovr.retrospective_scope_json, '$.explicit_generation_ids') = 0
                            OR EXISTS (
                                SELECT 1 FROM json_each(ovr.retrospective_scope_json, '$.explicit_generation_ids') eg
                                 WHERE eg.value = g.generation_id
                            )
                        )
                        AND (
                            json_extract(ovr.retrospective_scope_json, '$.max_copy_created_at_ms') IS NULL
                            OR NEW.created_at_ms <= CAST(json_extract(ovr.retrospective_scope_json, '$.max_copy_created_at_ms') AS INTEGER)
                        )
                 )
             )
         )
         AND (
             CAST(json_extract(rev.payload_json, '$.policy.backup.min_authoritative_replicas') AS INTEGER) != 0
             OR json_extract(rev.payload_json, '$.policy.replayability') = 'unreplayable_realtime'
             OR NOT EXISTS (
                 SELECT 1
                   FROM archive_generations_v2 g
                   JOIN discard_evidence_receipts der
                     ON der.dataset_id = g.dataset_id
                    AND der.generation_seq = g.generation_seq
                    AND der.state = 'accepted'
                  WHERE g.dataset_id = NEW.dataset_id
                    AND g.generation_seq = NEW.generation_seq
                    AND g.generation_kind = 'discard_only'
                    AND der.output_root_sha256 = g.logical_membership_root_sha256
                    AND CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
                        >= MAX(NEW.last_prerequisite_accepted_at_ms, der.accepted_at_ms)
                           + CAST(json_extract(rev.payload_json, '$.policy.retention.safety_delay_ms') AS INTEGER)
                    AND EXISTS (
                        SELECT 1 FROM archive_generation_members_v2 gm
                         WHERE gm.dataset_id = NEW.dataset_id
                           AND gm.generation_seq = NEW.generation_seq
                           AND gm.copy_table = 'staging_copies'
                           AND gm.physical_key = NEW.physical_key
                           AND gm.incarnation_id = NEW.incarnation_id
                           AND gm.encoded_bytes = NEW.encoded_bytes
                           AND gm.cipher_sha256 = NEW.cipher_sha256
                           AND gm.recorded_at_ms <= der.accepted_at_ms
                    )
                    AND der.discard_mode = json_extract(rev.payload_json, '$.policy.replayability')
                    AND (
                        (
                            der.discard_mode = 'derived_recomputable'
                            AND (
                                json_extract(rev.payload_json, '$.policy.backup.discard_policy.recompute_spec_digest_hex') IS NULL
                                OR der.transform_config_digest_hex = json_extract(rev.payload_json, '$.policy.backup.discard_policy.recompute_spec_digest_hex')
                            )
                            AND EXISTS (
                                SELECT 1 FROM archive_generations_v2 pg
                                 WHERE pg.dataset_id = der.parent_dataset_id
                                   AND pg.generation_seq = der.parent_generation_seq
                                   AND pg.state = 'committed'
                                   AND pg.logical_membership_root_sha256 = der.parent_generation_root_sha256
                            )
                        )
                        OR (
                            der.discard_mode = 'replayable_upstream'
                            AND der.upstream_retention_horizon_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
                        )
                    )
                    AND (
                        json_extract(rev.payload_json, '$.policy.backup.discard_policy.mode') = 'staging_ttl_discard'
                        OR (
                            json_extract(rev.payload_json, '$.policy.backup.discard_policy.mode') = 'delivery_ack_then_discard'
                            AND NOT EXISTS (
                                SELECT 1 FROM json_each(rev.payload_json, '$.policy.backup.discard_policy.required_delivery_ack_sinks') req_s
                                 WHERE NOT EXISTS (
                                     SELECT 1 FROM json_each(der.delivery_ack_sinks_json) ack_s
                                      WHERE ack_s.value = req_s.value
                                 )
                            )
                        )
                        OR (
                            json_extract(rev.payload_json, '$.policy.backup.discard_policy.mode') = 'delivery_ack_or_ttl_discard'
                            AND (
                                CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER) >= NEW.warm_cache_expires_at_ms
                                OR NOT EXISTS (
                                    SELECT 1 FROM json_each(rev.payload_json, '$.policy.backup.discard_policy.required_delivery_ack_sinks') req_s
                                     WHERE NOT EXISTS (
                                         SELECT 1 FROM json_each(der.delivery_ack_sinks_json) ack_s
                                          WHERE ack_s.value = req_s.value
                                     )
                                )
                            )
                        )
                    )
             )
         )
  )
BEGIN
    SELECT RAISE(ABORT, 'staging_copies delete_committed failed Branch B DiscardAuthorized gate');
END;

-- ============================================================================
-- 7. Low-Depth Linearized delete_committed Triggers on ingest_copy_deletions
-- ============================================================================

CREATE TRIGGER ingest_copy_deletions_immutable_cols_guard
BEFORE UPDATE ON ingest_copy_deletions
WHEN NEW.physical_key IS NOT OLD.physical_key
  OR NEW.incarnation_id IS NOT OLD.incarnation_id
  OR NEW.dataset_id IS NOT OLD.dataset_id
  OR NEW.storage_pool_id IS NOT OLD.storage_pool_id
  OR NEW.executor_id IS NOT OLD.executor_id
  OR NEW.executor_generation IS NOT OLD.executor_generation
  OR NEW.generation_seq IS NOT OLD.generation_seq
  OR NEW.artifact_id IS NOT OLD.artifact_id
  OR NEW.artifact_copy_id IS NOT OLD.artifact_copy_id
  OR NEW.source_task_id IS NOT OLD.source_task_id
  OR NEW.bound_activation_seq IS NOT OLD.bound_activation_seq
  OR NEW.r2_etag IS NOT OLD.r2_etag
  OR NEW.encoded_bytes IS NOT OLD.encoded_bytes
  OR NEW.cipher_sha256 IS NOT OLD.cipher_sha256
  OR NEW.warm_cache_expires_at_ms IS NOT OLD.warm_cache_expires_at_ms
  OR NEW.created_at_ms IS NOT OLD.created_at_ms
BEGIN
    SELECT RAISE(ABORT, 'ingest_copy_deletions immutable columns cannot be modified');
END;

CREATE TRIGGER ingest_copy_deletions_fsm_guard
BEFORE UPDATE ON ingest_copy_deletions
WHEN OLD.state = 'deletion_verified'
  OR (OLD.deletion_protection = 1 AND NEW.deletion_protection != 1)
  OR (OLD.state = 'active' AND NEW.state NOT IN ('active', 'delete_requested'))
  OR (OLD.state = 'delete_requested' AND NEW.state NOT IN ('active', 'delete_requested', 'delete_committed'))
  OR (OLD.state = 'delete_committed' AND NEW.state != 'deletion_verified')
  OR (
      NEW.state = 'delete_requested'
      AND NEW.last_prerequisite_accepted_at_ms IS NOT NULL
      AND (
          NEW.last_prerequisite_accepted_at_ms < OLD.created_at_ms
          OR NEW.last_prerequisite_accepted_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER) + 60000
      )
  )
  OR (
      NEW.state = 'delete_committed'
      AND (
          NEW.last_prerequisite_accepted_at_ms IS NOT OLD.last_prerequisite_accepted_at_ms
          OR NEW.deletion_protection IS NOT OLD.deletion_protection
      )
  )
  OR (
      OLD.state = 'delete_committed'
      AND (
          NEW.deletion_protection IS NOT OLD.deletion_protection
          OR NEW.hold_epoch IS NOT OLD.hold_epoch
          OR NEW.policy_epoch IS NOT OLD.policy_epoch
          OR NEW.last_prerequisite_accepted_at_ms IS NOT OLD.last_prerequisite_accepted_at_ms
          OR NEW.pressure_evict_eligible IS NOT OLD.pressure_evict_eligible
          OR NEW.deciding_activation_seq IS NOT OLD.deciding_activation_seq
          OR NEW.deciding_policy_digest IS NOT OLD.deciding_policy_digest
          OR NEW.delete_branch IS NOT OLD.delete_branch
          OR NEW.delete_committed_at_ms IS NOT OLD.delete_committed_at_ms
          OR NEW.commit_request_id IS NOT OLD.commit_request_id
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'ingest_copy_deletions illegal state transition');
END;

CREATE TRIGGER ingest_copy_deletions_delete_committed_membership_guard
BEFORE UPDATE OF state ON ingest_copy_deletions
WHEN NEW.state = 'delete_committed'
  AND NOT EXISTS (
      SELECT 1 FROM archive_generation_members_v2 gm
       WHERE gm.dataset_id = NEW.dataset_id
         AND gm.generation_seq = NEW.generation_seq
         AND gm.copy_table = 'ingest_copy_deletions'
         AND gm.physical_key = NEW.physical_key
         AND gm.incarnation_id = NEW.incarnation_id
         AND gm.encoded_bytes = NEW.encoded_bytes
         AND gm.cipher_sha256 = NEW.cipher_sha256
  )
BEGIN
    SELECT RAISE(ABORT, 'ingest_copy_deletions delete_committed requires sealed archive_generation_members_v2 membership proof');
END;

CREATE TRIGGER ingest_copy_deletions_delete_committed_owner_epochs_clock
BEFORE UPDATE OF state ON ingest_copy_deletions
WHEN NEW.state = 'delete_committed'
  AND (
      OLD.state != 'delete_requested'
      OR OLD.deletion_protection != 0
      OR NEW.deletion_protection != 0
      OR NEW.hold_epoch IS NOT (SELECT hold_epoch FROM control_hold_state WHERE singleton = 1)
      OR NEW.policy_epoch IS NOT (SELECT policy_epoch FROM control_hold_state WHERE singleton = 1)
      OR NOT EXISTS (
          SELECT 1 FROM dataset_retention_owners o
           WHERE o.dataset_id = NEW.dataset_id
             AND o.retention_owner = 'v2_quorum_controller'
      )
      OR (
          CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER) < NEW.warm_cache_expires_at_ms
          AND (
              NEW.pressure_evict_eligible != 1
              OR (
                  COALESCE(
                      (SELECT SUM(sc2.encoded_bytes)
                         FROM staging_copies sc2
                        WHERE sc2.state IN ('active', 'delete_requested')
                          AND sc2.dataset_id = NEW.dataset_id),
                      0
                  )
                  + COALESCE(
                      (SELECT SUM(icd2.encoded_bytes)
                         FROM ingest_copy_deletions icd2
                        WHERE icd2.state IN ('active', 'delete_requested')
                          AND icd2.dataset_id = NEW.dataset_id),
                      0
                  )
              ) <= COALESCE(
                  (
                      SELECT COALESCE(
                          (SELECT CAST(json_extract(tc.tunables_json, '$.max_staging_bytes') AS INTEGER)
                             FROM dataset_tunable_configs tc
                            WHERE tc.dataset_id = dap.dataset_id
                              AND tc.activation_seq = dap.active_activation_seq
                              AND tc.allowed_envelope_digest_hex = dap.active_allowed_envelope_digest_hex),
                          CAST(json_extract(rev.payload_json, '$.policy.retention.max_staging_bytes') AS INTEGER)
                      )
                        FROM dataset_active_policies dap
                        JOIN policy_and_topology_revisions rev
                          ON rev.record_kind = 'effective_dataset_policy'
                         AND rev.content_digest_hex = dap.active_policy_content_digest_hex
                       WHERE dap.dataset_id = NEW.dataset_id
                  ),
                  9223372036854775807
              )
          )
      )
      OR NEW.deciding_activation_seq IS NOT (
          SELECT MAX(gov.activation_seq)
            FROM dataset_policy_activations gov
           WHERE gov.dataset_id = NEW.dataset_id
             AND (
                 gov.activation_seq = COALESCE(
                     (
                         SELECT MAX(ovr.activation_seq)
                           FROM dataset_policy_activations ovr
                           JOIN archive_generations_v2 g
                             ON g.dataset_id = NEW.dataset_id AND g.generation_seq = NEW.generation_seq
                          WHERE ovr.dataset_id = NEW.dataset_id
                            AND ovr.activation_seq > NEW.bound_activation_seq
                            AND ovr.retrospective_scope_json IS NOT NULL
                            AND ovr.approval_ref IS NOT NULL
                            AND EXISTS (
                                SELECT 1 FROM dataset_policy_approvals ap
                                 WHERE ap.approval_ref = ovr.approval_ref
                                   AND ap.dataset_id = ovr.dataset_id
                                   AND ap.retrospective_scope_digest_hex = ovr.retrospective_scope_digest_hex
                            )
                            AND (
                                json_extract(ovr.retrospective_scope_json, '$.min_generation_number') IS NULL
                                OR NEW.generation_seq BETWEEN CAST(json_extract(ovr.retrospective_scope_json, '$.min_generation_number') AS INTEGER)
                                                          AND CAST(json_extract(ovr.retrospective_scope_json, '$.max_generation_number') AS INTEGER)
                            )
                            AND (
                                json_extract(ovr.retrospective_scope_json, '$.explicit_generation_ids') IS NULL
                                OR json_array_length(ovr.retrospective_scope_json, '$.explicit_generation_ids') = 0
                                OR EXISTS (
                                    SELECT 1 FROM json_each(ovr.retrospective_scope_json, '$.explicit_generation_ids') eg
                                     WHERE eg.value = g.generation_id
                                )
                            )
                            AND (
                                json_extract(ovr.retrospective_scope_json, '$.max_copy_created_at_ms') IS NULL
                                OR NEW.created_at_ms <= CAST(json_extract(ovr.retrospective_scope_json, '$.max_copy_created_at_ms') AS INTEGER)
                            )
                     ),
                     NEW.bound_activation_seq
                 )
                 OR (
                     gov.activation_seq > COALESCE(
                         (
                             SELECT MAX(ovr.activation_seq)
                               FROM dataset_policy_activations ovr
                               JOIN archive_generations_v2 g
                                 ON g.dataset_id = NEW.dataset_id AND g.generation_seq = NEW.generation_seq
                              WHERE ovr.dataset_id = NEW.dataset_id
                                AND ovr.activation_seq > NEW.bound_activation_seq
                                AND ovr.retrospective_scope_json IS NOT NULL
                                AND ovr.approval_ref IS NOT NULL
                                AND EXISTS (
                                    SELECT 1 FROM dataset_policy_approvals ap
                                     WHERE ap.approval_ref = ovr.approval_ref
                                       AND ap.dataset_id = ovr.dataset_id
                                       AND ap.retrospective_scope_digest_hex = ovr.retrospective_scope_digest_hex
                                )
                                AND (
                                    json_extract(ovr.retrospective_scope_json, '$.min_generation_number') IS NULL
                                    OR NEW.generation_seq BETWEEN CAST(json_extract(ovr.retrospective_scope_json, '$.min_generation_number') AS INTEGER)
                                                              AND CAST(json_extract(ovr.retrospective_scope_json, '$.max_generation_number') AS INTEGER)
                                )
                                AND (
                                    json_extract(ovr.retrospective_scope_json, '$.explicit_generation_ids') IS NULL
                                    OR json_array_length(ovr.retrospective_scope_json, '$.explicit_generation_ids') = 0
                                    OR EXISTS (
                                        SELECT 1 FROM json_each(ovr.retrospective_scope_json, '$.explicit_generation_ids') eg
                                         WHERE eg.value = g.generation_id
                                    )
                                )
                                AND (
                                    json_extract(ovr.retrospective_scope_json, '$.max_copy_created_at_ms') IS NULL
                                    OR NEW.created_at_ms <= CAST(json_extract(ovr.retrospective_scope_json, '$.max_copy_created_at_ms') AS INTEGER)
                                )
                         ),
                         NEW.bound_activation_seq
                     )
                     AND gov.change_class = 'safety_tightening_existing_principals'
                 )
             )
      )
      OR NOT EXISTS (
          SELECT 1 FROM dataset_policy_activations da
           WHERE da.dataset_id = NEW.dataset_id
             AND da.activation_seq = NEW.deciding_activation_seq
             AND da.policy_content_digest_hex = NEW.deciding_policy_digest
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'ingest_copy_deletions delete_committed failed owner, live epoch, warm-cache, or canonical deciding policy check');
END;

CREATE TRIGGER ingest_copy_deletions_delete_committed_safety_delay_and_protection
BEFORE UPDATE OF state ON ingest_copy_deletions
WHEN NEW.state = 'delete_committed'
  AND EXISTS (
      SELECT 1
        FROM dataset_policy_activations gov
        JOIN policy_and_topology_revisions rev
          ON rev.record_kind = 'effective_dataset_policy'
         AND rev.content_digest_hex = gov.policy_content_digest_hex
       WHERE gov.dataset_id = NEW.dataset_id
         AND (
             gov.activation_seq = COALESCE(
                 (
                     SELECT MAX(ovr.activation_seq)
                       FROM dataset_policy_activations ovr
                       JOIN archive_generations_v2 g
                         ON g.dataset_id = NEW.dataset_id AND g.generation_seq = NEW.generation_seq
                      WHERE ovr.dataset_id = NEW.dataset_id
                        AND ovr.activation_seq > NEW.bound_activation_seq
                        AND ovr.retrospective_scope_json IS NOT NULL
                        AND ovr.approval_ref IS NOT NULL
                        AND EXISTS (
                            SELECT 1 FROM dataset_policy_approvals ap
                             WHERE ap.approval_ref = ovr.approval_ref
                               AND ap.dataset_id = ovr.dataset_id
                               AND ap.retrospective_scope_digest_hex = ovr.retrospective_scope_digest_hex
                        )
                        AND (
                            json_extract(ovr.retrospective_scope_json, '$.min_generation_number') IS NULL
                            OR NEW.generation_seq BETWEEN CAST(json_extract(ovr.retrospective_scope_json, '$.min_generation_number') AS INTEGER)
                                                      AND CAST(json_extract(ovr.retrospective_scope_json, '$.max_generation_number') AS INTEGER)
                        )
                        AND (
                            json_extract(ovr.retrospective_scope_json, '$.explicit_generation_ids') IS NULL
                            OR json_array_length(ovr.retrospective_scope_json, '$.explicit_generation_ids') = 0
                            OR EXISTS (
                                SELECT 1 FROM json_each(ovr.retrospective_scope_json, '$.explicit_generation_ids') eg
                                 WHERE eg.value = g.generation_id
                            )
                        )
                        AND (
                            json_extract(ovr.retrospective_scope_json, '$.max_copy_created_at_ms') IS NULL
                            OR NEW.created_at_ms <= CAST(json_extract(ovr.retrospective_scope_json, '$.max_copy_created_at_ms') AS INTEGER)
                        )
                 ),
                 NEW.bound_activation_seq
             )
             OR (
                 gov.activation_seq > COALESCE(
                     (
                         SELECT MAX(ovr.activation_seq)
                           FROM dataset_policy_activations ovr
                           JOIN archive_generations_v2 g
                             ON g.dataset_id = NEW.dataset_id AND g.generation_seq = NEW.generation_seq
                          WHERE ovr.dataset_id = NEW.dataset_id
                            AND ovr.activation_seq > NEW.bound_activation_seq
                            AND ovr.retrospective_scope_json IS NOT NULL
                            AND ovr.approval_ref IS NOT NULL
                            AND EXISTS (
                                SELECT 1 FROM dataset_policy_approvals ap
                                 WHERE ap.approval_ref = ovr.approval_ref
                                   AND ap.dataset_id = ovr.dataset_id
                                   AND ap.retrospective_scope_digest_hex = ovr.retrospective_scope_digest_hex
                            )
                            AND (
                                json_extract(ovr.retrospective_scope_json, '$.min_generation_number') IS NULL
                                OR NEW.generation_seq BETWEEN CAST(json_extract(ovr.retrospective_scope_json, '$.min_generation_number') AS INTEGER)
                                                          AND CAST(json_extract(ovr.retrospective_scope_json, '$.max_generation_number') AS INTEGER)
                            )
                            AND (
                                json_extract(ovr.retrospective_scope_json, '$.explicit_generation_ids') IS NULL
                                OR json_array_length(ovr.retrospective_scope_json, '$.explicit_generation_ids') = 0
                                OR EXISTS (
                                    SELECT 1 FROM json_each(ovr.retrospective_scope_json, '$.explicit_generation_ids') eg
                                     WHERE eg.value = g.generation_id
                                )
                            )
                            AND (
                                json_extract(ovr.retrospective_scope_json, '$.max_copy_created_at_ms') IS NULL
                                OR NEW.created_at_ms <= CAST(json_extract(ovr.retrospective_scope_json, '$.max_copy_created_at_ms') AS INTEGER)
                            )
                     ),
                     NEW.bound_activation_seq
                 )
                 AND gov.change_class = 'safety_tightening_existing_principals'
             )
         )
         AND (
             CAST(json_extract(rev.payload_json, '$.policy.retention.deletion_protection') AS INTEGER) != 0
             OR CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
                < NEW.last_prerequisite_accepted_at_ms
                  + CAST(json_extract(rev.payload_json, '$.policy.retention.safety_delay_ms') AS INTEGER)
         )
  )
BEGIN
    SELECT RAISE(ABORT, 'ingest_copy_deletions delete_committed blocked by governing policy deletion_protection or safety_delay_ms');
END;

CREATE TRIGGER ingest_copy_deletions_delete_committed_holds_and_refs
BEFORE UPDATE OF state ON ingest_copy_deletions
WHEN NEW.state = 'delete_committed'
  AND (
      EXISTS (
          SELECT 1 FROM retention_holds h
           WHERE h.released_at_ms IS NULL
             AND (
                 h.expires_at_ms IS NULL
                 OR h.expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
             )
             AND (
                 (h.scope_kind = 'global' AND h.scope_id = '*')
                 OR (h.scope_kind = 'dataset' AND h.scope_id = NEW.dataset_id)
                 OR (h.scope_kind = 'artifact' AND NEW.artifact_id IS NOT NULL AND h.scope_id = NEW.artifact_id)
                 OR (h.scope_kind = 'artifact_copy' AND NEW.artifact_copy_id IS NOT NULL AND h.scope_id = NEW.artifact_copy_id)
                 OR (h.scope_kind = 'task' AND (
                     (NEW.source_task_id IS NOT NULL AND h.scope_id = NEW.source_task_id)
                     OR EXISTS (
                         SELECT 1 FROM v2_copy_active_references r
                          WHERE r.copy_table = 'ingest_copy_deletions'
                            AND r.physical_key = NEW.physical_key
                            AND r.incarnation_id = NEW.incarnation_id
                            AND r.task_id = h.scope_id
                     )
                     OR (NEW.artifact_copy_id IS NOT NULL AND EXISTS (
                         SELECT 1 FROM artifact_copy_leases acl
                          WHERE acl.artifact_copy_id = NEW.artifact_copy_id
                            AND acl.task_id = h.scope_id
                     ))
                 ))
             )
      )
      OR EXISTS (
          SELECT 1 FROM v2_extended_holds eh
           WHERE eh.scope_kind = 'consumer_lease'
             AND eh.target_copy_table = 'ingest_copy_deletions'
             AND eh.target_physical_key = NEW.physical_key
             AND eh.target_incarnation_id = NEW.incarnation_id
             AND eh.released_at_ms IS NULL
             AND (
                 eh.expires_at_ms IS NULL
                 OR eh.expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
             )
      )
      OR EXISTS (
          SELECT 1 FROM v2_copy_active_references ref
           WHERE ref.copy_table = 'ingest_copy_deletions'
             AND ref.physical_key = NEW.physical_key
             AND ref.incarnation_id = NEW.incarnation_id
             AND ref.released_at_ms IS NULL
             AND ref.lease_expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
      )
      OR (
          NEW.artifact_copy_id IS NOT NULL
          AND EXISTS (
              SELECT 1 FROM artifact_copy_leases acl
               WHERE acl.artifact_copy_id = NEW.artifact_copy_id
                 AND acl.released_at_ms IS NULL
                 AND acl.lease_expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
          )
      )
      OR EXISTS (
          SELECT 1 FROM materialization_obligations mo
           WHERE mo.state IN ('pending', 'claimed')
             AND mo.reference_key = NEW.physical_key
      )
  )
BEGIN
    SELECT RAISE(ABORT, 'ingest_copy_deletions delete_committed blocked by active hold, consumer_lease, or active task/materialization reference');
END;

CREATE TRIGGER ingest_copy_deletions_delete_committed_branch_quorum
BEFORE UPDATE OF state ON ingest_copy_deletions
WHEN NEW.state = 'delete_committed'
  AND NEW.delete_branch = 'quorum_satisfied'
  AND EXISTS (
      SELECT 1
        FROM dataset_policy_activations gov
        JOIN policy_and_topology_revisions rev
          ON rev.record_kind = 'effective_dataset_policy'
         AND rev.content_digest_hex = gov.policy_content_digest_hex
       WHERE gov.dataset_id = NEW.dataset_id
         AND gov.activation_seq >= NEW.bound_activation_seq
         AND (
             gov.activation_seq = NEW.deciding_activation_seq
             OR (
                 gov.activation_seq <= NEW.deciding_activation_seq
                 AND (
                     gov.activation_seq = NEW.bound_activation_seq
                     OR gov.change_class = 'safety_tightening_existing_principals'
                     OR (
                         gov.retrospective_scope_json IS NOT NULL
                         AND gov.approval_ref IS NOT NULL
                         AND EXISTS (
                             SELECT 1 FROM dataset_policy_approvals ap
                              WHERE ap.approval_ref = gov.approval_ref
                                AND ap.dataset_id = gov.dataset_id
                                AND ap.retrospective_scope_digest_hex = gov.retrospective_scope_digest_hex
                         )
                         AND (
                             json_extract(gov.retrospective_scope_json, '$.min_generation_number') IS NULL
                             OR NEW.generation_seq BETWEEN CAST(json_extract(gov.retrospective_scope_json, '$.min_generation_number') AS INTEGER)
                                                       AND CAST(json_extract(gov.retrospective_scope_json, '$.max_generation_number') AS INTEGER)
                         )
                         AND (
                             json_extract(gov.retrospective_scope_json, '$.explicit_generation_ids') IS NULL
                             OR json_array_length(gov.retrospective_scope_json, '$.explicit_generation_ids') = 0
                             OR EXISTS (
                                 SELECT 1
                                   FROM archive_generations_v2 gg
                                   JOIN json_each(gov.retrospective_scope_json, '$.explicit_generation_ids') eg
                                     ON eg.value = gg.generation_id
                                  WHERE gg.dataset_id = NEW.dataset_id
                                    AND gg.generation_seq = NEW.generation_seq
                             )
                         )
                         AND (
                             json_extract(gov.retrospective_scope_json, '$.max_copy_created_at_ms') IS NULL
                             OR NEW.created_at_ms <= CAST(json_extract(gov.retrospective_scope_json, '$.max_copy_created_at_ms') AS INTEGER)
                         )
                     )
                 )
                 AND NOT EXISTS (
                     SELECT 1
                       FROM dataset_policy_activations ovr
                       JOIN archive_generations_v2 g
                         ON g.dataset_id = NEW.dataset_id AND g.generation_seq = NEW.generation_seq
                      WHERE ovr.dataset_id = NEW.dataset_id
                        AND ovr.activation_seq > gov.activation_seq
                        AND ovr.activation_seq <= NEW.deciding_activation_seq
                        AND ovr.retrospective_scope_json IS NOT NULL
                        AND ovr.approval_ref IS NOT NULL
                        AND EXISTS (
                            SELECT 1 FROM dataset_policy_approvals ap
                             WHERE ap.approval_ref = ovr.approval_ref
                               AND ap.dataset_id = ovr.dataset_id
                               AND ap.retrospective_scope_digest_hex = ovr.retrospective_scope_digest_hex
                        )
                        AND (
                            json_extract(ovr.retrospective_scope_json, '$.min_generation_number') IS NULL
                            OR NEW.generation_seq BETWEEN CAST(json_extract(ovr.retrospective_scope_json, '$.min_generation_number') AS INTEGER)
                                                      AND CAST(json_extract(ovr.retrospective_scope_json, '$.max_generation_number') AS INTEGER)
                        )
                        AND (
                            json_extract(ovr.retrospective_scope_json, '$.explicit_generation_ids') IS NULL
                            OR json_array_length(ovr.retrospective_scope_json, '$.explicit_generation_ids') = 0
                            OR EXISTS (
                                SELECT 1 FROM json_each(ovr.retrospective_scope_json, '$.explicit_generation_ids') eg
                                 WHERE eg.value = g.generation_id
                            )
                        )
                        AND (
                            json_extract(ovr.retrospective_scope_json, '$.max_copy_created_at_ms') IS NULL
                            OR NEW.created_at_ms <= CAST(json_extract(ovr.retrospective_scope_json, '$.max_copy_created_at_ms') AS INTEGER)
                        )
                 )
             )
         )
         AND (
             CAST(json_extract(rev.payload_json, '$.policy.backup.min_authoritative_replicas') AS INTEGER) < 1
             OR NOT EXISTS (
                 SELECT 1 FROM archive_generations_v2 tg
                  WHERE tg.dataset_id = NEW.dataset_id
                    AND tg.generation_seq = NEW.generation_seq
                    AND EXISTS (
                        SELECT 1
                          FROM v2_live_qualifying_replicas q
                         WHERE q.dataset_id = tg.dataset_id
                           AND q.generation_seq = tg.generation_seq
                           AND (
                               q.uses_managed_third_party_issuer = 0
                               OR CAST(json_extract(rev.payload_json, '$.policy.backup.allow_managed_third_party_issuer') AS INTEGER) = 1
                           )
                           AND EXISTS (
                               SELECT 1 FROM json_each(rev.payload_json, '$.approved_sink_principals') ap
                                WHERE json_extract(ap.value, '$.sink_id') = q.sink_id
                                  AND json_extract(ap.value, '$.account_id') = q.account_id
                                  AND json_extract(ap.value, '$.endpoint_generation') = q.endpoint_generation
                                  AND json_extract(ap.value, '$.physical_destination_key') = q.physical_destination_key
                           )
                        GROUP BY q.dataset_id, q.generation_seq
                        HAVING COUNT(DISTINCT q.physical_destination_key)
                               >= CAST(json_extract(rev.payload_json, '$.policy.backup.min_authoritative_replicas') AS INTEGER)
                           AND COUNT(DISTINCT q.failure_domain)
                               >= CAST(json_extract(rev.payload_json, '$.policy.backup.min_distinct_failure_domains') AS INTEGER)
                           AND COUNT(DISTINCT CASE WHEN q.is_non_deletable_or_local = 1 THEN q.failure_domain END)
                               >= CAST(json_extract(rev.payload_json, '$.policy.backup.min_non_deletable_or_local_domains') AS INTEGER)
                           AND COUNT(DISTINCT CASE
                                   WHEN EXISTS (
                                       SELECT 1 FROM json_each(rev.payload_json, '$.policy.backup.required_sinks') rs
                                        WHERE rs.value = q.sink_id
                                   ) THEN q.sink_id
                               END)
                               >= COALESCE(
                                   (SELECT COUNT(DISTINCT rs.value)
                                      FROM json_each(rev.payload_json, '$.policy.backup.required_sinks') rs),
                                   0
                               )
                           AND CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
                               >= MAX(NEW.last_prerequisite_accepted_at_ms, MAX(q.evidence_accepted_at_ms))
                                  + CAST(json_extract(rev.payload_json, '$.policy.retention.safety_delay_ms') AS INTEGER)
                    )
             )
         )
  )
BEGIN
    SELECT RAISE(ABORT, 'ingest_copy_deletions delete_committed failed Branch A QuorumSatisfied gate');
END;

CREATE TRIGGER ingest_copy_deletions_delete_committed_branch_discard
BEFORE UPDATE OF state ON ingest_copy_deletions
WHEN NEW.state = 'delete_committed'
  AND NEW.delete_branch = 'discard_authorized'
  AND EXISTS (
      SELECT 1
        FROM dataset_policy_activations gov
        JOIN policy_and_topology_revisions rev
          ON rev.record_kind = 'effective_dataset_policy'
         AND rev.content_digest_hex = gov.policy_content_digest_hex
       WHERE gov.dataset_id = NEW.dataset_id
         AND gov.activation_seq >= NEW.bound_activation_seq
         AND (
             gov.activation_seq = NEW.deciding_activation_seq
             OR (
                 gov.activation_seq <= NEW.deciding_activation_seq
                 AND (
                     gov.activation_seq = NEW.bound_activation_seq
                     OR gov.change_class = 'safety_tightening_existing_principals'
                     OR (
                         gov.retrospective_scope_json IS NOT NULL
                         AND gov.approval_ref IS NOT NULL
                         AND EXISTS (
                             SELECT 1 FROM dataset_policy_approvals ap
                              WHERE ap.approval_ref = gov.approval_ref
                                AND ap.dataset_id = gov.dataset_id
                                AND ap.retrospective_scope_digest_hex = gov.retrospective_scope_digest_hex
                         )
                         AND (
                             json_extract(gov.retrospective_scope_json, '$.min_generation_number') IS NULL
                             OR NEW.generation_seq BETWEEN CAST(json_extract(gov.retrospective_scope_json, '$.min_generation_number') AS INTEGER)
                                                       AND CAST(json_extract(gov.retrospective_scope_json, '$.max_generation_number') AS INTEGER)
                         )
                         AND (
                             json_extract(gov.retrospective_scope_json, '$.explicit_generation_ids') IS NULL
                             OR json_array_length(gov.retrospective_scope_json, '$.explicit_generation_ids') = 0
                             OR EXISTS (
                                 SELECT 1
                                   FROM archive_generations_v2 gg
                                   JOIN json_each(gov.retrospective_scope_json, '$.explicit_generation_ids') eg
                                     ON eg.value = gg.generation_id
                                  WHERE gg.dataset_id = NEW.dataset_id
                                    AND gg.generation_seq = NEW.generation_seq
                             )
                         )
                         AND (
                             json_extract(gov.retrospective_scope_json, '$.max_copy_created_at_ms') IS NULL
                             OR NEW.created_at_ms <= CAST(json_extract(gov.retrospective_scope_json, '$.max_copy_created_at_ms') AS INTEGER)
                         )
                     )
                 )
                 AND NOT EXISTS (
                     SELECT 1
                       FROM dataset_policy_activations ovr
                       JOIN archive_generations_v2 g
                         ON g.dataset_id = NEW.dataset_id AND g.generation_seq = NEW.generation_seq
                      WHERE ovr.dataset_id = NEW.dataset_id
                        AND ovr.activation_seq > gov.activation_seq
                        AND ovr.activation_seq <= NEW.deciding_activation_seq
                        AND ovr.retrospective_scope_json IS NOT NULL
                        AND ovr.approval_ref IS NOT NULL
                        AND EXISTS (
                            SELECT 1 FROM dataset_policy_approvals ap
                             WHERE ap.approval_ref = ovr.approval_ref
                               AND ap.dataset_id = ovr.dataset_id
                               AND ap.retrospective_scope_digest_hex = ovr.retrospective_scope_digest_hex
                        )
                        AND (
                            json_extract(ovr.retrospective_scope_json, '$.min_generation_number') IS NULL
                            OR NEW.generation_seq BETWEEN CAST(json_extract(ovr.retrospective_scope_json, '$.min_generation_number') AS INTEGER)
                                                      AND CAST(json_extract(ovr.retrospective_scope_json, '$.max_generation_number') AS INTEGER)
                        )
                        AND (
                            json_extract(ovr.retrospective_scope_json, '$.explicit_generation_ids') IS NULL
                            OR json_array_length(ovr.retrospective_scope_json, '$.explicit_generation_ids') = 0
                            OR EXISTS (
                                SELECT 1 FROM json_each(ovr.retrospective_scope_json, '$.explicit_generation_ids') eg
                                 WHERE eg.value = g.generation_id
                            )
                        )
                        AND (
                            json_extract(ovr.retrospective_scope_json, '$.max_copy_created_at_ms') IS NULL
                            OR NEW.created_at_ms <= CAST(json_extract(ovr.retrospective_scope_json, '$.max_copy_created_at_ms') AS INTEGER)
                        )
                 )
             )
         )
         AND (
             CAST(json_extract(rev.payload_json, '$.policy.backup.min_authoritative_replicas') AS INTEGER) != 0
             OR json_extract(rev.payload_json, '$.policy.replayability') = 'unreplayable_realtime'
             OR NOT EXISTS (
                 SELECT 1
                   FROM archive_generations_v2 g
                   JOIN discard_evidence_receipts der
                     ON der.dataset_id = g.dataset_id
                    AND der.generation_seq = g.generation_seq
                    AND der.state = 'accepted'
                  WHERE g.dataset_id = NEW.dataset_id
                    AND g.generation_seq = NEW.generation_seq
                    AND g.generation_kind = 'discard_only'
                    AND der.output_root_sha256 = g.logical_membership_root_sha256
                    AND CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
                        >= MAX(NEW.last_prerequisite_accepted_at_ms, der.accepted_at_ms)
                           + CAST(json_extract(rev.payload_json, '$.policy.retention.safety_delay_ms') AS INTEGER)
                    AND EXISTS (
                        SELECT 1 FROM archive_generation_members_v2 gm
                         WHERE gm.dataset_id = NEW.dataset_id
                           AND gm.generation_seq = NEW.generation_seq
                           AND gm.copy_table = 'ingest_copy_deletions'
                           AND gm.physical_key = NEW.physical_key
                           AND gm.incarnation_id = NEW.incarnation_id
                           AND gm.encoded_bytes = NEW.encoded_bytes
                           AND gm.cipher_sha256 = NEW.cipher_sha256
                           AND gm.recorded_at_ms <= der.accepted_at_ms
                    )
                    AND der.discard_mode = json_extract(rev.payload_json, '$.policy.replayability')
                    AND (
                        (
                            der.discard_mode = 'derived_recomputable'
                            AND (
                                json_extract(rev.payload_json, '$.policy.backup.discard_policy.recompute_spec_digest_hex') IS NULL
                                OR der.transform_config_digest_hex = json_extract(rev.payload_json, '$.policy.backup.discard_policy.recompute_spec_digest_hex')
                            )
                            AND EXISTS (
                                SELECT 1 FROM archive_generations_v2 pg
                                 WHERE pg.dataset_id = der.parent_dataset_id
                                   AND pg.generation_seq = der.parent_generation_seq
                                   AND pg.state = 'committed'
                                   AND pg.logical_membership_root_sha256 = der.parent_generation_root_sha256
                            )
                        )
                        OR (
                            der.discard_mode = 'replayable_upstream'
                            AND der.upstream_retention_horizon_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
                        )
                    )
                    AND (
                        json_extract(rev.payload_json, '$.policy.backup.discard_policy.mode') = 'staging_ttl_discard'
                        OR (
                            json_extract(rev.payload_json, '$.policy.backup.discard_policy.mode') = 'delivery_ack_then_discard'
                            AND NOT EXISTS (
                                SELECT 1 FROM json_each(rev.payload_json, '$.policy.backup.discard_policy.required_delivery_ack_sinks') req_s
                                 WHERE NOT EXISTS (
                                     SELECT 1 FROM json_each(der.delivery_ack_sinks_json) ack_s
                                      WHERE ack_s.value = req_s.value
                                 )
                            )
                        )
                        OR (
                            json_extract(rev.payload_json, '$.policy.backup.discard_policy.mode') = 'delivery_ack_or_ttl_discard'
                            AND (
                                CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER) >= NEW.warm_cache_expires_at_ms
                                OR NOT EXISTS (
                                    SELECT 1 FROM json_each(rev.payload_json, '$.policy.backup.discard_policy.required_delivery_ack_sinks') req_s
                                     WHERE NOT EXISTS (
                                         SELECT 1 FROM json_each(der.delivery_ack_sinks_json) ack_s
                                          WHERE ack_s.value = req_s.value
                                     )
                                )
                            )
                        )
                    )
             )
         )
  )
BEGIN
    SELECT RAISE(ABORT, 'ingest_copy_deletions delete_committed failed Branch B DiscardAuthorized gate');
END;
