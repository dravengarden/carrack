-- Additive Google-only Phase 1 authority. No shared V1 task_specs rebuild,
-- retention-owner/cutover changes, or legacy keyring writes.
CREATE TABLE v2_generation_object_plan (
    dataset_id TEXT NOT NULL CHECK (dataset_id = 'canary-v2-google-001'),
    generation_seq INTEGER NOT NULL,
    ordinal TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('data','recovery')),
    plaintext_sha256_hex TEXT NOT NULL CHECK (length(plaintext_sha256_hex)=64 AND plaintext_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    plaintext_bytes INTEGER NOT NULL CHECK (typeof(plaintext_bytes)='integer' AND plaintext_bytes>0),
    ciphertext_bytes INTEGER NOT NULL CHECK (typeof(ciphertext_bytes)='integer' AND ciphertext_bytes=plaintext_bytes+64+((plaintext_bytes+1048559)/1048560)*16 AND ciphertext_bytes<=1073741824),
    wire_version INTEGER NOT NULL CHECK (wire_version=4),
    frozen_manifest_sha256_hex TEXT NOT NULL CHECK (length(frozen_manifest_sha256_hex)=64 AND frozen_manifest_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    member_range_json TEXT CHECK (member_range_json IS NULL OR json_valid(member_range_json)),
    member_range_digest_hex TEXT CHECK (member_range_digest_hex IS NULL OR (length(member_range_digest_hex)=64 AND member_range_digest_hex NOT GLOB '*[^0-9a-f]*')),
    frame_manifest_digest_hex TEXT NOT NULL CHECK (length(frame_manifest_digest_hex)=64 AND frame_manifest_digest_hex NOT GLOB '*[^0-9a-f]*'),
    plan_binding_digest_hex TEXT NOT NULL CHECK (length(plan_binding_digest_hex)=64 AND plan_binding_digest_hex NOT GLOB '*[^0-9a-f]*'),
    plan_entry_json TEXT NOT NULL CHECK (json_valid(plan_entry_json)),
    CHECK ((role='data' AND substr(ordinal,1,1)='D' AND member_range_json IS NOT NULL AND member_range_digest_hex IS NOT NULL)
        OR (role='recovery' AND substr(ordinal,1,1)='R' AND member_range_json IS NULL AND member_range_digest_hex IS NULL)),
    PRIMARY KEY(dataset_id,generation_seq,ordinal),
    FOREIGN KEY(dataset_id,generation_seq) REFERENCES archive_generations_v2(dataset_id,generation_seq)
) WITHOUT ROWID;

CREATE TABLE v2_generation_signing_keys (
    dataset_id TEXT NOT NULL,
    generation_seq INTEGER NOT NULL,
    ed25519_verify_public_key_b64 TEXT NOT NULL,
    signer_key_id TEXT NOT NULL,
    signed_checkpoint_b64 TEXT NOT NULL,
    reserved_checkpoint_sha256 TEXT NOT NULL,
    physical_plan_root TEXT NOT NULL,
    frozen_plan_digest_hex TEXT NOT NULL,
    occupancy_ceiling_bytes INTEGER NOT NULL CHECK (typeof(occupancy_ceiling_bytes)='integer' AND occupancy_ceiling_bytes BETWEEN 1 AND 8589934592),
    frozen_at_ms INTEGER NOT NULL CHECK (frozen_at_ms>0),
    PRIMARY KEY(dataset_id,generation_seq),
    FOREIGN KEY(dataset_id,generation_seq) REFERENCES archive_generations_v2(dataset_id,generation_seq)
) WITHOUT ROWID;
CREATE TRIGGER v2_object_plan_before_freeze
BEFORE INSERT ON v2_generation_object_plan
WHEN NOT EXISTS (SELECT 1 FROM archive_generations_v2 g WHERE g.dataset_id=NEW.dataset_id AND g.generation_seq=NEW.generation_seq AND g.state='reserved')
 OR EXISTS (SELECT 1 FROM v2_generation_signing_keys k WHERE k.dataset_id=NEW.dataset_id AND k.generation_seq=NEW.generation_seq)
BEGIN SELECT RAISE(ABORT,'V2 object plan is frozen or generation is not reserved'); END;
CREATE TRIGGER v2_generation_signing_key_freeze_guard
BEFORE INSERT ON v2_generation_signing_keys
WHEN NOT EXISTS (SELECT 1 FROM archive_generations_v2 g WHERE g.dataset_id=NEW.dataset_id AND g.generation_seq=NEW.generation_seq AND g.state='reserved' AND g.reserved_checkpoint_sha256=NEW.reserved_checkpoint_sha256)
 OR NOT EXISTS (SELECT 1 FROM v2_generation_object_plan p WHERE p.dataset_id=NEW.dataset_id AND p.generation_seq=NEW.generation_seq AND p.ordinal='R0' AND p.role='recovery')
 OR NOT EXISTS (SELECT 1 FROM v2_generation_object_plan p WHERE p.dataset_id=NEW.dataset_id AND p.generation_seq=NEW.generation_seq AND p.ordinal='D0' AND p.role='data')
 OR (SELECT COUNT(*) FROM v2_generation_object_plan p WHERE p.dataset_id=NEW.dataset_id AND p.generation_seq=NEW.generation_seq)>24
 OR (SELECT SUM(plaintext_bytes) FROM v2_generation_object_plan p WHERE p.dataset_id=NEW.dataset_id AND p.generation_seq=NEW.generation_seq)>2147483648
 OR NOT EXISTS(SELECT 1 FROM v2_canary_generation_escrow_live e WHERE e.dataset_id=NEW.dataset_id AND e.generation_seq=NEW.generation_seq)
 OR NOT EXISTS(SELECT 1 FROM v2_canary_generation_policy_live p WHERE p.dataset_id=NEW.dataset_id AND p.generation_seq=NEW.generation_seq)
BEGIN SELECT RAISE(ABORT,'V2 freeze requires reserved generation and complete plan'); END;

-- B5: independent immutable spec; existing task and placement rows supply
-- generic lease mechanics. No DDL on tasks, task_specs, or V1 dependents.
CREATE TABLE v2_stage_task_specs (
    task_id TEXT PRIMARY KEY REFERENCES tasks(task_id),
    dataset_id TEXT NOT NULL,
    generation_seq INTEGER NOT NULL,
    executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    executor_generation INTEGER NOT NULL CHECK (executor_generation>0),
    deadline_ms INTEGER NOT NULL,
    spec_kind TEXT NOT NULL CHECK (spec_kind='v2.stage'),
    spec_schema INTEGER NOT NULL CHECK (spec_schema=1),
    spec_json TEXT NOT NULL CHECK (json_valid(spec_json) AND json_type(spec_json,'$.ordinals')='array' AND json_array_length(spec_json,'$.ordinals') BETWEEN 1 AND 24 AND json_type(spec_json,'$.plan_bindings')='array'),
    spec_sha256_hex TEXT NOT NULL CHECK (length(spec_sha256_hex)=64 AND spec_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    created_at_ms INTEGER NOT NULL CHECK (deadline_ms>created_at_ms),
    FOREIGN KEY(dataset_id,generation_seq) REFERENCES v2_generation_signing_keys(dataset_id,generation_seq)
) WITHOUT ROWID;
CREATE TRIGGER v2_stage_task_spec_binding
BEFORE INSERT ON v2_stage_task_specs
WHEN NOT EXISTS (
    SELECT 1 FROM tasks t JOIN placement_plans p ON p.task_id=t.task_id
    WHERE t.task_id=NEW.task_id AND t.task_kind='v2.stage' AND t.task_schema=1
      AND t.dataset=NEW.dataset_id AND t.state='pending'
      AND t.selected_executor_id=NEW.executor_id AND t.selected_executor_generation=NEW.executor_generation
      AND t.deadline_ms=NEW.deadline_ms AND t.frozen_plan_digest_hex=NEW.spec_sha256_hex
      AND t.placement_plan_digest_hex=NEW.spec_sha256_hex AND p.input_digest_hex=NEW.spec_sha256_hex
      AND p.selected_executor_id=NEW.executor_id AND p.selected_executor_generation=NEW.executor_generation
      AND p.expires_at_ms=NEW.deadline_ms AND p.decision='selected'
      AND p.allowance_requirement='none' AND p.allowance_reservation_id IS NULL
      AND EXISTS(SELECT 1 FROM executors e WHERE e.executor_id=NEW.executor_id AND e.generation=NEW.executor_generation AND e.status='ready')
      AND EXISTS(SELECT 1 FROM archive_generations_v2 g WHERE g.dataset_id=NEW.dataset_id AND g.generation_seq=NEW.generation_seq AND g.state='reserved')
)
 OR json_extract(NEW.spec_json,'$.dataset_id') IS NOT NEW.dataset_id
 OR json_extract(NEW.spec_json,'$.generation_seq') IS NOT NEW.generation_seq
 OR json_array_length(NEW.spec_json,'$.ordinals')!=json_array_length(NEW.spec_json,'$.plan_bindings')
 OR (SELECT COUNT(DISTINCT value) FROM json_each(NEW.spec_json,'$.ordinals'))!=json_array_length(NEW.spec_json,'$.ordinals')
 OR EXISTS (SELECT 1 FROM json_each(NEW.spec_json,'$.plan_bindings') b WHERE NOT EXISTS (
      SELECT 1 FROM v2_generation_object_plan o
      WHERE o.dataset_id=NEW.dataset_id AND o.generation_seq=NEW.generation_seq
        AND o.ordinal=json_extract(b.value,'$.ordinal') AND o.plan_binding_digest_hex=json_extract(b.value,'$.plan_binding_digest_hex')
        AND o.ordinal=json_extract(NEW.spec_json,'$.ordinals['||b.key||']')
 ))
BEGIN SELECT RAISE(ABORT,'V2 staging task specification must equal frozen plan and placement'); END;

CREATE TRIGGER v2_stage_task_lease_binding BEFORE UPDATE ON tasks
WHEN NEW.task_kind='v2.stage' AND NEW.state IN ('leased','running')
 AND NOT EXISTS (
   SELECT 1 FROM v2_stage_task_specs spec
   JOIN archive_generations_v2 g ON g.dataset_id=spec.dataset_id AND g.generation_seq=spec.generation_seq
   WHERE spec.task_id=NEW.task_id AND spec.dataset_id=NEW.dataset
     AND spec.executor_id=NEW.selected_executor_id AND spec.executor_generation=NEW.selected_executor_generation
     AND spec.spec_sha256_hex=NEW.frozen_plan_digest_hex AND spec.deadline_ms=NEW.deadline_ms
     AND g.state='reserved' AND NEW.lease_expires_at_ms<=spec.deadline_ms
 )
BEGIN SELECT RAISE(ABORT,'V2 lease requires immutable staging task specification'); END;

-- A staging task can report only this typed staging result. Its reported
-- ETag is a bare R2 identity, not authority to publish. The exact result is
-- accepted while the task has a live lease, and the task is terminal only
-- when independent staging publication matches every ordered receipt.
CREATE TRIGGER v2_stage_result_exact_binding BEFORE INSERT ON task_attempt_results
WHEN (NEW.report_schema='carrack-v2-stage-result/v1') !=
     EXISTS(SELECT 1 FROM tasks t WHERE t.task_id=NEW.task_id AND t.task_kind='v2.stage')
BEGIN SELECT RAISE(ABORT,'V2 stage result lacks exact frozen uploaded attempts'); END;
CREATE TRIGGER v2_stage_result_exact_spec BEFORE INSERT ON task_attempt_results
WHEN NEW.report_schema='carrack-v2-stage-result/v1' AND NOT EXISTS(
   SELECT 1 FROM tasks t JOIN v2_stage_task_specs s USING(task_id)
   WHERE ((t.task_id=NEW.task_id AND t.dataset=s.dataset_id)
      AND (t.frozen_plan_digest_hex=s.spec_sha256_hex AND t.attempt_count=NEW.attempt))
     AND ((s.executor_id=NEW.executor_id AND s.executor_generation=NEW.executor_generation)
      AND (json_type(NEW.report_json,'$.receipts')='array' AND json_type(NEW.report_json,'$.v1_regression') IN ('true','false')))
     AND (json_array_length(NEW.report_json,'$.receipts')<=json_array_length(s.spec_json,'$.ordinals')
      AND (NEW.outcome='failed' OR (json_extract(NEW.report_json,'$.v1_regression')=0
         AND json_array_length(NEW.report_json,'$.receipts')=json_array_length(s.spec_json,'$.ordinals'))))
)
BEGIN SELECT RAISE(ABORT,'V2 stage result lacks exact frozen uploaded attempts'); END;
CREATE TRIGGER v2_stage_result_exact_receipts BEFORE INSERT ON task_attempt_results
WHEN NEW.report_schema='carrack-v2-stage-result/v1'
 AND EXISTS(SELECT 1 FROM json_each(NEW.report_json,'$.receipts') j WHERE NOT EXISTS(
     SELECT 1 FROM v2_stage_task_specs s JOIN v2_write_attempts a USING(task_id)
     JOIN v2_generation_object_plan p ON p.dataset_id=a.dataset_id AND p.generation_seq=a.generation_seq AND p.ordinal=a.logical_object_id
     WHERE ((s.task_id=NEW.task_id AND a.attempt_id=json_extract(j.value,'$.attempt_id'))
       AND (a.attempt_kind='client_staging_upload' AND a.state IN ('live_uploaded','published')))
       AND ((a.dataset_id=s.dataset_id AND a.generation_seq=s.generation_seq)
       AND (a.logical_object_id=json_extract(j.value,'$.ordinal')
       AND a.logical_object_id=json_extract(s.spec_json,'$.ordinals['||j.key||']')))
       AND (((a.bucket='carrack-v2-staging-apac-tokyo' AND a.bucket=json_extract(j.value,'$.bucket'))
       AND (a.physical_key=json_extract(j.value,'$.key') AND length(json_extract(j.value,'$.etag')) BETWEEN 32 AND 64))
       AND ((json_extract(j.value,'$.etag') NOT GLOB '*[^0-9a-fA-F-]*' AND p.plaintext_bytes=json_extract(j.value,'$.pack_bytes'))
       AND (p.plaintext_sha256_hex=json_extract(j.value,'$.pack_sha256') AND p.frame_manifest_digest_hex=json_extract(j.value,'$.frame_manifest_digest_hex'))))
       AND (a.plan_binding_digest_hex=p.plan_binding_digest_hex AND (a.state='live_uploaded' OR EXISTS(
           SELECT 1 FROM v2_published_r2_identities i WHERE i.attempt_id=a.attempt_id AND i.r2_etag=json_extract(j.value,'$.etag'))))
 ))
BEGIN SELECT RAISE(ABORT,'V2 stage result lacks exact frozen uploaded attempts'); END;

CREATE VIEW v2_stage_tasks_finalizable AS
SELECT t.task_id FROM tasks t
 JOIN v2_stage_task_specs s USING(task_id)
 JOIN task_attempt_results result ON result.task_id=t.task_id AND result.attempt=t.attempt_count
WHERE t.task_kind='v2.stage' AND t.state='output_uploaded'
 AND result.outcome='succeeded' AND result.report_schema='carrack-v2-stage-result/v1'
 AND json_array_length(result.report_json,'$.receipts')=json_array_length(s.spec_json,'$.ordinals')
 AND NOT EXISTS(SELECT 1 FROM json_each(result.report_json,'$.receipts') j WHERE NOT EXISTS(
    SELECT 1 FROM v2_write_attempts a JOIN v2_published_r2_identities i USING(attempt_id)
     JOIN v2_publication_winners w ON w.winning_attempt_id=a.attempt_id
    WHERE a.attempt_id=json_extract(j.value,'$.attempt_id') AND a.task_id=t.task_id
      AND a.attempt_kind='client_staging_upload' AND a.state='published' AND w.winner_scope_id='staging'
      AND a.dataset_id=s.dataset_id AND a.generation_seq=s.generation_seq
      AND a.logical_object_id=json_extract(j.value,'$.ordinal')
      AND i.physical_key=json_extract(j.value,'$.key') AND i.r2_etag=json_extract(j.value,'$.etag')
      AND i.encoded_bytes=json_extract(j.value,'$.pack_bytes') AND i.sha256_hex=json_extract(j.value,'$.pack_sha256')
 ));
CREATE TRIGGER v2_stage_finalize_on_result AFTER UPDATE OF state ON tasks
WHEN NEW.task_kind='v2.stage' AND NEW.state='output_uploaded'
BEGIN
 UPDATE tasks SET state='committed',updated_at_ms=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
 WHERE task_id=NEW.task_id AND task_id IN (SELECT task_id FROM v2_stage_tasks_finalizable);
END;
CREATE TRIGGER v2_stage_finalize_on_publication AFTER INSERT ON v2_published_r2_identities
WHEN EXISTS(SELECT 1 FROM v2_write_attempts a WHERE a.attempt_id=NEW.attempt_id AND a.dataset_id='canary-v2-google-001' AND a.attempt_kind='client_staging_upload')
BEGIN
 UPDATE tasks SET state='committed',updated_at_ms=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
 WHERE task_id=(SELECT task_id FROM v2_write_attempts WHERE attempt_id=NEW.attempt_id)
 AND task_id IN (SELECT task_id FROM v2_stage_tasks_finalizable);
END;

CREATE TABLE v2_seal_publication_evidence (
    attempt_id TEXT PRIMARY KEY REFERENCES v2_write_attempts(attempt_id),
    dataset_id TEXT NOT NULL, generation_seq INTEGER NOT NULL, ordinal TEXT NOT NULL,
    staging_attempt_id TEXT NOT NULL REFERENCES v2_write_attempts(attempt_id),
    key_id TEXT NOT NULL,
    frame_manifest_digest_hex TEXT NOT NULL,
    plaintext_sha256_hex TEXT NOT NULL, plaintext_bytes INTEGER NOT NULL,
    wire_version INTEGER NOT NULL,
    cipher_sha256_hex TEXT NOT NULL, encoded_bytes INTEGER NOT NULL,
    seal_receipt_sha256_hex TEXT NOT NULL,
    sealed_at_ms INTEGER NOT NULL,
    FOREIGN KEY(dataset_id,generation_seq,ordinal) REFERENCES v2_generation_object_plan(dataset_id,generation_seq,ordinal)
) WITHOUT ROWID;
CREATE INDEX v2_seal_evidence_object_idx ON v2_seal_publication_evidence(dataset_id,generation_seq,ordinal);
CREATE INDEX v2_seal_evidence_stage_idx ON v2_seal_publication_evidence(staging_attempt_id);
CREATE TRIGGER v2_seal_evidence_binding
BEFORE INSERT ON v2_seal_publication_evidence
WHEN NOT EXISTS (
    SELECT 1 FROM v2_write_attempts a JOIN v2_publication_winners w ON w.winning_attempt_id=a.attempt_id
    JOIN v2_generation_object_plan p ON p.dataset_id=a.dataset_id AND p.generation_seq=a.generation_seq AND p.ordinal=a.logical_object_id
    JOIN archive_generations_v2 g ON g.dataset_id=p.dataset_id AND g.generation_seq=p.generation_seq
    JOIN v2_publication_winners sw ON sw.winning_attempt_id=NEW.staging_attempt_id
    JOIN v2_write_attempts sa ON sa.attempt_id=sw.winning_attempt_id
    WHERE a.attempt_id=NEW.attempt_id AND a.attempt_kind='crypto_seal_encrypt' AND a.state='published'
      AND a.dataset_id=NEW.dataset_id AND a.generation_seq=NEW.generation_seq AND a.logical_object_id=NEW.ordinal
      AND a.plan_binding_digest_hex=p.plan_binding_digest_hex AND p.wire_version=NEW.wire_version
      AND p.plaintext_sha256_hex=NEW.plaintext_sha256_hex AND p.plaintext_bytes=NEW.plaintext_bytes
      AND p.frame_manifest_digest_hex=NEW.frame_manifest_digest_hex AND p.ciphertext_bytes=NEW.encoded_bytes
      AND w.encoded_bytes=NEW.encoded_bytes AND w.cipher_sha256_hex=NEW.cipher_sha256_hex
      AND NEW.key_id IN (SELECT value FROM json_each(g.key_ids_json))
      AND sa.attempt_kind='client_staging_upload' AND sa.state='published'
      AND sa.dataset_id=p.dataset_id AND sa.generation_seq=p.generation_seq AND sa.logical_object_id=p.ordinal
      AND sw.encoded_bytes=p.plaintext_bytes AND sw.cipher_sha256_hex=p.plaintext_sha256_hex
)
BEGIN SELECT RAISE(ABORT,'V2 seal publication evidence must match plan and staging winner'); END;

CREATE TABLE v2_sink_publication_evidence (
    attempt_id TEXT PRIMARY KEY REFERENCES v2_write_attempts(attempt_id),
    dataset_id TEXT NOT NULL, generation_seq INTEGER NOT NULL, ordinal TEXT NOT NULL,
    seal_attempt_id TEXT NOT NULL REFERENCES v2_seal_publication_evidence(attempt_id),
    sink_id TEXT NOT NULL, account_id TEXT NOT NULL, endpoint_generation TEXT NOT NULL,
    grant_revision INTEGER NOT NULL CHECK (grant_revision>0),
    provider_file_id TEXT NOT NULL, head_revision_id TEXT NOT NULL,
    remote_parent_id TEXT NOT NULL, remote_object_name TEXT NOT NULL,
    encoded_bytes INTEGER NOT NULL, cipher_sha256_hex TEXT NOT NULL,
    verification_mode TEXT NOT NULL CHECK (verification_mode IN ('lookup_envelope','full_readback')),
    verified_at_ms INTEGER NOT NULL CHECK (verified_at_ms>0),
    sink_receipt_sha256_hex TEXT NOT NULL,
    verifier_pubkey_hex TEXT NOT NULL,
    UNIQUE(dataset_id,generation_seq,ordinal,sink_id,endpoint_generation),
    FOREIGN KEY(dataset_id,generation_seq,ordinal) REFERENCES v2_generation_object_plan(dataset_id,generation_seq,ordinal)
) WITHOUT ROWID;
CREATE INDEX v2_sink_evidence_seal_idx ON v2_sink_publication_evidence(seal_attempt_id);
CREATE TRIGGER v2_sink_evidence_binding
BEFORE INSERT ON v2_sink_publication_evidence
WHEN NOT EXISTS (
    SELECT 1 FROM v2_write_attempts a JOIN v2_publication_winners w ON w.winning_attempt_id=a.attempt_id
    JOIN v2_seal_publication_evidence se ON se.attempt_id=NEW.seal_attempt_id
    JOIN v2_archive_sink_inventory s ON s.sink_id=NEW.sink_id
    WHERE a.attempt_id=NEW.attempt_id AND a.attempt_kind='sink_copy_verify' AND a.state='published'
      AND a.dataset_id=NEW.dataset_id AND a.generation_seq=NEW.generation_seq AND a.logical_object_id=NEW.ordinal
      AND a.winner_scope_id=NEW.sink_id AND a.bucket=NEW.sink_id
      AND se.dataset_id=a.dataset_id AND se.generation_seq=a.generation_seq AND se.ordinal=a.logical_object_id
      AND w.encoded_bytes=NEW.encoded_bytes AND w.cipher_sha256_hex=NEW.cipher_sha256_hex
      AND se.encoded_bytes=NEW.encoded_bytes AND se.cipher_sha256_hex=NEW.cipher_sha256_hex
      AND w.remote_file_id=NEW.provider_file_id AND w.remote_revision_id=NEW.head_revision_id
      AND w.physical_key=NEW.remote_object_name AND s.account_id=NEW.account_id AND s.endpoint_generation=NEW.endpoint_generation
      AND json_extract(s.tags_json,'$.cf_root_folder_id')=NEW.remote_parent_id
      AND s.transport_class='cloud_api' AND json_extract(s.tags_json,'$.cf_verifier_pubkey_hex')=NEW.verifier_pubkey_hex
)
BEGIN SELECT RAISE(ABORT,'V2 sink evidence must match seal, published winner, and sink pin'); END;

-- Track the exact signed source binding before releasing a canary write grant;
-- the legacy grant ledger stores its digest but not the source attempt ID.
CREATE TABLE v2_canary_grant_sources (
    attempt_id TEXT PRIMARY KEY REFERENCES v2_write_attempts(attempt_id),
    source_attempt_id TEXT NOT NULL REFERENCES v2_write_attempts(attempt_id),
    attempt_grant_digest_hex TEXT NOT NULL,
    expected_plaintext_sha256_hex TEXT,
    expected_frame_manifest_digest_hex TEXT,
    expected_pack_wire_version INTEGER,
    source_etag TEXT NOT NULL,
    issued_at_ms INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TRIGGER v2_canary_grant_source_binding
BEFORE INSERT ON v2_canary_grant_sources
WHEN NOT EXISTS (
    SELECT 1 FROM v2_attempt_grants g JOIN v2_write_attempts a ON a.attempt_id=g.attempt_id
    JOIN v2_write_attempts src ON src.attempt_id=NEW.source_attempt_id
    JOIN v2_publication_winners w ON w.winning_attempt_id=src.attempt_id
    JOIN v2_published_r2_identities i ON i.attempt_id=src.attempt_id
    JOIN v2_generation_object_plan p ON p.dataset_id=a.dataset_id AND p.generation_seq=a.generation_seq AND p.ordinal=a.logical_object_id
    WHERE g.attempt_id=NEW.attempt_id AND g.attempt_grant_digest_hex=NEW.attempt_grant_digest_hex
      AND a.dataset_id='canary-v2-google-001' AND src.dataset_id=a.dataset_id AND src.generation_seq=a.generation_seq AND src.logical_object_id=a.logical_object_id
      AND i.r2_etag=NEW.source_etag AND src.plan_binding_digest_hex=p.plan_binding_digest_hex
      AND NOT EXISTS (SELECT 1 FROM v2_temp_copy_retirements r WHERE r.attempt_id=src.attempt_id
        AND (r.state IN ('retire_committed','delete_started','absent_confirmed')
          OR EXISTS(SELECT 1 FROM v2_temp_retirement_fence_log l WHERE l.attempt_id=r.attempt_id AND l.event_kind='delete_start')))
      AND src.state='published' AND ((a.attempt_kind='crypto_seal_encrypt' AND src.attempt_kind='client_staging_upload' AND NEW.expected_pack_wire_version=4
      AND NEW.expected_plaintext_sha256_hex=p.plaintext_sha256_hex AND NEW.expected_frame_manifest_digest_hex=p.frame_manifest_digest_hex)
      OR (a.attempt_kind='sink_copy_verify' AND src.attempt_kind='crypto_seal_encrypt' AND NEW.expected_pack_wire_version IS NULL))
)
BEGIN SELECT RAISE(ABORT,'V2 grant source must be the exact plan winner'); END;

CREATE TABLE v2_generation_commit_attestations (
    dataset_id TEXT NOT NULL, generation_seq INTEGER NOT NULL,
    replica_manifest_b64 TEXT NOT NULL, replica_root_sha256 TEXT NOT NULL,
    commit_attestation_b64 TEXT NOT NULL, commit_attestation_sha256 TEXT NOT NULL,
    commit_attestation_sig_b64 TEXT NOT NULL, signer_key_id TEXT NOT NULL,
    counted_replica_set_digest TEXT NOT NULL,
    proof_id TEXT NOT NULL UNIQUE REFERENCES replica_proofs_v2(proof_id),
    committed_at_ms INTEGER NOT NULL,
    PRIMARY KEY(dataset_id,generation_seq),
    FOREIGN KEY(dataset_id,generation_seq) REFERENCES v2_generation_signing_keys(dataset_id,generation_seq)
) WITHOUT ROWID;
CREATE TRIGGER v2_generation_commit_complete_plan
BEFORE INSERT ON v2_generation_commit_attestations
WHEN NOT EXISTS (SELECT 1 FROM archive_generations_v2 g JOIN replica_proofs_v2 p ON p.dataset_id=g.dataset_id AND p.generation_seq=g.generation_seq
    JOIN v2_generation_signing_keys k ON k.dataset_id=g.dataset_id AND k.generation_seq=g.generation_seq
    JOIN v2_sink_publication_evidence e ON e.dataset_id=g.dataset_id AND e.generation_seq=g.generation_seq AND e.ordinal='R0'
    JOIN v2_seal_publication_evidence se ON se.attempt_id=e.seal_attempt_id
    WHERE g.dataset_id=NEW.dataset_id AND g.generation_seq=NEW.generation_seq AND g.state='reserved'
      AND p.proof_id=NEW.proof_id AND p.replica_root_sha256=NEW.replica_root_sha256
      AND k.signer_key_id=NEW.signer_key_id AND k.reserved_checkpoint_sha256=p.reserved_checkpoint_sha256
      AND p.sink_id=e.sink_id AND p.account_id=e.account_id AND p.endpoint_generation=e.endpoint_generation
      AND p.provider_file_id=e.provider_file_id AND p.provider_version=e.head_revision_id
      AND p.encoded_bytes=e.encoded_bytes AND p.cipher_sha256=e.cipher_sha256_hex AND p.key_id=se.key_id
      AND ABS(p.verified_at_ms-NEW.committed_at_ms)<=60000)
 OR NOT EXISTS(SELECT 1 FROM v2_canary_generation_live_sink e WHERE e.dataset_id=NEW.dataset_id AND e.generation_seq=NEW.generation_seq)
 OR NOT EXISTS(SELECT 1 FROM v2_canary_generation_escrow_live e WHERE e.dataset_id=NEW.dataset_id AND e.generation_seq=NEW.generation_seq)
 OR NOT EXISTS(SELECT 1 FROM v2_canary_generation_policy_live p WHERE p.dataset_id=NEW.dataset_id AND p.generation_seq=NEW.generation_seq)
 OR EXISTS (SELECT 1 FROM v2_generation_object_plan o WHERE o.dataset_id=NEW.dataset_id AND o.generation_seq=NEW.generation_seq AND NOT EXISTS (
      SELECT 1 FROM v2_sink_publication_evidence e WHERE e.dataset_id=o.dataset_id AND e.generation_seq=o.generation_seq AND e.ordinal=o.ordinal AND e.sink_id='gdrive-canary' AND e.verified_at_ms<=NEW.committed_at_ms))
BEGIN SELECT RAISE(ABORT,'V2 commit lacks complete verified plan or exact proof'); END;
CREATE TRIGGER v2_canary_generation_requires_commit_attestation
BEFORE UPDATE OF state ON archive_generations_v2
WHEN NEW.dataset_id='canary-v2-google-001' AND NEW.state='committed'
 AND NOT EXISTS (SELECT 1 FROM v2_generation_commit_attestations a WHERE a.dataset_id=NEW.dataset_id AND a.generation_seq=NEW.generation_seq
      AND a.commit_attestation_sha256=NEW.commit_attestation_sha256 AND a.commit_attestation_sig_b64=NEW.commit_attestation_sig_b64
      AND a.signer_key_id=NEW.commit_attestation_signer_key_id AND a.committed_at_ms=NEW.committed_at_ms)
BEGIN SELECT RAISE(ABORT,'V2 canary commit requires exact committed plan attestation'); END;

CREATE TABLE v2_keyring_audits (
    audit_id TEXT PRIMARY KEY, archive_id TEXT NOT NULL CHECK (archive_id='canary-v2-google-001'),
    anchor_seq INTEGER NOT NULL CHECK (anchor_seq>0), anchor_sha256_hex TEXT NOT NULL,
    key_ids_json TEXT NOT NULL CHECK (json_valid(key_ids_json) AND json_type(key_ids_json)='array'),
    anchor_key_id_set_digest_hex TEXT NOT NULL, control_key_id_set_digest_hex TEXT NOT NULL,
    export_sha256_hex TEXT NOT NULL CHECK(length(export_sha256_hex)=64 AND export_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    key_backup_receipt_id TEXT REFERENCES recovery_verification_receipts(receipt_id),
    issuer_pubkey_hex TEXT NOT NULL, crypto_drift_json TEXT NOT NULL CHECK (json_valid(crypto_drift_json)),
    status TEXT NOT NULL CHECK (status IN ('clean','failed')),
    observed_at_ms INTEGER NOT NULL CHECK (observed_at_ms>0),
    recorded_at_ms INTEGER NOT NULL CHECK (recorded_at_ms>0), actor TEXT NOT NULL, audit_reason TEXT NOT NULL
) WITHOUT ROWID;
CREATE INDEX v2_keyring_audits_latest_idx ON v2_keyring_audits(archive_id,recorded_at_ms DESC,audit_id DESC);

CREATE TRIGGER v2_keyring_audit_monotonic BEFORE INSERT ON v2_keyring_audits
WHEN NEW.status='clean' AND (
  EXISTS (SELECT 1 FROM v2_keyring_audits WHERE archive_id=NEW.archive_id AND (recorded_at_ms>=NEW.recorded_at_ms OR (status='clean' AND observed_at_ms>=NEW.observed_at_ms)))
  OR EXISTS (SELECT 1 FROM v2_keyring_audits WHERE archive_id=NEW.archive_id AND status='clean'
     AND (anchor_seq>NEW.anchor_seq OR (anchor_seq=NEW.anchor_seq AND anchor_sha256_hex!=NEW.anchor_sha256_hex)))
  OR NOT EXISTS(SELECT 1 FROM recovery_verification_receipts r WHERE r.receipt_id=NEW.key_backup_receipt_id
     AND r.receipt_kind='key_backup_verified_receipt' AND r.archive_id=NEW.archive_id
     AND r.export_bundle_sha256=NEW.export_sha256_hex AND r.key_id_set_digest_hex=NEW.anchor_key_id_set_digest_hex
     AND r.key_ids_json=NEW.key_ids_json AND r.offline_copy_count>=2
     AND EXISTS(SELECT 1 FROM json_each(r.offline_failure_domains_json) WHERE lower(value)='falcon')
     AND EXISTS(SELECT 1 FROM json_each(r.offline_failure_domains_json) WHERE lower(value)='macbook-air')
     AND NOT EXISTS(SELECT 1 FROM crypto_attested_archive_keys k WHERE k.archive_id=NEW.archive_id AND k.created_at_ms>r.verified_at_ms))
  OR NEW.anchor_key_id_set_digest_hex!=NEW.control_key_id_set_digest_hex
  OR NEW.observed_at_ms>NEW.recorded_at_ms+15000
  OR NOT EXISTS (SELECT 1 FROM crypto_keyring_cutover_state WHERE singleton=1 AND mode='crypto_attested_only' AND attestation_issuer_pubkey_hex=NEW.issuer_pubkey_hex)
  OR EXISTS (SELECT 1 FROM crypto_attested_archive_keys WHERE archive_id=NEW.archive_id AND
     (issuer_pubkey_hex!=NEW.issuer_pubkey_hex OR key_id NOT IN (SELECT value FROM json_each(NEW.key_ids_json))))
  OR EXISTS (SELECT 1 FROM json_each(NEW.key_ids_json) id WHERE NOT EXISTS (SELECT 1 FROM crypto_attested_archive_keys k WHERE k.archive_id=NEW.archive_id AND k.key_id=id.value))
)
BEGIN SELECT RAISE(ABORT,'V2 clean audit does not match latest trusted key set'); END;

CREATE TABLE v2_admission_holds (
    hold_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('budget','keyring_audit','sink_health','scrub_failure','v1_regression','retirement_fence')),
    scope TEXT NOT NULL CHECK (scope IN ('global','dataset')),
    dataset_id TEXT CHECK (dataset_id IS NULL OR dataset_id='canary-v2-google-001'),
    reason TEXT NOT NULL, opened_at_ms INTEGER NOT NULL CHECK (opened_at_ms>0), opened_by TEXT NOT NULL,
    cleared_at_ms INTEGER, cleared_by TEXT, clear_reason TEXT,
    CHECK ((scope='global' AND dataset_id IS NULL) OR (scope='dataset' AND dataset_id IS NOT NULL)),
    CHECK ((cleared_at_ms IS NULL AND cleared_by IS NULL AND clear_reason IS NULL) OR (cleared_at_ms>=opened_at_ms AND cleared_by IS NOT NULL AND clear_reason IS NOT NULL))
) WITHOUT ROWID;
CREATE UNIQUE INDEX v2_admission_holds_active_idx ON v2_admission_holds(kind,scope,COALESCE(dataset_id,'')) WHERE cleared_at_ms IS NULL;
CREATE TRIGGER v2_admission_hold_clear_only BEFORE UPDATE ON v2_admission_holds
WHEN NEW.hold_id IS NOT OLD.hold_id OR NEW.kind IS NOT OLD.kind OR NEW.scope IS NOT OLD.scope OR NEW.dataset_id IS NOT OLD.dataset_id
 OR NEW.reason IS NOT OLD.reason OR NEW.opened_at_ms IS NOT OLD.opened_at_ms OR NEW.opened_by IS NOT OLD.opened_by
 OR OLD.cleared_at_ms IS NOT NULL OR NEW.cleared_at_ms IS NULL
BEGIN SELECT RAISE(ABORT,'V2 hold may only be cleared once'); END;
CREATE TRIGGER v2_admission_hold_epoch_open AFTER INSERT ON v2_admission_holds
BEGIN UPDATE control_hold_state SET hold_epoch=hold_epoch+1,updated_at_ms=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER) WHERE singleton=1; END;
CREATE TRIGGER v2_admission_hold_epoch_clear AFTER UPDATE ON v2_admission_holds
BEGIN UPDATE control_hold_state SET hold_epoch=hold_epoch+1,updated_at_ms=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER) WHERE singleton=1; END;

-- A recurring failure has its own durable identity, even while a hold is open.
CREATE TABLE v2_admission_hold_observations (
    observation_id TEXT PRIMARY KEY, hold_id TEXT NOT NULL REFERENCES v2_admission_holds(hold_id),
    observed_at_ms INTEGER NOT NULL, actor TEXT NOT NULL, reason TEXT NOT NULL
) WITHOUT ROWID;
CREATE INDEX v2_hold_observations_latest_idx ON v2_admission_hold_observations(hold_id,observed_at_ms DESC);
CREATE TRIGGER v2_hold_observation_epoch AFTER INSERT ON v2_admission_hold_observations
BEGIN UPDATE control_hold_state SET hold_epoch=hold_epoch+1,updated_at_ms=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER) WHERE singleton=1; END;

-- A validated, lease-bound staging failure reporting a V1 regression must
-- persist a hold even if Hawk cannot write its local evidence journal.
-- This runs in the same transaction as result acceptance and is not a
-- callback on any V1 result path. An accepted result is inserted only once.
CREATE TRIGGER v2_stage_regression_accepted_attempt BEFORE INSERT ON task_attempt_results
WHEN NEW.report_schema='carrack-v2-stage-result/v1' AND NEW.outcome='failed'
 AND json_type(NEW.report_json,'$.v1_regression')='true'
 AND NOT EXISTS(SELECT 1 FROM task_attempts a JOIN tasks t USING(task_id)
   WHERE a.task_id=NEW.task_id AND a.attempt=NEW.attempt AND a.executor_id=NEW.executor_id
     AND a.executor_generation=NEW.executor_generation AND a.finished_at_ms=NEW.reported_at_ms
     AND a.outcome='failed' AND a.lease_token_hash_hex=t.lease_token_hash_hex
     AND t.state IN ('leased','running') AND t.task_kind='v2.stage')
BEGIN SELECT RAISE(ABORT,'V2 regression hold requires an accepted lease-bound staging result'); END;
CREATE TRIGGER v2_stage_regression_hold AFTER INSERT ON task_attempt_results
WHEN NEW.report_schema='carrack-v2-stage-result/v1' AND NEW.outcome='failed'
 AND json_type(NEW.report_json,'$.v1_regression')='true'
 AND EXISTS(SELECT 1 FROM v2_stage_task_specs s WHERE s.task_id=NEW.task_id AND s.dataset_id='canary-v2-google-001')
BEGIN
 INSERT INTO v2_admission_holds(hold_id,kind,scope,dataset_id,reason,opened_at_ms,opened_by)
 SELECT 'hold_v2_stage_regression:'||NEW.task_id||':'||NEW.attempt,'v1_regression','dataset','canary-v2-google-001',
   'Accepted staging result reported a V1 regression',CAST(round(unixepoch('now','subsec')*1000) AS INTEGER),'control-v2-stage-result'
 WHERE NOT EXISTS(SELECT 1 FROM v2_admission_holds WHERE kind='v1_regression' AND scope='dataset' AND dataset_id='canary-v2-google-001' AND cleared_at_ms IS NULL);
 INSERT INTO control_alerts(alert_id,alert_kind,severity,resource_kind,resource_id,dedupe_key,state,detail_json,first_observed_at_ms,last_observed_at_ms)
 SELECT 'alert_'||hold_id,'cf_data_plane.v1_regression','critical','v2_phase1',dataset_id,hold_id,'open',
   json_object('hold_id',hold_id,'scope',scope,'reason',reason),opened_at_ms,opened_at_ms
 FROM v2_admission_holds WHERE hold_id='hold_v2_stage_regression:'||NEW.task_id||':'||NEW.attempt
 ON CONFLICT(dedupe_key) DO NOTHING;
 INSERT INTO v2_admission_hold_observations(observation_id,hold_id,observed_at_ms,actor,reason)
 SELECT 'stage-regression:'||NEW.task_id||':'||NEW.attempt,hold_id,
   CAST(round(unixepoch('now','subsec')*1000) AS INTEGER),NEW.executor_id,
   'Accepted staging result reported a V1 regression'
 FROM v2_admission_holds WHERE kind='v1_regression' AND scope='dataset' AND dataset_id='canary-v2-google-001' AND cleared_at_ms IS NULL;
 INSERT INTO audit_events(audit_event_id,actor,action,resource_kind,resource_id,detail_json,created_at_ms)
 VALUES('audit_v2_stage_regression:'||NEW.task_id||':'||NEW.attempt,NEW.executor_id,
   'v2_stage_v1_regression','task',NEW.task_id,
   json_object('attempt',NEW.attempt,'report_sha256_hex',NEW.report_sha256_hex),
   CAST(round(unixepoch('now','subsec')*1000) AS INTEGER));
END;
CREATE TABLE v2_generation_escrow_bindings (
    dataset_id TEXT NOT NULL, generation_seq INTEGER NOT NULL,
    audit_id TEXT NOT NULL REFERENCES v2_keyring_audits(audit_id),
    key_backup_receipt_id TEXT NOT NULL REFERENCES recovery_verification_receipts(receipt_id),
    export_sha256_hex TEXT NOT NULL,
    PRIMARY KEY(dataset_id,generation_seq),
    FOREIGN KEY(dataset_id,generation_seq) REFERENCES archive_generations_v2(dataset_id,generation_seq)
) WITHOUT ROWID;
CREATE TRIGGER v2_generation_escrow_exact BEFORE INSERT ON v2_generation_escrow_bindings
WHEN NOT EXISTS(SELECT 1 FROM archive_generations_v2 g JOIN v2_keyring_audits a ON a.archive_id=g.archive_id
   WHERE g.dataset_id='canary-v2-google-001' AND g.dataset_id=NEW.dataset_id AND g.generation_seq=NEW.generation_seq
   AND g.state='reserved' AND a.audit_id=NEW.audit_id AND a.status='clean'
   AND a.audit_id=(SELECT audit_id FROM v2_keyring_audits ORDER BY recorded_at_ms DESC,audit_id DESC LIMIT 1)
   AND a.key_backup_receipt_id=NEW.key_backup_receipt_id AND a.export_sha256_hex=NEW.export_sha256_hex
   AND a.key_ids_json=g.key_ids_json AND a.control_key_id_set_digest_hex=g.key_id_set_digest_hex)
BEGIN SELECT RAISE(ABORT,'V2 generation escrow must bind exact accepted audit and receipt'); END;
CREATE TABLE v2_spend_ledger (
    entry_id TEXT PRIMARY KEY, dataset_id TEXT,
    generation_seq INTEGER, operation_id TEXT NOT NULL,
    utc_day TEXT NOT NULL CHECK (length(utc_day)=10),
    entry_kind TEXT NOT NULL CHECK (entry_kind IN ('generation_estimate','operation_estimate','daily_actual')),
    meters_json TEXT NOT NULL CHECK (json_valid(meters_json)),
    shared_meters_json TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(shared_meters_json)),
    admission_ledger_count INTEGER CHECK (admission_ledger_count IS NULL OR admission_ledger_count>=0),
    projected_exposure_nano_usd INTEGER,
    tariff_id TEXT NOT NULL,
    cost_nano_usd INTEGER NOT NULL CHECK (typeof(cost_nano_usd)='integer' AND cost_nano_usd>=0),
    observed_at_ms INTEGER NOT NULL CHECK (observed_at_ms>0),
    sample_sha256_hex TEXT, baseline_sha256_hex TEXT,
    CHECK ((admission_ledger_count IS NULL AND projected_exposure_nano_usd IS NULL)
        OR (admission_ledger_count IS NOT NULL AND projected_exposure_nano_usd>=0)) ,
    CHECK (dataset_id IS NULL OR dataset_id='canary-v2-google-001'),
    CHECK (entry_kind!='generation_estimate' OR (dataset_id IS NOT NULL AND generation_seq IS NOT NULL)),
    CHECK (entry_kind!='daily_actual' OR (sample_sha256_hex IS NOT NULL AND baseline_sha256_hex IS NOT NULL))
) WITHOUT ROWID;
CREATE INDEX v2_spend_ledger_day_idx ON v2_spend_ledger(utc_day,entry_kind,observed_at_ms DESC);
CREATE INDEX v2_spend_ledger_generation_idx ON v2_spend_ledger(dataset_id,generation_seq,entry_kind);
CREATE UNIQUE INDEX v2_spend_generation_once_idx ON v2_spend_ledger(dataset_id,generation_seq) WHERE entry_kind='generation_estimate';
CREATE UNIQUE INDEX v2_spend_actual_sample_idx ON v2_spend_ledger(utc_day,sample_sha256_hex) WHERE entry_kind='daily_actual';


-- Actuals cover dedicated V2 resources only. Pricing belongs to the
-- checked integer tariff in cf_v2_rollout_budget.rs.
-- Unknown actual meters fall back to estimates; shared Control/D1 estimates
-- are never replaced by undifferentiated account observations.
CREATE VIEW v2_spend_daily AS
WITH days AS (SELECT DISTINCT utc_day FROM v2_spend_ledger WHERE entry_kind IN ('operation_estimate','daily_actual')),
 estimates AS (
    SELECT utc_day, SUM(cost_nano_usd) AS estimate,
      json_object(
      'r2_class_a_ops',COALESCE(SUM(json_extract(meters_json,'$.r2_class_a_ops')),0),
      'r2_class_b_ops',COALESCE(SUM(json_extract(meters_json,'$.r2_class_b_ops')),0),
      'r2_standard_daily_peak_byte_days',COALESCE(SUM(json_extract(meters_json,'$.r2_standard_daily_peak_byte_days')),0),
      'worker_cpu_ms',COALESCE(SUM(json_extract(meters_json,'$.worker_cpu_ms')),0),
      'worker_requests',COALESCE(SUM(json_extract(meters_json,'$.worker_requests')),0),
      'do_requests',COALESCE(SUM(json_extract(meters_json,'$.do_requests')),0),
      'do_duration_gb_ms',COALESCE(SUM(json_extract(meters_json,'$.do_duration_gb_ms')),0),
      'd1_rows_read',COALESCE(SUM(json_extract(meters_json,'$.d1_rows_read')),0),
      'd1_rows_written',COALESCE(SUM(json_extract(meters_json,'$.d1_rows_written')),0),
      'd1_storage_byte_months',COALESCE(SUM(json_extract(meters_json,'$.d1_storage_byte_months')),0),
      'do_rows_read',COALESCE(SUM(json_extract(meters_json,'$.do_rows_read')),0),
      'do_rows_written',COALESCE(SUM(json_extract(meters_json,'$.do_rows_written')),0),
      'do_storage_byte_months',COALESCE(SUM(json_extract(meters_json,'$.do_storage_byte_months')),0),
      'log_ingested_bytes',COALESCE(SUM(json_extract(meters_json,'$.log_ingested_bytes')),0),
      'log_retained_byte_days',COALESCE(SUM(json_extract(meters_json,'$.log_retained_byte_days')),0),
      'queue_ops',COALESCE(SUM(json_extract(meters_json,'$.queue_ops')),0),
      'r2_egress_bytes',COALESCE(SUM(json_extract(meters_json,'$.r2_egress_bytes')),0)) AS em,
      json_object(
      'r2_class_a_ops',COALESCE(SUM(json_extract(shared_meters_json,'$.r2_class_a_ops')),0),
      'r2_class_b_ops',COALESCE(SUM(json_extract(shared_meters_json,'$.r2_class_b_ops')),0),
      'r2_standard_daily_peak_byte_days',COALESCE(SUM(json_extract(shared_meters_json,'$.r2_standard_daily_peak_byte_days')),0),
      'worker_cpu_ms',COALESCE(SUM(json_extract(shared_meters_json,'$.worker_cpu_ms')),0),
      'worker_requests',COALESCE(SUM(json_extract(shared_meters_json,'$.worker_requests')),0),
      'do_requests',COALESCE(SUM(json_extract(shared_meters_json,'$.do_requests')),0),
      'do_duration_gb_ms',COALESCE(SUM(json_extract(shared_meters_json,'$.do_duration_gb_ms')),0),
      'd1_rows_read',COALESCE(SUM(json_extract(shared_meters_json,'$.d1_rows_read')),0),
      'd1_rows_written',COALESCE(SUM(json_extract(shared_meters_json,'$.d1_rows_written')),0),
      'd1_storage_byte_months',COALESCE(SUM(json_extract(shared_meters_json,'$.d1_storage_byte_months')),0),
      'do_rows_read',COALESCE(SUM(json_extract(shared_meters_json,'$.do_rows_read')),0),
      'do_rows_written',COALESCE(SUM(json_extract(shared_meters_json,'$.do_rows_written')),0),
      'do_storage_byte_months',COALESCE(SUM(json_extract(shared_meters_json,'$.do_storage_byte_months')),0),
      'log_ingested_bytes',COALESCE(SUM(json_extract(shared_meters_json,'$.log_ingested_bytes')),0),
      'log_retained_byte_days',COALESCE(SUM(json_extract(shared_meters_json,'$.log_retained_byte_days')),0),
      'queue_ops',COALESCE(SUM(json_extract(shared_meters_json,'$.queue_ops')),0),
      'r2_egress_bytes',COALESCE(SUM(json_extract(shared_meters_json,'$.r2_egress_bytes')),0)) AS sh
    FROM v2_spend_ledger WHERE entry_kind='operation_estimate' GROUP BY utc_day
 ),
 actual_totals AS (SELECT utc_day,json_object(
      'r2_class_a_ops',MAX(json_extract(meters_json,'$.r2_class_a_ops')),
      'r2_class_b_ops',MAX(json_extract(meters_json,'$.r2_class_b_ops')),
      'r2_standard_daily_peak_byte_days',MAX(json_extract(meters_json,'$.r2_standard_daily_peak_byte_days')),
      'worker_cpu_ms',MAX(json_extract(meters_json,'$.worker_cpu_ms')),
      'worker_requests',MAX(json_extract(meters_json,'$.worker_requests')),
      'do_requests',MAX(json_extract(meters_json,'$.do_requests')),
      'do_duration_gb_ms',MAX(json_extract(meters_json,'$.do_duration_gb_ms')),
      'd1_rows_read',MAX(json_extract(meters_json,'$.d1_rows_read')),
      'd1_rows_written',MAX(json_extract(meters_json,'$.d1_rows_written')),
      'd1_storage_byte_months',MAX(json_extract(meters_json,'$.d1_storage_byte_months')),
      'do_rows_read',MAX(json_extract(meters_json,'$.do_rows_read')),
      'do_rows_written',MAX(json_extract(meters_json,'$.do_rows_written')),
      'do_storage_byte_months',MAX(json_extract(meters_json,'$.do_storage_byte_months')),
      'log_ingested_bytes',MAX(json_extract(meters_json,'$.log_ingested_bytes')),
      'log_retained_byte_days',MAX(json_extract(meters_json,'$.log_retained_byte_days')),
      'queue_ops',MAX(json_extract(meters_json,'$.queue_ops')),
      'r2_egress_bytes',MAX(json_extract(meters_json,'$.r2_egress_bytes'))) AS meters FROM v2_spend_ledger WHERE entry_kind='daily_actual' GROUP BY utc_day),
 observations AS (
    SELECT d.utc_day, COALESCE(e.estimate,0) AS estimate, COALESCE(e.em,'{}') AS em,
      COALESCE(e.sh,'{}') AS sh, COALESCE(at.meters,'{}') AS a,
      a.sample_sha256_hex, a.baseline_sha256_hex
    FROM days d LEFT JOIN estimates e USING(utc_day) LEFT JOIN actual_totals at USING(utc_day)
    LEFT JOIN v2_spend_ledger a ON a.entry_id=(SELECT entry_id FROM v2_spend_ledger
      WHERE entry_kind='daily_actual' AND utc_day=d.utc_day ORDER BY observed_at_ms DESC,entry_id DESC LIMIT 1)
 ),
 effective AS (
    SELECT utc_day, estimate, em AS estimated_meters, sh AS shared_estimated_meters, a AS observed_meters,
      sample_sha256_hex,baseline_sha256_hex,
      json_object(
      'r2_class_a_ops', COALESCE(json_extract(sh,'$.r2_class_a_ops'),0)+COALESCE(json_extract(a,'$.r2_class_a_ops'),COALESCE(json_extract(em,'$.r2_class_a_ops'),0)-COALESCE(json_extract(sh,'$.r2_class_a_ops'),0)),
      'r2_class_b_ops', COALESCE(json_extract(sh,'$.r2_class_b_ops'),0)+COALESCE(json_extract(a,'$.r2_class_b_ops'),COALESCE(json_extract(em,'$.r2_class_b_ops'),0)-COALESCE(json_extract(sh,'$.r2_class_b_ops'),0)),
      'r2_standard_daily_peak_byte_days', COALESCE(json_extract(sh,'$.r2_standard_daily_peak_byte_days'),0)+COALESCE(json_extract(a,'$.r2_standard_daily_peak_byte_days'),COALESCE(json_extract(em,'$.r2_standard_daily_peak_byte_days'),0)-COALESCE(json_extract(sh,'$.r2_standard_daily_peak_byte_days'),0)),
      'worker_cpu_ms', COALESCE(json_extract(sh,'$.worker_cpu_ms'),0)+COALESCE(json_extract(a,'$.worker_cpu_ms'),COALESCE(json_extract(em,'$.worker_cpu_ms'),0)-COALESCE(json_extract(sh,'$.worker_cpu_ms'),0)),
      'worker_requests', COALESCE(json_extract(sh,'$.worker_requests'),0)+COALESCE(json_extract(a,'$.worker_requests'),COALESCE(json_extract(em,'$.worker_requests'),0)-COALESCE(json_extract(sh,'$.worker_requests'),0)),
      'do_requests', COALESCE(json_extract(sh,'$.do_requests'),0)+COALESCE(json_extract(a,'$.do_requests'),COALESCE(json_extract(em,'$.do_requests'),0)-COALESCE(json_extract(sh,'$.do_requests'),0)),
      'do_duration_gb_ms', COALESCE(json_extract(sh,'$.do_duration_gb_ms'),0)+COALESCE(json_extract(a,'$.do_duration_gb_ms'),COALESCE(json_extract(em,'$.do_duration_gb_ms'),0)-COALESCE(json_extract(sh,'$.do_duration_gb_ms'),0)),
      'd1_rows_read', COALESCE(json_extract(sh,'$.d1_rows_read'),0)+COALESCE(json_extract(a,'$.d1_rows_read'),COALESCE(json_extract(em,'$.d1_rows_read'),0)-COALESCE(json_extract(sh,'$.d1_rows_read'),0)),
      'd1_rows_written', COALESCE(json_extract(sh,'$.d1_rows_written'),0)+COALESCE(json_extract(a,'$.d1_rows_written'),COALESCE(json_extract(em,'$.d1_rows_written'),0)-COALESCE(json_extract(sh,'$.d1_rows_written'),0)),
      'd1_storage_byte_months', COALESCE(json_extract(sh,'$.d1_storage_byte_months'),0)+COALESCE(json_extract(a,'$.d1_storage_byte_months'),COALESCE(json_extract(em,'$.d1_storage_byte_months'),0)-COALESCE(json_extract(sh,'$.d1_storage_byte_months'),0)),
      'do_rows_read', COALESCE(json_extract(sh,'$.do_rows_read'),0)+COALESCE(json_extract(a,'$.do_rows_read'),COALESCE(json_extract(em,'$.do_rows_read'),0)-COALESCE(json_extract(sh,'$.do_rows_read'),0)),
      'do_rows_written', COALESCE(json_extract(sh,'$.do_rows_written'),0)+COALESCE(json_extract(a,'$.do_rows_written'),COALESCE(json_extract(em,'$.do_rows_written'),0)-COALESCE(json_extract(sh,'$.do_rows_written'),0)),
      'do_storage_byte_months', COALESCE(json_extract(sh,'$.do_storage_byte_months'),0)+COALESCE(json_extract(a,'$.do_storage_byte_months'),COALESCE(json_extract(em,'$.do_storage_byte_months'),0)-COALESCE(json_extract(sh,'$.do_storage_byte_months'),0)),
      'log_ingested_bytes', COALESCE(json_extract(sh,'$.log_ingested_bytes'),0)+COALESCE(json_extract(a,'$.log_ingested_bytes'),COALESCE(json_extract(em,'$.log_ingested_bytes'),0)-COALESCE(json_extract(sh,'$.log_ingested_bytes'),0)),
      'log_retained_byte_days', COALESCE(json_extract(sh,'$.log_retained_byte_days'),0)+COALESCE(json_extract(a,'$.log_retained_byte_days'),COALESCE(json_extract(em,'$.log_retained_byte_days'),0)-COALESCE(json_extract(sh,'$.log_retained_byte_days'),0)),
      'queue_ops', COALESCE(json_extract(sh,'$.queue_ops'),0)+COALESCE(json_extract(a,'$.queue_ops'),COALESCE(json_extract(em,'$.queue_ops'),0)-COALESCE(json_extract(sh,'$.queue_ops'),0)),
      'r2_egress_bytes', COALESCE(json_extract(sh,'$.r2_egress_bytes'),0)+COALESCE(json_extract(a,'$.r2_egress_bytes'),COALESCE(json_extract(em,'$.r2_egress_bytes'),0)-COALESCE(json_extract(sh,'$.r2_egress_bytes'),0))) AS actual_meters FROM observations
 )
 SELECT * FROM effective;

CREATE VIEW v2_spend_outstanding AS
 SELECT g.dataset_id,g.generation_seq,
        CASE WHEN g.cost_nano_usd>COALESCE(o.cost,0) THEN g.cost_nano_usd-COALESCE(o.cost,0) ELSE 0 END AS amount
 FROM v2_spend_ledger g LEFT JOIN
   (SELECT dataset_id,generation_seq,SUM(cost_nano_usd) AS cost FROM v2_spend_ledger WHERE entry_kind='operation_estimate' GROUP BY dataset_id,generation_seq) o
   ON o.dataset_id=g.dataset_id AND o.generation_seq=g.generation_seq
 WHERE g.entry_kind='generation_estimate';

CREATE TABLE v2_occupancy (
    attempt_id TEXT PRIMARY KEY REFERENCES v2_write_attempts(attempt_id),
    dataset_id TEXT NOT NULL, generation_seq INTEGER NOT NULL, ordinal TEXT NOT NULL,
    bucket TEXT NOT NULL CHECK (bucket IN ('carrack-v2-staging-apac-tokyo','carrack-v2-ciphertext-apac-tokyo')),
    physical_key TEXT NOT NULL, incarnation_id TEXT NOT NULL,
    reserved_bytes INTEGER NOT NULL CHECK (typeof(reserved_bytes)='integer' AND reserved_bytes>0),
    reserved_at_ms INTEGER NOT NULL, released_at_ms INTEGER, absence_evidence_sha256_hex TEXT,
    CHECK ((released_at_ms IS NULL AND absence_evidence_sha256_hex IS NULL) OR (released_at_ms>=reserved_at_ms AND length(absence_evidence_sha256_hex)=64)),
    FOREIGN KEY(dataset_id,generation_seq,ordinal) REFERENCES v2_generation_object_plan(dataset_id,generation_seq,ordinal)
) WITHOUT ROWID;
CREATE INDEX v2_occupancy_active_idx ON v2_occupancy(dataset_id,generation_seq,attempt_id) WHERE released_at_ms IS NULL;
CREATE TRIGGER v2_occupancy_capacity BEFORE INSERT ON v2_occupancy
WHEN NEW.released_at_ms IS NOT NULL OR NOT EXISTS (
    SELECT 1 FROM v2_write_attempts a JOIN v2_generation_object_plan p ON p.dataset_id=a.dataset_id AND p.generation_seq=a.generation_seq AND p.ordinal=a.logical_object_id
    WHERE a.attempt_id=NEW.attempt_id AND a.dataset_id=NEW.dataset_id AND a.generation_seq=NEW.generation_seq AND a.logical_object_id=NEW.ordinal
      AND a.bucket=NEW.bucket AND a.physical_key=NEW.physical_key AND a.incarnation_id=NEW.incarnation_id
      AND ((a.attempt_kind='client_staging_upload' AND NEW.reserved_bytes=p.plaintext_bytes) OR (a.attempt_kind='crypto_seal_encrypt' AND NEW.reserved_bytes=p.ciphertext_bytes)))
 OR NEW.reserved_bytes+(SELECT COALESCE(SUM(reserved_bytes),0) FROM v2_occupancy WHERE released_at_ms IS NULL)>8589934592
 OR NEW.reserved_bytes+(SELECT COALESCE(SUM(reserved_bytes),0) FROM v2_occupancy WHERE dataset_id=NEW.dataset_id AND generation_seq=NEW.generation_seq AND released_at_ms IS NULL)>
   (SELECT occupancy_ceiling_bytes FROM v2_generation_signing_keys WHERE dataset_id=NEW.dataset_id AND generation_seq=NEW.generation_seq)
BEGIN SELECT RAISE(ABORT,'V2 occupancy capacity or exact plan identity exceeded'); END;
CREATE TRIGGER v2_occupancy_release_only BEFORE UPDATE ON v2_occupancy
WHEN NEW.attempt_id IS NOT OLD.attempt_id OR NEW.dataset_id IS NOT OLD.dataset_id OR NEW.generation_seq IS NOT OLD.generation_seq OR NEW.ordinal IS NOT OLD.ordinal
 OR NEW.bucket IS NOT OLD.bucket OR NEW.physical_key IS NOT OLD.physical_key OR NEW.incarnation_id IS NOT OLD.incarnation_id OR NEW.reserved_bytes IS NOT OLD.reserved_bytes
 OR NEW.reserved_at_ms IS NOT OLD.reserved_at_ms OR OLD.released_at_ms IS NOT NULL OR NEW.released_at_ms IS NULL
BEGIN SELECT RAISE(ABORT,'V2 occupancy reservation is immutable except confirmed release'); END;

CREATE TABLE v2_staging_presign_checks (
    operation_id TEXT PRIMARY KEY, attempt_id TEXT NOT NULL REFERENCES v2_write_attempts(attempt_id),
    executor_id TEXT NOT NULL, executor_generation INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TRIGGER v2_staging_presign_live_guard BEFORE INSERT ON v2_staging_presign_checks
WHEN (NEW.operation_id='stage-multipart:'||NEW.attempt_id AND EXISTS (SELECT 1 FROM v2_spend_ledger WHERE operation_id='stage-single:'||NEW.attempt_id))
 OR (NEW.operation_id='stage-single:'||NEW.attempt_id AND EXISTS (SELECT 1 FROM v2_spend_ledger WHERE operation_id='stage-multipart:'||NEW.attempt_id))
 OR NOT EXISTS (
    SELECT 1 FROM v2_write_attempts a JOIN tasks t USING(task_id) JOIN v2_stage_task_specs spec USING(task_id)
    JOIN archive_generations_v2 g ON g.dataset_id=a.dataset_id AND g.generation_seq=a.generation_seq
    WHERE a.attempt_id=NEW.attempt_id AND a.dataset_id='canary-v2-google-001' AND a.state='live_uploading' AND g.state='reserved'
      AND t.selected_executor_id=NEW.executor_id AND t.selected_executor_generation=NEW.executor_generation
      AND t.state IN ('leased','running') AND t.frozen_plan_digest_hex=spec.spec_sha256_hex
      AND a.upload_deadline_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
      AND t.lease_expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
      AND t.deadline_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
      AND EXISTS (SELECT 1 FROM v2_spend_ledger WHERE operation_id=NEW.operation_id AND admission_ledger_count IS NOT NULL)
      AND EXISTS (SELECT 1 FROM v2_phase1_admission_open))
BEGIN SELECT RAISE(ABORT,'V2 presign requires the exact live canary lease'); END;
CREATE TRIGGER v2_staging_presign_no_update BEFORE UPDATE ON v2_staging_presign_checks
BEGIN SELECT RAISE(ABORT,'V2 presign check is immutable'); END;
CREATE TRIGGER v2_staging_presign_no_delete BEFORE DELETE ON v2_staging_presign_checks
BEGIN SELECT RAISE(ABORT,'V2 presign check is permanent'); END;
CREATE TRIGGER v2_staging_presign_no_replace BEFORE INSERT ON v2_staging_presign_checks
WHEN EXISTS (SELECT 1 FROM v2_staging_presign_checks WHERE operation_id=NEW.operation_id)
BEGIN SELECT RAISE(ABORT,'V2 presign check rejects replacement'); END;

CREATE TABLE v2_staging_upload_sessions (
    attempt_id TEXT PRIMARY KEY REFERENCES v2_write_attempts(attempt_id),
    bucket TEXT NOT NULL, physical_key TEXT NOT NULL, incarnation_id TEXT NOT NULL,
    upload_id TEXT NOT NULL, part_size_bytes INTEGER NOT NULL CHECK (part_size_bytes IN (33554432,50331648,67108864,100663296,134217728,201326592,268435456)),
    part_count INTEGER NOT NULL CHECK (part_count BETWEEN 1 AND 64),
    expected_plaintext_bytes INTEGER NOT NULL CHECK (expected_plaintext_bytes>0),
    expected_plaintext_sha256_hex TEXT NOT NULL, registered_at_ms INTEGER NOT NULL,
    CHECK (part_count=(expected_plaintext_bytes+part_size_bytes-1)/part_size_bytes),
    UNIQUE(bucket,physical_key,upload_id)
) WITHOUT ROWID;
CREATE TRIGGER v2_staging_session_identity BEFORE INSERT ON v2_staging_upload_sessions
WHEN NOT EXISTS (
    SELECT 1 FROM v2_write_attempts a JOIN v2_generation_object_plan p ON p.dataset_id=a.dataset_id AND p.generation_seq=a.generation_seq AND p.ordinal=a.logical_object_id
    JOIN v2_occupancy o ON o.attempt_id=a.attempt_id
    WHERE a.attempt_id=NEW.attempt_id AND a.attempt_kind='client_staging_upload' AND a.state='live_uploading'
      AND a.bucket=NEW.bucket AND a.physical_key=NEW.physical_key AND a.incarnation_id=NEW.incarnation_id
      AND o.released_at_ms IS NULL AND p.plaintext_bytes=NEW.expected_plaintext_bytes AND p.plaintext_sha256_hex=NEW.expected_plaintext_sha256_hex)
BEGIN SELECT RAISE(ABORT,'V2 staging session must bind exact live reserved attempt'); END;

-- Freshness is checked in the atomic mutation as well as operator preflight.
CREATE VIEW v2_phase1_health AS SELECT
 EXISTS (SELECT 1 FROM v2_keyring_audits audit JOIN crypto_keyring_cutover_state ks ON ks.singleton=1
     WHERE (((audit.audit_id=(SELECT audit_id FROM v2_keyring_audits WHERE archive_id='canary-v2-google-001' ORDER BY recorded_at_ms DESC,audit_id DESC LIMIT 1)
       AND audit.status='clean')
       AND (audit.observed_at_ms<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)+15000
       AND audit.observed_at_ms+129600000>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)))
       AND ((audit.anchor_key_id_set_digest_hex=audit.control_key_id_set_digest_hex
       AND ks.mode='crypto_attested_only'
       AND NOT EXISTS(SELECT 1 FROM v2_admission_hold_observations o JOIN v2_admission_holds h USING(hold_id)
           WHERE h.kind='keyring_audit' AND h.cleared_at_ms IS NULL AND o.observed_at_ms>=audit.recorded_at_ms))
       AND (ks.attestation_issuer_pubkey_hex=audit.issuer_pubkey_hex
       AND (NOT EXISTS (SELECT 1 FROM crypto_attested_archive_keys k WHERE k.archive_id=audit.archive_id AND (k.issuer_pubkey_hex!=audit.issuer_pubkey_hex OR k.key_id NOT IN (SELECT value FROM json_each(audit.key_ids_json))))
       AND NOT EXISTS (SELECT 1 FROM json_each(audit.key_ids_json) id WHERE NOT EXISTS (SELECT 1 FROM crypto_attested_archive_keys k WHERE k.archive_id=audit.archive_id AND k.key_id=id.value))))))) AS keyring_clean,
 EXISTS (SELECT 1 FROM v2_archive_sink_inventory s JOIN credential_health ch ON ch.sink_id=s.sink_id AND ch.account_id=s.account_id AND ch.endpoint_generation=s.endpoint_generation
     WHERE ((((s.sink_id='gdrive-canary'
       AND (s.account_id='gdrive-acct-1'
       AND s.endpoint_generation='gdrive-canary-eg1'))
       AND ((s.status='active'
       AND s.authority_class='authoritative_backup' AND s.transport_class='cloud_api')
       AND (s.carrenc1_supported=1
       AND s.circuit_state='healthy')))
       AND ((json_extract(s.tags_json,'$.cf_provider_kind')='google_drive'
       AND (json_extract(s.tags_json,'$.cf_drive_id')='my_drive'
       AND json_extract(s.tags_json,'$.cf_object_prefix')='carrack-v2-canary-'))
       AND ((json_extract(s.tags_json,'$.cf_lookup_verify_datasets')='canary-v2-google-001'
       AND json_extract(s.tags_json,'$.cf_upload_grant_id')=ch.grant_id)
       AND (ch.auth_state='healthy'
       AND json_extract(s.tags_json,'$.cf_upload_grant_id')='gdrive-grant-1'))))
       AND (((json_extract(s.tags_json,'$.cf_account_max_concurrent_shards')='1'
       AND (COALESCE(length(json_extract(s.tags_json,'$.cf_root_folder_id')),0)>0
       AND COALESCE(length(json_extract(s.tags_json,'$.cf_verifier_pubkey_hex')),0) IN (66,130)))
       AND ((json_extract(s.tags_json,'$.cf_policy_allows_lookup_verify')='true'
       AND s.observed_at_ms<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))
       AND (s.observed_at_ms+s.observation_ttl_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
       AND s.observed_at_ms+86400000>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))))
       AND ((ch.last_probe_ok_at_ms<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
       AND (ch.last_probe_ok_at_ms+86400000>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
       AND ch.last_probe_ok_at_ms+ch.probe_max_age_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)))
       AND ((ch.observer_seen_at_ms<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
       AND ch.observer_seen_at_ms+86400000>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))
       AND (ch.observer_seen_at_ms+ch.probe_max_age_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
       AND (ch.refresh_expires_at_ms IS NULL OR ch.refresh_expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)))))))) AS sink_healthy;

-- Frozen birth activation remains exactly the approved Phase 1 policy.
CREATE VIEW v2_canary_generation_policy_live AS
 SELECT g.dataset_id,g.generation_seq FROM archive_generations_v2 g
 JOIN dataset_active_policies dp ON dp.dataset_id=g.dataset_id AND dp.active_activation_seq=g.activation_seq
 JOIN policy_and_topology_revisions rev ON rev.record_kind='effective_dataset_policy' AND rev.content_digest_hex=dp.active_policy_content_digest_hex
 WHERE g.dataset_id='canary-v2-google-001'
 AND json_extract(rev.payload_json,'$.policy.packing.pack_format')='carrpkv2_member_codecs_v4'
 AND json_extract(rev.payload_json,'$.policy.packing.member_zstd_level')=3
 AND json_extract(rev.payload_json,'$.policy.packing.extent_bytes')=536870912;
CREATE VIEW v2_canary_generation_escrow_live AS
 SELECT e.dataset_id,e.generation_seq FROM v2_generation_escrow_bindings e
 JOIN archive_generations_v2 g USING(dataset_id,generation_seq)
 JOIN v2_keyring_audits a ON a.audit_id=(SELECT audit_id FROM v2_keyring_audits ORDER BY recorded_at_ms DESC,audit_id DESC LIMIT 1)
 WHERE a.status='clean' AND a.key_backup_receipt_id=e.key_backup_receipt_id AND a.export_sha256_hex=e.export_sha256_hex
 AND a.key_ids_json=g.key_ids_json AND a.control_key_id_set_digest_hex=g.key_id_set_digest_hex
 AND EXISTS(SELECT 1 FROM v2_phase1_health WHERE keyring_clean=1);
CREATE VIEW v2_canary_generation_live_sink AS
 SELECT g.dataset_id,g.generation_seq FROM archive_generations_v2 g
 WHERE g.dataset_id='canary-v2-google-001' AND EXISTS(SELECT 1 FROM v2_phase1_health WHERE sink_healthy=1)
 AND NOT EXISTS(SELECT 1 FROM credential_refresh_interlocks WHERE sink_id='gdrive-canary' AND cleared_at_ms IS NULL)
 AND NOT EXISTS(SELECT 1 FROM v2_sink_publication_evidence e
   WHERE e.dataset_id=g.dataset_id AND e.generation_seq=g.generation_seq
   AND NOT EXISTS(SELECT 1 FROM v2_archive_sink_inventory s
     JOIN credential_health h ON h.sink_id=s.sink_id AND h.account_id=s.account_id AND h.endpoint_generation=s.endpoint_generation
     JOIN v2_publication_winners w ON w.winning_attempt_id=e.attempt_id
     WHERE s.sink_id=e.sink_id AND s.account_id=e.account_id AND s.endpoint_generation=e.endpoint_generation
     AND h.grant_revision>=e.grant_revision AND json_extract(s.tags_json,'$.cf_root_folder_id')=e.remote_parent_id
     AND json_extract(s.tags_json,'$.cf_drive_id')=w.remote_drive_id
     AND substr(e.remote_object_name,1,length(json_extract(s.tags_json,'$.cf_object_prefix')))=json_extract(s.tags_json,'$.cf_object_prefix')
     AND json_extract(s.tags_json,'$.cf_verifier_pubkey_hex')=e.verifier_pubkey_hex));
-- Independent canary recovery evidence is append-only, tied to the exact
-- committed proof and an operator-attested unique offline execution.
CREATE TABLE v2_canary_drill_evidence (
    receipt_id TEXT PRIMARY KEY, dataset_id TEXT NOT NULL CHECK(dataset_id='canary-v2-google-001'),
    generation_seq INTEGER NOT NULL, proof_id TEXT NOT NULL REFERENCES replica_proofs_v2(proof_id),
    mode TEXT NOT NULL CHECK(mode IN ('api_clean_restore','local_dir_restore')),
    run_id TEXT NOT NULL UNIQUE, online_consent_id TEXT UNIQUE,
    offline_evidence_sha256_hex TEXT NOT NULL UNIQUE, authority_sha256_hex TEXT NOT NULL,
    keyring_export_sha256_hex TEXT NOT NULL, custody_failure_domain TEXT NOT NULL,
    evidence_json TEXT NOT NULL CHECK(json_valid(evidence_json)), evidence_sha256_hex TEXT NOT NULL,
    recorded_at_ms INTEGER NOT NULL,
    CHECK((mode='api_clean_restore' AND custody_failure_domain='falcon' AND online_consent_id IS NOT NULL)
       OR (mode='local_dir_restore' AND custody_failure_domain='macbook-air' AND online_consent_id IS NULL)),
    FOREIGN KEY(dataset_id,generation_seq) REFERENCES v2_generation_commit_attestations(dataset_id,generation_seq)
) WITHOUT ROWID;
CREATE TRIGGER v2_canary_drill_exact_commit BEFORE INSERT ON v2_canary_drill_evidence
WHEN NOT EXISTS(SELECT 1 FROM v2_generation_commit_attestations c
   JOIN archive_generations_v2 g USING(dataset_id,generation_seq)
   JOIN v2_generation_escrow_bindings e USING(dataset_id,generation_seq)
   WHERE g.dataset_id=NEW.dataset_id AND g.generation_seq=NEW.generation_seq AND g.state='committed'
   AND c.proof_id=NEW.proof_id AND e.export_sha256_hex=NEW.keyring_export_sha256_hex)
BEGIN SELECT RAISE(ABORT,'V2 drill evidence requires exact committed proof and escrow'); END;
CREATE TRIGGER v2_canary_restore_receipt_provenance BEFORE INSERT ON recovery_verification_receipts
WHEN NEW.archive_id='canary-v2-google-001' AND NEW.receipt_kind IN ('api_clean_restore','local_dir_restore')
 AND NOT EXISTS(SELECT 1 FROM v2_canary_drill_evidence d JOIN replica_proofs_v2 p USING(proof_id)
   WHERE d.receipt_id=NEW.receipt_id AND d.mode=NEW.receipt_kind AND d.generation_seq=NEW.generation_seq
   AND d.online_consent_id IS NEW.grant_id AND p.sink_id=NEW.sink_id AND p.endpoint_generation=NEW.endpoint_generation
   AND p.reserved_checkpoint_sha256=NEW.checkpoint_sha256 AND p.namespace_root_sha256=NEW.namespace_root_sha256
   AND p.replica_root_sha256=NEW.replica_root_sha256 AND p.key_id_set_digest_hex=NEW.key_id_set_digest_hex
   AND NEW.expires_at_ms=NEW.verified_at_ms+7776000000)
BEGIN SELECT RAISE(ABORT,'V2 canary restore receipt requires independent exact 90-day drill provenance'); END;
-- Unlike the generic proof view, this qualification never waives API restore
-- on the basis of mutable transport classification. Use the latest valid
-- exact pair, so replacing expired evidence also restarts the safety delay.
CREATE VIEW v2_canary_drill_qualification AS
 SELECT d.dataset_id,d.generation_seq,d.proof_id,d.mode,MAX(r.verified_at_ms) AS verified_at_ms
 FROM v2_canary_drill_evidence d JOIN recovery_verification_receipts r USING(receipt_id)
 JOIN replica_proofs_v2 p USING(proof_id)
 WHERE r.archive_id=d.dataset_id AND r.generation_seq=d.generation_seq AND r.receipt_kind=d.mode
   AND r.grant_id IS d.online_consent_id AND r.sink_id=p.sink_id AND r.endpoint_generation=p.endpoint_generation
   AND r.checkpoint_sha256=p.reserved_checkpoint_sha256 AND r.namespace_root_sha256=p.namespace_root_sha256
   AND r.replica_root_sha256=p.replica_root_sha256 AND r.key_id_set_digest_hex=p.key_id_set_digest_hex
   AND r.expires_at_ms=r.verified_at_ms+7776000000
   AND r.expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
 GROUP BY d.dataset_id,d.generation_seq,d.proof_id,d.mode;
CREATE VIEW v2_canary_qualifying_replica AS
 SELECT q.dataset_id,q.generation_seq,q.sink_id,q.endpoint_generation,q.proof_id,
   MAX(q.evidence_accepted_at_ms,api.verified_at_ms,local.verified_at_ms) AS evidence_accepted_at_ms
 FROM v2_live_qualifying_replicas q
 JOIN v2_generation_commit_attestations c USING(dataset_id,generation_seq,proof_id)
 JOIN v2_canary_drill_qualification api ON api.proof_id=c.proof_id AND api.mode='api_clean_restore'
 JOIN v2_canary_drill_qualification local ON local.proof_id=c.proof_id AND local.mode='local_dir_restore'
 JOIN v2_canary_generation_live_sink l USING(dataset_id,generation_seq)
 JOIN v2_archive_sink_inventory s ON s.sink_id=q.sink_id AND s.endpoint_generation=q.endpoint_generation
 WHERE s.transport_class='cloud_api' AND q.sink_id='gdrive-canary' AND q.endpoint_generation='gdrive-canary-eg1';
CREATE VIEW v2_phase1_admission_open AS SELECT 1 AS allowed
FROM v2_phase1_health h
WHERE h.keyring_clean=1 AND h.sink_healthy=1
 AND NOT EXISTS (SELECT 1 FROM v2_admission_holds WHERE cleared_at_ms IS NULL)
 AND NOT EXISTS (SELECT 1 FROM v2_rollout_budget_stop);

-- The price calculation is bound to an append-only ledger snapshot;
-- any concurrent ledger append invalidates the admission precondition.
CREATE TRIGGER v2_spend_baseline_guard BEFORE INSERT ON v2_spend_ledger
WHEN NEW.entry_kind='daily_actual' AND EXISTS (SELECT 1 FROM v2_spend_ledger WHERE entry_kind='daily_actual' AND baseline_sha256_hex!=NEW.baseline_sha256_hex)
BEGIN SELECT RAISE(ABORT,'V2 spend sample baseline differs'); END;
CREATE TRIGGER v2_spend_admission_guard BEFORE INSERT ON v2_spend_ledger
WHEN NEW.admission_ledger_count IS NOT NULL AND (
 NEW.admission_ledger_count!=(SELECT COUNT(*) FROM v2_spend_ledger)
 OR NEW.projected_exposure_nano_usd>=50000000 OR NEW.projected_exposure_nano_usd>=800000000
 OR NOT EXISTS (SELECT 1 FROM v2_phase1_admission_open))
BEGIN SELECT RAISE(ABORT,'V2 budget or health admission is closed'); END;

CREATE TRIGGER v2_phase1_reserve_admission BEFORE INSERT ON archive_generations_v2
WHEN NEW.dataset_id='canary-v2-google-001' AND (
   NOT EXISTS (SELECT 1 FROM v2_phase1_admission_open)
   OR NOT EXISTS(SELECT 1 FROM v2_canary_grant_capability WHERE dataset_id=NEW.dataset_id))
BEGIN SELECT RAISE(ABORT,'V2 generation admission is closed'); END;
CREATE TRIGGER v2_phase1_freeze_admission BEFORE INSERT ON v2_generation_signing_keys
WHEN NOT EXISTS (SELECT 1 FROM v2_phase1_admission_open)
BEGIN SELECT RAISE(ABORT,'V2 freeze admission is closed'); END;
CREATE TRIGGER v2_phase1_stage_task_admission BEFORE INSERT ON v2_stage_task_specs
WHEN NOT EXISTS (SELECT 1 FROM v2_phase1_admission_open)
BEGIN SELECT RAISE(ABORT,'V2 task admission is closed'); END;

CREATE TRIGGER v2_canary_attempt_plan_guard BEFORE INSERT ON v2_write_attempts
WHEN NEW.dataset_id='canary-v2-google-001' AND (
    NOT EXISTS (SELECT 1 FROM v2_generation_object_plan p JOIN v2_generation_signing_keys k USING(dataset_id,generation_seq)
      JOIN archive_generations_v2 g USING(dataset_id,generation_seq) WHERE p.dataset_id=NEW.dataset_id AND p.generation_seq=NEW.generation_seq
      AND p.ordinal=NEW.logical_object_id AND p.plan_binding_digest_hex=NEW.plan_binding_digest_hex AND g.state='reserved')
    OR NEW.artifact_id IS NOT NULL OR NEW.artifact_copy_id IS NOT NULL OR NEW.repair_seq!=0
    OR NOT ((NEW.attempt_kind='client_staging_upload' AND NEW.bucket='carrack-v2-staging-apac-tokyo' AND NEW.winner_scope_id='staging' AND EXISTS (
            SELECT 1 FROM v2_stage_task_specs spec JOIN tasks t USING(task_id)
            WHERE spec.task_id=NEW.task_id AND spec.dataset_id=NEW.dataset_id AND spec.generation_seq=NEW.generation_seq
              AND t.task_kind='v2.stage' AND t.state IN ('leased','running') AND t.frozen_plan_digest_hex=spec.spec_sha256_hex
              AND t.lease_expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
              AND t.deadline_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
              AND NEW.logical_object_id IN (SELECT value FROM json_each(spec.spec_json,'$.ordinals'))))
        OR (NEW.attempt_kind='crypto_seal_encrypt' AND NEW.bucket='carrack-v2-ciphertext-apac-tokyo' AND NEW.winner_scope_id='ciphertext')
        OR (NEW.attempt_kind='sink_copy_verify' AND NEW.bucket='gdrive-canary' AND NEW.winner_scope_id='gdrive-canary'))
    OR NOT EXISTS (SELECT 1 FROM v2_phase1_admission_open)
)
BEGIN SELECT RAISE(ABORT,'V2 canary attempt lacks frozen plan, admission, or exact scope'); END;
CREATE TRIGGER v2_canary_attempt_reserve_occupancy AFTER INSERT ON v2_write_attempts
WHEN NEW.dataset_id='canary-v2-google-001' AND NEW.attempt_kind IN ('client_staging_upload','crypto_seal_encrypt')
BEGIN INSERT INTO v2_occupancy(attempt_id,dataset_id,generation_seq,ordinal,bucket,physical_key,incarnation_id,reserved_bytes,reserved_at_ms)
 SELECT NEW.attempt_id,NEW.dataset_id,NEW.generation_seq,NEW.logical_object_id,NEW.bucket,NEW.physical_key,NEW.incarnation_id,
 CASE NEW.attempt_kind WHEN 'client_staging_upload' THEN p.plaintext_bytes ELSE p.ciphertext_bytes END,NEW.created_at_ms
 FROM v2_generation_object_plan p WHERE p.dataset_id=NEW.dataset_id AND p.generation_seq=NEW.generation_seq AND p.ordinal=NEW.logical_object_id; END;
-- An isolated M4 capability ceremony, independent of generic Tier-1
-- promotion. It never changes either global capability flag.
CREATE TABLE v2_canary_grant_capability (
    dataset_id TEXT PRIMARY KEY CHECK(dataset_id='canary-v2-google-001'),
    enabled_at_ms INTEGER NOT NULL, actor TEXT NOT NULL, audit_reason TEXT NOT NULL
) WITHOUT ROWID;
CREATE TRIGGER v2_canary_grant_capability_guard BEFORE INSERT ON v2_canary_grant_capability
WHEN NOT EXISTS(SELECT 1 FROM v2_phase1_health WHERE keyring_clean=1 AND sink_healthy=1)
 OR EXISTS(SELECT 1 FROM v2_write_attempts WHERE dataset_id=NEW.dataset_id)
 OR EXISTS(SELECT 1 FROM archive_generations_v2 WHERE dataset_id=NEW.dataset_id)
BEGIN SELECT RAISE(ABORT,'V2 isolated capability requires healthy enrollment before first attempt'); END;
CREATE TRIGGER v2_canary_grant_capability_no_replace BEFORE INSERT ON v2_canary_grant_capability
WHEN EXISTS(SELECT 1 FROM v2_canary_grant_capability WHERE dataset_id=NEW.dataset_id)
BEGIN SELECT RAISE(ABORT,'V2 isolated capability cannot be replaced'); END;
CREATE TRIGGER v2_canary_grant_capability_no_update BEFORE UPDATE ON v2_canary_grant_capability
BEGIN SELECT RAISE(ABORT,'V2 isolated capability audit is immutable'); END;
CREATE TRIGGER v2_canary_grant_capability_no_delete BEFORE DELETE ON v2_canary_grant_capability
BEGIN SELECT RAISE(ABORT,'V2 isolated capability audit is permanent'); END;
-- Policy previews and legacy activation digests remain unchanged. Only a
-- v4 activation is scoped, including a transaction-time backstop.
CREATE TRIGGER v2_canary_v4_activation_scope BEFORE INSERT ON dataset_policy_activations
WHEN EXISTS(SELECT 1 FROM policy_and_topology_revisions p WHERE p.record_kind='effective_dataset_policy'
    AND p.content_digest_hex=NEW.policy_content_digest_hex
    AND json_extract(p.payload_json,'$.policy.packing.pack_format')='carrpkv2_member_codecs_v4'
    AND (NEW.dataset_id!='canary-v2-google-001'
        OR COALESCE(json_extract(p.payload_json,'$.policy.packing.member_zstd_level'),0)!=3
        OR COALESCE(json_extract(p.payload_json,'$.policy.packing.extent_bytes'),0)!=536870912))
BEGIN SELECT RAISE(ABORT,'V4 policy activation is restricted to the exact Phase 1 canary'); END;
CREATE TRIGGER v2_canary_grant_admission_guard BEFORE INSERT ON v2_attempt_grants
WHEN EXISTS (SELECT 1 FROM v2_write_attempts a WHERE a.attempt_id=NEW.attempt_id AND a.dataset_id='canary-v2-google-001')
 AND (NEW.grant_schema_version!=2 OR (NOT EXISTS (SELECT 1 FROM v2_phase1_admission_open) OR NOT EXISTS(SELECT 1 FROM v2_canary_grant_capability)))
BEGIN SELECT RAISE(ABORT,'V2 canary write grant admission is closed'); END;

CREATE TRIGGER v2_canary_grant_exact_escrow BEFORE INSERT ON v2_attempt_grants
WHEN EXISTS(SELECT 1 FROM v2_write_attempts a WHERE a.attempt_id=NEW.attempt_id AND a.dataset_id='canary-v2-google-001'
  AND (NOT EXISTS(SELECT 1 FROM v2_canary_generation_escrow_live e WHERE e.dataset_id=a.dataset_id AND e.generation_seq=a.generation_seq)
       OR NOT EXISTS(SELECT 1 FROM v2_canary_generation_policy_live e WHERE e.dataset_id=a.dataset_id AND e.generation_seq=a.generation_seq)))
BEGIN SELECT RAISE(ABORT,'V2 grant requires exact audited escrow and approved birth activation'); END;
CREATE TABLE v2_replica_scrub_schedule (
    dataset_id TEXT NOT NULL, generation_seq INTEGER NOT NULL, ordinal TEXT NOT NULL,
    sink_id TEXT NOT NULL, endpoint_generation TEXT NOT NULL,
    sink_attempt_id TEXT NOT NULL UNIQUE REFERENCES v2_sink_publication_evidence(attempt_id),
    provider_file_id TEXT NOT NULL, head_revision_id TEXT NOT NULL,
    next_lookup_at_ms INTEGER NOT NULL, next_full_at_ms INTEGER NOT NULL,
    last_lookup_at_ms INTEGER, last_lookup_outcome TEXT CHECK (last_lookup_outcome IN ('ok','missing','mismatch','inconclusive')),
    last_lookup_receipt_sha256_hex TEXT,
    last_full_at_ms INTEGER, last_full_outcome TEXT CHECK (last_full_outcome IN ('ok','missing','mismatch','inconclusive')),
    last_full_receipt_sha256_hex TEXT,
    PRIMARY KEY(dataset_id,generation_seq,ordinal,sink_id,endpoint_generation),
    FOREIGN KEY(dataset_id,generation_seq,ordinal) REFERENCES v2_generation_object_plan(dataset_id,generation_seq,ordinal)
) WITHOUT ROWID;
CREATE INDEX v2_scrub_due_lookup_idx ON v2_replica_scrub_schedule(next_lookup_at_ms,dataset_id,generation_seq,ordinal);
CREATE INDEX v2_scrub_due_full_idx ON v2_replica_scrub_schedule(next_full_at_ms,dataset_id,generation_seq,ordinal);
CREATE TRIGGER v2_scrub_schedule_identity_immutable BEFORE UPDATE ON v2_replica_scrub_schedule
WHEN NEW.dataset_id IS NOT OLD.dataset_id OR NEW.generation_seq IS NOT OLD.generation_seq OR NEW.ordinal IS NOT OLD.ordinal OR NEW.sink_id IS NOT OLD.sink_id
 OR NEW.endpoint_generation IS NOT OLD.endpoint_generation OR NEW.sink_attempt_id IS NOT OLD.sink_attempt_id OR NEW.provider_file_id IS NOT OLD.provider_file_id OR NEW.head_revision_id IS NOT OLD.head_revision_id
 OR (OLD.last_lookup_at_ms IS NOT NULL AND (NEW.last_lookup_at_ms IS NULL OR NEW.last_lookup_at_ms<OLD.last_lookup_at_ms))
 OR (OLD.last_full_at_ms IS NOT NULL AND (NEW.last_full_at_ms IS NULL OR NEW.last_full_at_ms<OLD.last_full_at_ms))
BEGIN SELECT RAISE(ABORT,'V2 scrub schedule cannot change pinned identity or regress'); END;
CREATE TABLE v2_scrub_executions (
    scrub_id TEXT PRIMARY KEY, dataset_id TEXT NOT NULL, generation_seq INTEGER NOT NULL, ordinal TEXT NOT NULL,
    sink_id TEXT NOT NULL, endpoint_generation TEXT NOT NULL,
    grant_json TEXT NOT NULL CHECK (json_valid(grant_json)), attempt_grant_digest_hex TEXT NOT NULL,
    verifier_pubkey_hex TEXT NOT NULL, mode TEXT NOT NULL CHECK (mode IN ('lookup','full')),
    issued_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL CHECK (expires_at_ms>issued_at_ms AND expires_at_ms-issued_at_ms<=3600000),
    result_json TEXT CHECK (result_json IS NULL OR json_valid(result_json)), result_receipt_sha256_hex TEXT,
    outcome TEXT CHECK (outcome IN ('ok','missing','mismatch','inconclusive')), verified_at_ms INTEGER,
    result_origin TEXT CHECK(result_origin IN ('signed_receipt','control_inconclusive')), result_recorded_at_ms INTEGER,
    CHECK ((result_json IS NULL AND result_receipt_sha256_hex IS NULL AND outcome IS NULL AND verified_at_ms IS NULL
          AND result_origin IS NULL AND result_recorded_at_ms IS NULL)
        OR (result_json IS NOT NULL AND result_receipt_sha256_hex IS NOT NULL AND outcome IS NOT NULL
          AND result_recorded_at_ms>=issued_at_ms AND result_origin IS NOT NULL
          AND ((result_origin='signed_receipt' AND verified_at_ms BETWEEN issued_at_ms AND expires_at_ms)
            OR (result_origin='control_inconclusive' AND outcome='inconclusive' AND verified_at_ms=result_recorded_at_ms)))),
    FOREIGN KEY(dataset_id,generation_seq,ordinal,sink_id,endpoint_generation) REFERENCES v2_replica_scrub_schedule(dataset_id,generation_seq,ordinal,sink_id,endpoint_generation)
) WITHOUT ROWID;
CREATE INDEX v2_scrub_executions_object_idx ON v2_scrub_executions(dataset_id,generation_seq,ordinal,mode,issued_at_ms DESC);
CREATE UNIQUE INDEX v2_scrub_one_unresolved_idx ON v2_scrub_executions(dataset_id,generation_seq,ordinal,mode) WHERE outcome IS NULL;
CREATE VIEW v2_scrub_latest AS SELECT x.* FROM v2_scrub_executions x
 WHERE x.scrub_id=(SELECT z.scrub_id FROM v2_scrub_executions z WHERE z.dataset_id=x.dataset_id AND z.generation_seq=x.generation_seq
       AND z.ordinal=x.ordinal AND z.mode=x.mode ORDER BY issued_at_ms DESC,scrub_id DESC LIMIT 1);
-- Issuing a new execution immediately suspends older success. A schedule is
-- authoritative only if the latest corresponding execution actually succeeded.
CREATE VIEW v2_scrub_current AS
 SELECT q.*,lookup.result_recorded_at_ms AS lookup_recorded_at_ms,f.result_recorded_at_ms AS full_recorded_at_ms,
        json_extract(lookup.grant_json,'$.payload.grant_revision') AS lookup_grant_revision
 FROM v2_replica_scrub_schedule q
 JOIN v2_scrub_latest lookup ON lookup.dataset_id=q.dataset_id AND lookup.generation_seq=q.generation_seq AND lookup.ordinal=q.ordinal AND lookup.mode='lookup'
 JOIN v2_scrub_latest f ON f.dataset_id=q.dataset_id AND f.generation_seq=q.generation_seq AND f.ordinal=q.ordinal AND f.mode='full'
 WHERE lookup.outcome='ok' AND f.outcome='ok' AND lookup.result_origin='signed_receipt' AND f.result_origin='signed_receipt'
 AND lookup.verified_at_ms=q.last_lookup_at_ms AND f.verified_at_ms=q.last_full_at_ms
 AND lookup.result_receipt_sha256_hex=q.last_lookup_receipt_sha256_hex AND f.result_receipt_sha256_hex=q.last_full_receipt_sha256_hex
 AND q.last_lookup_outcome='ok' AND q.last_full_outcome='ok';
CREATE TRIGGER v2_scrub_issue_live_pin BEFORE INSERT ON v2_scrub_executions
WHEN NEW.result_json IS NOT NULL
 OR EXISTS(SELECT 1 FROM v2_scrub_executions x WHERE x.dataset_id=NEW.dataset_id AND x.generation_seq=NEW.generation_seq AND x.ordinal=NEW.ordinal
    AND x.mode=NEW.mode AND (x.outcome IS NULL OR x.issued_at_ms>=NEW.issued_at_ms))
 OR json_extract(NEW.grant_json,'$.payload.scrub_id') IS NOT NEW.scrub_id
 OR json_extract(NEW.grant_json,'$.payload.dataset_id') IS NOT NEW.dataset_id
 OR json_extract(NEW.grant_json,'$.payload.generation_seq') IS NOT NEW.generation_seq
 OR json_extract(NEW.grant_json,'$.payload.ordinal') IS NOT NEW.ordinal
 OR json_extract(NEW.grant_json,'$.payload.mode') IS NOT NEW.mode
 OR json_extract(NEW.grant_json,'$.payload.sink_id') IS NOT NEW.sink_id
 OR json_extract(NEW.grant_json,'$.payload.endpoint_generation') IS NOT NEW.endpoint_generation
 OR NOT EXISTS (
    SELECT 1 FROM v2_replica_scrub_schedule q JOIN v2_sink_publication_evidence e ON e.attempt_id=q.sink_attempt_id
    JOIN archive_generations_v2 g ON g.dataset_id=q.dataset_id AND g.generation_seq=q.generation_seq
    JOIN v2_archive_sink_inventory s ON s.sink_id=q.sink_id AND s.endpoint_generation=q.endpoint_generation
    JOIN credential_health h ON h.sink_id=s.sink_id AND h.account_id=s.account_id AND h.endpoint_generation=s.endpoint_generation
    WHERE ((((q.dataset_id=NEW.dataset_id
       AND q.generation_seq=NEW.generation_seq)
       AND (q.ordinal=NEW.ordinal
       AND g.state='committed'))
       AND ((s.sink_id=NEW.sink_id
       AND s.endpoint_generation=NEW.endpoint_generation)
       AND (json_extract(s.tags_json,'$.cf_verifier_pubkey_hex')=NEW.verifier_pubkey_hex
       AND json_extract(NEW.grant_json,'$.payload.grant_revision')=h.grant_revision)))
       AND (((json_extract(NEW.grant_json,'$.payload.grant_id')=h.grant_id
       AND json_extract(NEW.grant_json,'$.payload.provider_file_id')=q.provider_file_id)
       AND (json_extract(NEW.grant_json,'$.payload.head_revision_id')=q.head_revision_id
       AND json_extract(NEW.grant_json,'$.payload.remote_parent_id')=e.remote_parent_id))
       AND ((json_extract(s.tags_json,'$.cf_root_folder_id')=e.remote_parent_id
       AND json_extract(NEW.grant_json,'$.payload.cipher_sha256_hex')=e.cipher_sha256_hex)
       AND (json_extract(NEW.grant_json,'$.payload.encoded_bytes')=e.encoded_bytes
       AND (EXISTS(SELECT 1 FROM v2_phase1_health WHERE sink_healthy=1)
       AND NOT EXISTS(SELECT 1 FROM credential_refresh_interlocks r WHERE r.sink_id=s.sink_id AND r.cleared_at_ms IS NULL))))))
)
BEGIN SELECT RAISE(ABORT,'V2 scrub grant lacks current exact committed sink pin'); END;
CREATE TRIGGER v2_scrub_result_live_pin BEFORE UPDATE ON v2_scrub_executions
WHEN NEW.outcome='ok' AND (NEW.result_origin!='signed_receipt' OR NEW.result_recorded_at_ms>OLD.expires_at_ms OR NOT EXISTS (
    SELECT 1 FROM credential_health h JOIN v2_archive_sink_inventory s ON s.sink_id=h.sink_id AND s.account_id=h.account_id AND s.endpoint_generation=h.endpoint_generation
    WHERE h.sink_id=NEW.sink_id AND h.endpoint_generation=NEW.endpoint_generation
       AND h.grant_revision=json_extract(NEW.grant_json,'$.payload.grant_revision')
       AND json_extract(s.tags_json,'$.cf_root_folder_id')=json_extract(NEW.grant_json,'$.payload.remote_parent_id')
       AND json_extract(s.tags_json,'$.cf_verifier_pubkey_hex')=NEW.verifier_pubkey_hex
       AND EXISTS(SELECT 1 FROM v2_phase1_health WHERE sink_healthy=1)
       AND EXISTS(SELECT 1 FROM v2_canary_generation_live_sink l WHERE l.dataset_id=NEW.dataset_id AND l.generation_seq=NEW.generation_seq)
))
BEGIN SELECT RAISE(ABORT,'V2 successful scrub result lacks live pinned account'); END;
CREATE TRIGGER v2_scrub_execution_result_once BEFORE UPDATE ON v2_scrub_executions
WHEN NEW.scrub_id IS NOT OLD.scrub_id OR NEW.dataset_id IS NOT OLD.dataset_id OR NEW.generation_seq IS NOT OLD.generation_seq OR NEW.ordinal IS NOT OLD.ordinal
 OR NEW.sink_id IS NOT OLD.sink_id OR NEW.endpoint_generation IS NOT OLD.endpoint_generation OR NEW.grant_json IS NOT OLD.grant_json OR NEW.attempt_grant_digest_hex IS NOT OLD.attempt_grant_digest_hex
 OR NEW.verifier_pubkey_hex IS NOT OLD.verifier_pubkey_hex OR NEW.mode IS NOT OLD.mode OR NEW.issued_at_ms IS NOT OLD.issued_at_ms OR NEW.expires_at_ms IS NOT OLD.expires_at_ms
 OR OLD.result_json IS NOT NULL OR NEW.result_json IS NULL
BEGIN SELECT RAISE(ABORT,'V2 scrub grant immutable and result single assignment'); END;
-- The mutable schedule is a projection of the verified execution ledger,
-- never an independent source of successful Google verification. Equal-time
-- conflicting outcomes cannot replace a failure with success.
CREATE TRIGGER v2_scrub_lookup_projection BEFORE UPDATE ON v2_replica_scrub_schedule
WHEN (NEW.last_lookup_at_ms IS NOT OLD.last_lookup_at_ms
 OR NEW.last_lookup_outcome IS NOT OLD.last_lookup_outcome
 OR NEW.last_lookup_receipt_sha256_hex IS NOT OLD.last_lookup_receipt_sha256_hex
 OR NEW.next_lookup_at_ms IS NOT OLD.next_lookup_at_ms)
AND ((NEW.last_lookup_at_ms=OLD.last_lookup_at_ms AND OLD.last_lookup_outcome!='ok' AND NEW.last_lookup_outcome='ok')
 OR NOT EXISTS (
    SELECT 1 FROM v2_scrub_executions x
    WHERE x.dataset_id=NEW.dataset_id AND x.generation_seq=NEW.generation_seq AND x.ordinal=NEW.ordinal
      AND x.sink_id=NEW.sink_id AND x.endpoint_generation=NEW.endpoint_generation AND x.mode='lookup'
      AND x.result_receipt_sha256_hex=NEW.last_lookup_receipt_sha256_hex AND x.outcome=NEW.last_lookup_outcome
      AND x.verified_at_ms=NEW.last_lookup_at_ms
      AND NEW.next_lookup_at_ms=x.verified_at_ms+CASE WHEN x.outcome='ok' THEN 604800000 ELSE 0 END
 ))
BEGIN SELECT RAISE(ABORT,'V2 lookup schedule requires exact accepted scrub result'); END;
CREATE TRIGGER v2_scrub_full_projection BEFORE UPDATE ON v2_replica_scrub_schedule
WHEN (NEW.last_full_at_ms IS NOT OLD.last_full_at_ms
 OR NEW.last_full_outcome IS NOT OLD.last_full_outcome
 OR NEW.last_full_receipt_sha256_hex IS NOT OLD.last_full_receipt_sha256_hex
 OR NEW.next_full_at_ms IS NOT OLD.next_full_at_ms)
AND ((NEW.last_full_at_ms=OLD.last_full_at_ms AND OLD.last_full_outcome!='ok' AND NEW.last_full_outcome='ok')
 OR NOT EXISTS (
    SELECT 1 FROM v2_scrub_executions x
    WHERE x.dataset_id=NEW.dataset_id AND x.generation_seq=NEW.generation_seq AND x.ordinal=NEW.ordinal
      AND x.sink_id=NEW.sink_id AND x.endpoint_generation=NEW.endpoint_generation AND x.mode='full'
      AND x.result_receipt_sha256_hex=NEW.last_full_receipt_sha256_hex AND x.outcome=NEW.last_full_outcome
      AND x.verified_at_ms=NEW.last_full_at_ms
      AND NEW.next_full_at_ms=x.verified_at_ms+CASE WHEN x.outcome='ok' THEN 2592000000 ELSE 0 END
 ))
BEGIN SELECT RAISE(ABORT,'V2 full schedule requires exact accepted scrub result'); END;

CREATE TABLE v2_temp_copy_retirements (
    attempt_id TEXT PRIMARY KEY REFERENCES v2_write_attempts(attempt_id),
    dataset_id TEXT NOT NULL CHECK (dataset_id='canary-v2-google-001'), generation_seq INTEGER NOT NULL, ordinal TEXT NOT NULL,
    class TEXT NOT NULL CHECK (class IN ('staging','ciphertext','dead_orphan')),
    bucket TEXT NOT NULL CHECK (bucket IN ('carrack-v2-staging-apac-tokyo','carrack-v2-ciphertext-apac-tokyo')),
    physical_key TEXT NOT NULL, incarnation_id TEXT NOT NULL, r2_etag TEXT, encoded_bytes INTEGER NOT NULL CHECK (encoded_bytes>=0),
    hold_epoch INTEGER, policy_epoch INTEGER, decision_digest_hex TEXT,
    token_grant_revision INTEGER, token_expires_at_ms INTEGER, token_observed_at_ms INTEGER,
    fence_seq INTEGER UNIQUE, state TEXT NOT NULL CHECK (state IN ('candidate','retire_committed','delete_started','absent_confirmed','quarantined')),
    created_at_ms INTEGER NOT NULL, retire_committed_at_ms INTEGER, delete_started_at_ms INTEGER, absent_confirmed_at_ms INTEGER, absence_evidence_sha256_hex TEXT,
    CHECK (class='dead_orphan' OR (r2_etag IS NOT NULL AND encoded_bytes>0)),
    CHECK((class='dead_orphan' AND token_grant_revision IS NULL AND token_expires_at_ms IS NULL AND token_observed_at_ms IS NULL)
       OR (class!='dead_orphan' AND ((state='candidate' AND token_grant_revision IS NULL AND token_expires_at_ms IS NULL AND token_observed_at_ms IS NULL)
       OR (state!='candidate' AND token_grant_revision IS NOT NULL AND token_expires_at_ms IS NOT NULL AND token_observed_at_ms IS NOT NULL)))),
    CHECK ((state='candidate' AND retire_committed_at_ms IS NULL AND decision_digest_hex IS NULL AND hold_epoch IS NULL AND policy_epoch IS NULL) OR (state!='candidate' AND retire_committed_at_ms IS NOT NULL AND decision_digest_hex IS NOT NULL AND hold_epoch IS NOT NULL AND policy_epoch IS NOT NULL)),
    CHECK ((state IN ('delete_started','absent_confirmed') AND fence_seq IS NOT NULL AND delete_started_at_ms IS NOT NULL) OR (state NOT IN ('delete_started','absent_confirmed') AND fence_seq IS NULL AND delete_started_at_ms IS NULL)),
    CHECK ((state='absent_confirmed' AND absent_confirmed_at_ms IS NOT NULL AND absence_evidence_sha256_hex IS NOT NULL) OR (state!='absent_confirmed' AND absent_confirmed_at_ms IS NULL AND absence_evidence_sha256_hex IS NULL))
) WITHOUT ROWID;
CREATE INDEX v2_temp_retirement_state_idx ON v2_temp_copy_retirements(state,retire_committed_at_ms,attempt_id);
CREATE INDEX v2_temp_retirement_key_idx ON v2_temp_copy_retirements(bucket,physical_key,incarnation_id);
CREATE TABLE v2_temp_retirement_fence_log (
    fence_seq INTEGER PRIMARY KEY CHECK (fence_seq>0), attempt_id TEXT NOT NULL REFERENCES v2_temp_copy_retirements(attempt_id),
    decision_digest_hex TEXT NOT NULL CHECK (length(decision_digest_hex)=64), prev_chain TEXT NOT NULL CHECK (length(prev_chain)=64),
    chain_hash TEXT NOT NULL CHECK (length(chain_hash)=64), created_at_ms INTEGER NOT NULL, executor_lease_id TEXT NOT NULL,
    event_kind TEXT NOT NULL DEFAULT 'delete_start' CHECK(event_kind IN ('delete_start','abandon_started')),
    abandoned_start_seq INTEGER UNIQUE REFERENCES v2_temp_retirement_fence_log(fence_seq),
    abandonment_json TEXT CHECK(abandonment_json IS NULL OR json_valid(abandonment_json)),
    -- The original start remains permanent. A new start for the same
    -- object is possible only with a distinct, newly qualified decision.
    UNIQUE(attempt_id,decision_digest_hex),
    CHECK((event_kind='delete_start' AND abandoned_start_seq IS NULL AND abandonment_json IS NULL)
       OR (event_kind='abandon_started' AND abandoned_start_seq IS NOT NULL AND abandonment_json IS NOT NULL))
) WITHOUT ROWID;
CREATE TABLE v2_temp_retirement_authority (
    singleton INTEGER PRIMARY KEY CHECK (singleton=1), epoch INTEGER NOT NULL CHECK (epoch>0), nonce_sha256_hex TEXT NOT NULL CHECK (length(nonce_sha256_hex)=64),
    updated_at_ms INTEGER NOT NULL, audit_reason TEXT NOT NULL
) WITHOUT ROWID;
CREATE TABLE v2_temp_retirement_executor_lock (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1), lease_id TEXT, lease_expires_at_ms INTEGER NOT NULL CHECK(lease_expires_at_ms>=0), free_since_ms INTEGER NOT NULL CHECK(free_since_ms>=0)
) WITHOUT ROWID;
INSERT INTO v2_temp_retirement_executor_lock VALUES(1,NULL,0,0);

-- A fence transition is durable before any external CAS. An incomplete
-- transition blocks every new delete-start and physical DELETE. The prior
-- ETag and target document identify the only two recoverable external states.
CREATE TABLE v2_temp_fence_transitions (
    transition_id TEXT PRIMARY KEY, request_sha256_hex TEXT NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('disarm','rearm','abandon_started')),
    from_epoch INTEGER NOT NULL, to_epoch INTEGER NOT NULL,
    to_nonce_sha256_hex TEXT NOT NULL, prior_fence_json TEXT NOT NULL CHECK(json_valid(prior_fence_json)),
    prior_etag TEXT NOT NULL, target_fence_json TEXT NOT NULL CHECK(json_valid(target_fence_json)),
    target_fence_seq INTEGER NOT NULL, target_chain_hash TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL, audit_reason TEXT NOT NULL, created_lease_id TEXT NOT NULL,
    completed_at_ms INTEGER, completed_etag TEXT, completed_lease_id TEXT,
    CHECK((completed_at_ms IS NULL AND completed_etag IS NULL AND completed_lease_id IS NULL) OR (completed_at_ms>=created_at_ms AND completed_etag IS NOT NULL AND completed_lease_id IS NOT NULL)),
    CHECK((kind IN ('disarm','abandon_started') AND from_epoch=to_epoch) OR (kind='rearm' AND to_epoch>from_epoch))
) WITHOUT ROWID;
CREATE UNIQUE INDEX v2_temp_fence_one_transition_idx ON v2_temp_fence_transitions((1)) WHERE completed_at_ms IS NULL;
CREATE TRIGGER v2_temp_fence_transition_guard BEFORE INSERT ON v2_temp_fence_transitions
WHEN NEW.completed_at_ms IS NOT NULL
 OR NOT EXISTS(SELECT 1 FROM v2_temp_retirement_executor_lock l WHERE l.singleton=1 AND l.lease_id=NEW.created_lease_id
     AND l.lease_expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))
 OR NOT EXISTS(SELECT 1 FROM v2_temp_retirement_authority a WHERE a.singleton=1 AND a.epoch=NEW.from_epoch)
 OR NEW.target_fence_seq!=COALESCE((SELECT fence_seq FROM v2_temp_retirement_fence_log ORDER BY fence_seq DESC LIMIT 1),0)
 OR NEW.target_chain_hash!=COALESCE((SELECT chain_hash FROM v2_temp_retirement_fence_log ORDER BY fence_seq DESC LIMIT 1),printf('%064d',0))
 OR json_extract(NEW.target_fence_json,'$.epoch') IS NOT NEW.to_epoch
 OR json_extract(NEW.target_fence_json,'$.fence_seq') IS NOT NEW.target_fence_seq
 OR json_extract(NEW.target_fence_json,'$.chain_hash') IS NOT NEW.target_chain_hash
 OR json_extract(NEW.target_fence_json,'$.state') IS NOT CASE NEW.kind WHEN 'rearm' THEN 'armed' ELSE 'disarmed' END
 OR (NEW.kind!='abandon_started' AND EXISTS(
     SELECT 1 FROM v2_temp_retirement_fence_log l WHERE l.fence_seq=NEW.target_fence_seq AND l.event_kind='abandon_started'
       AND NOT EXISTS(SELECT 1 FROM v2_temp_fence_transitions t WHERE t.target_fence_seq=l.fence_seq
           AND t.kind='abandon_started' AND t.completed_at_ms IS NOT NULL)))
BEGIN SELECT RAISE(ABORT,'V2 transition must bind the exact current fence log'); END;
CREATE TRIGGER v2_temp_abandonment_transition_exact BEFORE INSERT ON v2_temp_fence_transitions
WHEN NEW.kind='abandon_started' AND NOT EXISTS(
    SELECT 1 FROM v2_temp_retirement_fence_log l
    WHERE l.fence_seq=NEW.target_fence_seq AND l.chain_hash=NEW.target_chain_hash AND l.event_kind='abandon_started'
     AND json_extract(l.abandonment_json,'$.transition_id')=NEW.transition_id
     AND json_extract(l.abandonment_json,'$.audit_reason')=NEW.audit_reason
     AND json_extract(NEW.prior_fence_json,'$.state')='disarmed'
     AND json_extract(NEW.prior_fence_json,'$.epoch')=NEW.from_epoch
     AND json_extract(NEW.prior_fence_json,'$.fence_seq')=l.fence_seq-1
     AND json_extract(NEW.prior_fence_json,'$.chain_hash')=l.prev_chain
)
BEGIN SELECT RAISE(ABORT,'V2 abandonment requires the exact disarmed fence append'); END;
CREATE TRIGGER v2_temp_fence_transition_complete_only BEFORE UPDATE ON v2_temp_fence_transitions
WHEN NEW.transition_id IS NOT OLD.transition_id OR NEW.request_sha256_hex IS NOT OLD.request_sha256_hex
 OR NEW.kind IS NOT OLD.kind OR NEW.from_epoch IS NOT OLD.from_epoch OR NEW.to_epoch IS NOT OLD.to_epoch
 OR NEW.to_nonce_sha256_hex IS NOT OLD.to_nonce_sha256_hex OR NEW.prior_fence_json IS NOT OLD.prior_fence_json
 OR NEW.prior_etag IS NOT OLD.prior_etag OR NEW.target_fence_json IS NOT OLD.target_fence_json
 OR NEW.target_fence_seq IS NOT OLD.target_fence_seq OR NEW.target_chain_hash IS NOT OLD.target_chain_hash
 OR NEW.created_at_ms IS NOT OLD.created_at_ms OR NEW.audit_reason IS NOT OLD.audit_reason OR NEW.created_lease_id IS NOT OLD.created_lease_id
 OR OLD.completed_at_ms IS NOT NULL OR NEW.completed_at_ms IS NULL
 OR NOT EXISTS(SELECT 1 FROM v2_temp_retirement_executor_lock l WHERE l.singleton=1 AND l.lease_id=NEW.completed_lease_id
     AND l.lease_expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))
BEGIN SELECT RAISE(ABORT,'V2 fence transition may only complete once'); END;
-- This is also the recovery boundary for K4. The old start and its pinned
-- token remain immutable in the log, and no row leaves delete_started until
-- Control has acknowledged the abandonment's external disarmed CAS.
CREATE TRIGGER v2_temp_abandonment_complete_guard BEFORE UPDATE OF completed_at_ms ON v2_temp_fence_transitions
WHEN OLD.kind='abandon_started' AND NOT EXISTS(
  SELECT 1 FROM v2_temp_retirement_fence_log l JOIN v2_temp_copy_retirements r USING(attempt_id)
  WHERE l.fence_seq=OLD.target_fence_seq AND l.event_kind='abandon_started'
    AND r.fence_seq=l.abandoned_start_seq AND r.state IN ('delete_started','absent_confirmed')
    AND r.decision_digest_hex=json_extract(l.abandonment_json,'$.started_decision_digest_hex')
)
BEGIN SELECT RAISE(ABORT,'V2 abandonment completion requires the original started decision'); END;
CREATE VIEW v2_temp_retirement_abandonments AS
 SELECT l.attempt_id,l.fence_seq AS abandonment_fence_seq,l.abandoned_start_seq,
   json_extract(l.abandonment_json,'$.started_decision_digest_hex') AS decision_digest_hex,
   json_extract(l.abandonment_json,'$.token_grant_revision') AS previous_token_revision,
   t.completed_at_ms,l.abandonment_json
 FROM v2_temp_retirement_fence_log l JOIN v2_temp_fence_transitions t
   ON t.target_fence_seq=l.fence_seq AND t.transition_id=json_extract(l.abandonment_json,'$.transition_id')
 WHERE l.event_kind='abandon_started' AND t.kind='abandon_started' AND t.completed_at_ms IS NOT NULL;
CREATE TRIGGER v2_temp_abandonment_complete AFTER UPDATE OF completed_at_ms ON v2_temp_fence_transitions
WHEN NEW.kind='abandon_started' AND NEW.completed_at_ms IS NOT NULL
BEGIN
 UPDATE v2_temp_copy_retirements SET state='candidate',
   hold_epoch=NULL,policy_epoch=NULL,decision_digest_hex=NULL,retire_committed_at_ms=NULL,
   token_grant_revision=NULL,token_expires_at_ms=NULL,token_observed_at_ms=NULL,
   fence_seq=NULL,delete_started_at_ms=NULL
 WHERE state='delete_started' AND attempt_id=(SELECT attempt_id FROM v2_temp_retirement_fence_log WHERE fence_seq=NEW.target_fence_seq)
   AND fence_seq=(SELECT abandoned_start_seq FROM v2_temp_retirement_fence_log WHERE fence_seq=NEW.target_fence_seq);
END;
-- Preserve the K4 interlock atomically until the disposition is externally
-- acknowledged. The candidate after abandonment is not a resumed start.
CREATE TRIGGER v2_canary_refresh_no_live_retirement BEFORE INSERT ON credential_refresh_interlocks
WHEN NEW.sink_id='gdrive-canary' AND (
  EXISTS(SELECT 1 FROM v2_temp_copy_retirements WHERE state IN ('retire_committed','delete_started'))
  OR EXISTS(SELECT 1 FROM v2_temp_fence_transitions WHERE completed_at_ms IS NULL))
BEGIN SELECT RAISE(ABORT,'V2 canary refresh requires all retirement decisions settled and no pending fence transition'); END;
-- A canary refresh which may have reached Google is never abandoned by
-- merely closing K4. Recover the same operation with verified fresh consent.
-- Pre-dispatch aborts and all non-canary interlock semantics are unchanged.
CREATE TRIGGER v2_canary_refresh_no_postdispatch_abort BEFORE UPDATE OF phase ON credential_refresh_interlocks
WHEN OLD.sink_id='gdrive-canary' AND OLD.phase IN ('dispatched','staged','promoted') AND NEW.phase='fenced_aborted'
BEGIN SELECT RAISE(ABORT,'V2 dispatched canary refresh requires exact audited recovery'); END;
CREATE TABLE v2_temp_quarantine_resolutions (
    resolution_id TEXT PRIMARY KEY, attempt_id TEXT NOT NULL REFERENCES v2_temp_copy_retirements(attempt_id),
    decision_digest_hex TEXT NOT NULL UNIQUE, exact_identity_sha256_hex TEXT NOT NULL,
    observed_at_ms INTEGER NOT NULL, audit_reason TEXT NOT NULL
) WITHOUT ROWID;
CREATE TRIGGER v2_temp_quarantine_resolution_guard BEFORE INSERT ON v2_temp_quarantine_resolutions
WHEN NOT EXISTS(SELECT 1 FROM v2_temp_copy_retirements r WHERE r.attempt_id=NEW.attempt_id AND r.state='quarantined'
  AND r.decision_digest_hex=NEW.decision_digest_hex)
BEGIN SELECT RAISE(ABORT,'V2 quarantine resolution requires the exact quarantined decision'); END;
CREATE TABLE v2_temp_retirement_inspections (
    attempt_id TEXT PRIMARY KEY REFERENCES v2_temp_copy_retirements(attempt_id), inspected_at_ms INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TRIGGER v2_temp_retirement_inspection_forward BEFORE UPDATE ON v2_temp_retirement_inspections
WHEN NEW.attempt_id IS NOT OLD.attempt_id OR NEW.inspected_at_ms<OLD.inspected_at_ms
BEGIN SELECT RAISE(ABORT,'V2 retirement scheduling cursor must move forward'); END;

-- An acknowledged retained outcome closes only the old delete decision.
-- For published copies require a subsequent exact signed full verification
-- of every object under a newer K4 revision. Verification remains durable
-- through later audited refreshes; only the new drain and lookups need the
-- current token. Dead orphans retain the original dead-copy eligibility.
-- Never rebind a start or release occupancy for a retained object.
CREATE VIEW v2_temp_retirement_abandonment_unqualified AS
 SELECT b.attempt_id FROM v2_temp_retirement_abandonments b
 JOIN v2_temp_copy_retirements r USING(attempt_id)
 WHERE r.class!='dead_orphan' AND NOT EXISTS(
    SELECT 1 FROM credential_health h
    WHERE ((h.grant_id='gdrive-grant-1' AND h.sink_id='gdrive-canary')
      AND (h.account_id='gdrive-acct-1' AND h.endpoint_generation='gdrive-canary-eg1'))
      AND (h.grant_revision>b.previous_token_revision
      AND NOT EXISTS(SELECT 1 FROM v2_generation_object_plan p
        WHERE (p.dataset_id=r.dataset_id AND p.generation_seq=r.generation_seq)
          AND NOT EXISTS(SELECT 1 FROM v2_scrub_latest x
            JOIN credential_refresh_interlocks k ON k.grant_id=h.grant_id AND k.sink_id=h.sink_id
              AND k.account_id=h.account_id AND k.endpoint_generation=h.endpoint_generation
              AND k.phase='cleared' AND k.promoted_grant_revision=json_extract(x.grant_json,'$.payload.grant_revision')
            WHERE ((x.dataset_id=p.dataset_id AND x.generation_seq=p.generation_seq)
              AND (x.ordinal=p.ordinal AND x.mode='full'))
              AND ((x.outcome='ok' AND x.result_origin='signed_receipt')
              AND (x.issued_at_ms>b.completed_at_ms
              AND json_extract(x.grant_json,'$.payload.grant_revision') BETWEEN b.previous_token_revision+1 AND h.grant_revision))))));

-- Complete live hold/reference/protection matcher for attempt-key copies.
-- It is independent of retention ownership and never broadens 0124 authority.
CREATE VIEW v2_temp_retirement_eligibility AS
SELECT r.attempt_id,
 ((((a.late_write_window_ends_at_ms<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
       AND (NOT EXISTS (SELECT 1 FROM v2_attempt_pins p WHERE p.attempt_id=a.attempt_id AND p.released_at_ms IS NULL)
       AND NOT EXISTS (SELECT 1 FROM retention_holds h WHERE h.released_at_ms IS NULL
         AND (h.expires_at_ms IS NULL OR h.expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))
         AND (
           (h.scope_kind='global' AND h.scope_id='*')
           OR (h.scope_kind='dataset' AND h.scope_id=a.dataset_id)
           OR (h.scope_kind='artifact' AND (a.artifact_id IS NULL OR h.scope_id=a.artifact_id
             OR EXISTS(SELECT 1 FROM artifact_copies c WHERE c.object_key=a.physical_key AND c.artifact_id=h.scope_id)))
           OR (h.scope_kind='artifact_copy' AND (a.artifact_id IS NULL OR h.scope_id=a.artifact_copy_id
             OR EXISTS(SELECT 1 FROM artifact_copies c WHERE c.artifact_copy_id=h.scope_id
                   AND (c.object_key=a.physical_key OR c.artifact_id=a.artifact_id))
             OR (a.artifact_copy_id IS NULL AND NOT EXISTS(SELECT 1 FROM artifact_copies c WHERE c.artifact_copy_id=h.scope_id))))
           OR (h.scope_kind='task' AND (a.task_id IS NULL OR h.scope_id=a.task_id
             OR EXISTS(SELECT 1 FROM v2_copy_active_references ref WHERE ref.physical_key=r.physical_key AND ref.task_id=h.scope_id)
             OR EXISTS(SELECT 1 FROM artifact_copy_leases acl JOIN artifact_copies c USING(artifact_copy_id)
                 WHERE (c.object_key=r.physical_key OR c.artifact_copy_id=a.artifact_copy_id) AND acl.task_id=h.scope_id)))))))
       AND ((NOT EXISTS (SELECT 1 FROM v2_extended_holds h WHERE h.released_at_ms IS NULL AND (h.expires_at_ms IS NULL OR h.expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)) AND ((h.scope_kind='sink' AND h.scope_id='gdrive-canary') OR h.dataset_id IS NULL OR h.dataset_id=r.dataset_id OR h.target_physical_key=r.physical_key))
       AND NOT EXISTS (SELECT 1 FROM v2_admission_holds h WHERE h.cleared_at_ms IS NULL AND h.kind!='budget' AND (h.scope='global' OR h.dataset_id=r.dataset_id)))
       AND (NOT EXISTS (SELECT 1 FROM v2_copy_active_references ref WHERE ref.physical_key=r.physical_key AND ref.released_at_ms IS NULL)
       AND NOT EXISTS (SELECT 1 FROM artifact_copy_leases acl JOIN artifact_copies c USING(artifact_copy_id) WHERE (c.object_key=r.physical_key OR c.artifact_copy_id=a.artifact_copy_id) AND acl.released_at_ms IS NULL))))
       AND (((NOT EXISTS (SELECT 1 FROM materialization_obligations mo WHERE mo.state IN ('pending','claimed') AND mo.reference_key=r.physical_key)
       AND NOT EXISTS (SELECT 1 FROM artifact_copies c WHERE c.object_key=r.physical_key AND c.verification_state!='retired'))
       AND (NOT EXISTS (SELECT 1 FROM staging_copies c WHERE c.physical_key=r.physical_key AND c.incarnation_id=r.incarnation_id AND c.deletion_protection!=0)
       AND NOT EXISTS (SELECT 1 FROM ingest_copy_deletions c WHERE c.physical_key=r.physical_key AND c.incarnation_id=r.incarnation_id AND c.deletion_protection!=0)))
       AND ((EXISTS (SELECT 1 FROM dataset_active_policies dap JOIN policy_and_topology_revisions p ON p.record_kind='effective_dataset_policy' AND p.content_digest_hex=dap.active_policy_content_digest_hex WHERE dap.dataset_id=r.dataset_id AND json_extract(p.payload_json,'$.policy.retention.deletion_protection')=0)
       AND EXISTS (SELECT 1 FROM archive_generations_v2 g JOIN dataset_policy_activations act ON act.dataset_id=g.dataset_id AND act.activation_seq=g.activation_seq JOIN policy_and_topology_revisions p ON p.record_kind='effective_dataset_policy' AND p.content_digest_hex=act.policy_content_digest_hex WHERE g.dataset_id=r.dataset_id AND g.generation_seq=r.generation_seq AND json_extract(p.payload_json,'$.policy.retention.deletion_protection')=0))
       AND ((NOT EXISTS(SELECT 1 FROM dataset_policy_activations act JOIN policy_and_topology_revisions p
    ON p.record_kind='effective_dataset_policy' AND p.content_digest_hex=act.policy_content_digest_hex
    WHERE act.dataset_id=r.dataset_id AND json_extract(p.payload_json,'$.policy.retention.deletion_protection')=1)
    AND EXISTS (SELECT 1 FROM v2_canary_generation_escrow_live e WHERE e.dataset_id=r.dataset_id AND e.generation_seq=r.generation_seq)
    AND EXISTS (SELECT 1 FROM v2_canary_generation_live_sink e WHERE e.dataset_id=r.dataset_id AND e.generation_seq=r.generation_seq))
       AND NOT EXISTS (SELECT 1 FROM credential_refresh_interlocks c WHERE c.sink_id='gdrive-canary' AND c.phase NOT IN ('cleared','fenced_aborted'))))))
 ) AND NOT EXISTS(SELECT 1 FROM v2_temp_retirement_abandonment_unqualified b WHERE b.attempt_id=r.attempt_id) AS base_eligible,
 (r.class='dead_orphan' AND a.state='dead' AND a.late_write_window_ends_at_ms+660000<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
  AND NOT EXISTS (SELECT 1 FROM v2_publication_winners w WHERE w.winning_attempt_id=a.attempt_id OR (w.bucket=a.bucket AND w.physical_key=a.physical_key))
  AND NOT EXISTS (SELECT 1 FROM staging_copies WHERE physical_key=r.physical_key)
  AND NOT EXISTS (SELECT 1 FROM ingest_copy_deletions WHERE physical_key=r.physical_key)) AS dead_eligible,
 (r.class IN ('staging','ciphertext') AND a.state='published'
  AND EXISTS(SELECT 1 FROM v2_published_r2_identities i WHERE i.attempt_id=a.attempt_id AND i.bucket=r.bucket AND i.physical_key=r.physical_key
     AND i.incarnation_id=r.incarnation_id AND i.r2_etag=r.r2_etag AND i.encoded_bytes=r.encoded_bytes)
  AND EXISTS(SELECT 1 FROM v2_sink_publication_evidence e JOIN v2_seal_publication_evidence se ON se.attempt_id=e.seal_attempt_id
     JOIN v2_canary_qualifying_replica q ON q.dataset_id=e.dataset_id AND q.generation_seq=e.generation_seq
     WHERE ((e.dataset_id=r.dataset_id AND e.generation_seq=r.generation_seq)
       AND (e.ordinal=r.ordinal AND e.sink_id='gdrive-canary'))
       AND (((r.class='staging' AND se.staging_attempt_id=r.attempt_id) OR (r.class='ciphertext' AND se.attempt_id=r.attempt_id))
       AND (e.verified_at_ms+60000<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
       AND q.evidence_accepted_at_ms+60000<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)))
       AND NOT EXISTS(SELECT 1 FROM dataset_policy_activations act JOIN policy_and_topology_revisions p
           ON p.record_kind='effective_dataset_policy' AND p.content_digest_hex=act.policy_content_digest_hex
           WHERE act.dataset_id=r.dataset_id AND (
              json_extract(p.payload_json,'$.policy.retention.safety_delay_ms') IS NULL
              OR e.verified_at_ms+json_extract(p.payload_json,'$.policy.retention.safety_delay_ms')>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
              OR q.evidence_accepted_at_ms+json_extract(p.payload_json,'$.policy.retention.safety_delay_ms')>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))))
  AND NOT EXISTS(SELECT 1 FROM v2_generation_object_plan o WHERE o.dataset_id=r.dataset_id AND o.generation_seq=r.generation_seq
      AND NOT EXISTS(SELECT 1 FROM v2_scrub_latest x JOIN v2_replica_scrub_schedule s
          ON s.dataset_id=x.dataset_id AND s.generation_seq=x.generation_seq AND s.ordinal=x.ordinal
          WHERE x.dataset_id=o.dataset_id AND x.generation_seq=o.generation_seq AND x.ordinal=o.ordinal
          AND x.mode='full' AND x.outcome='ok' AND x.result_origin='signed_receipt'
          AND x.result_receipt_sha256_hex=s.last_full_receipt_sha256_hex
          AND x.verified_at_ms=s.last_full_at_ms AND x.verified_at_ms<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
          AND x.verified_at_ms+86400000>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)))
  AND NOT EXISTS(SELECT 1 FROM v2_scrub_latest x WHERE x.dataset_id=r.dataset_id AND x.generation_seq=r.generation_seq AND x.outcome IS NOT 'ok')
 ) AS published_eligible,
 (r.class!='ciphertext' OR NOT EXISTS (
    SELECT 1 FROM v2_write_attempts st JOIN v2_occupancy occ USING(attempt_id)
    WHERE st.dataset_id=r.dataset_id AND st.generation_seq=r.generation_seq
      AND st.attempt_kind='client_staging_upload' AND st.state='published'
      AND occ.released_at_ms IS NULL
 )) AS stage_order_ready,
 (NOT EXISTS (SELECT 1 FROM v2_generation_object_plan o WHERE o.dataset_id=r.dataset_id AND o.generation_seq=r.generation_seq AND NOT EXISTS (
      SELECT 1 FROM v2_scrub_current s WHERE s.dataset_id=o.dataset_id AND s.generation_seq=o.generation_seq AND s.ordinal=o.ordinal AND s.sink_id='gdrive-canary' AND s.last_lookup_outcome='ok'
       AND ((s.lookup_grant_revision=r.token_grant_revision AND s.last_lookup_at_ms>=r.retire_committed_at_ms+660000)
       AND (s.last_lookup_at_ms<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER) AND s.last_lookup_at_ms+1800000>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)))))) AS lookup_after_drain,
 (r.class='dead_orphan' OR EXISTS(SELECT 1 FROM credential_health h WHERE h.grant_id='gdrive-grant-1'
   AND h.sink_id='gdrive-canary' AND h.account_id='gdrive-acct-1' AND h.endpoint_generation='gdrive-canary-eg1'
   AND h.grant_revision=r.token_grant_revision AND r.token_expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)+60000)) AS token_live,
 (r.class='dead_orphan' OR EXISTS(SELECT 1 FROM credential_health h WHERE h.grant_id='gdrive-grant-1'
   AND h.sink_id='gdrive-canary' AND h.account_id='gdrive-acct-1' AND h.endpoint_generation='gdrive-canary-eg1'
   AND h.grant_revision=r.token_grant_revision AND r.token_expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)+600000)) AS lookup_token_live
FROM v2_temp_copy_retirements r JOIN v2_write_attempts a ON a.attempt_id=r.attempt_id;

CREATE TRIGGER v2_temp_retirement_insert_guard BEFORE INSERT ON v2_temp_copy_retirements
WHEN NEW.state!='candidate'
 OR (NEW.class='dead_orphan' AND EXISTS(SELECT 1 FROM v2_publication_winners WHERE winning_attempt_id=NEW.attempt_id OR (bucket=NEW.bucket AND physical_key=NEW.physical_key)))
 OR (NEW.class!='dead_orphan' AND NOT EXISTS(SELECT 1 FROM v2_published_r2_identities i WHERE i.attempt_id=NEW.attempt_id AND i.bucket=NEW.bucket AND i.physical_key=NEW.physical_key AND i.incarnation_id=NEW.incarnation_id AND i.r2_etag=NEW.r2_etag AND i.encoded_bytes=NEW.encoded_bytes))
 OR NOT EXISTS (SELECT 1 FROM v2_write_attempts a WHERE a.attempt_id=NEW.attempt_id AND a.dataset_id=NEW.dataset_id AND a.generation_seq=NEW.generation_seq AND a.logical_object_id=NEW.ordinal AND a.bucket=NEW.bucket AND a.physical_key=NEW.physical_key AND a.incarnation_id=NEW.incarnation_id
  AND ((NEW.class='dead_orphan' AND a.state='dead' AND a.attempt_kind IN ('client_staging_upload','crypto_seal_encrypt')) OR (a.state='published' AND ((NEW.class='staging' AND a.attempt_kind='client_staging_upload') OR (NEW.class='ciphertext' AND a.attempt_kind='crypto_seal_encrypt')))))
BEGIN SELECT RAISE(ABORT,'V2 temporary retirement requires exact candidate attempt'); END;
CREATE TRIGGER v2_temp_retirement_fsm BEFORE UPDATE ON v2_temp_copy_retirements
WHEN NEW.attempt_id IS NOT OLD.attempt_id OR NEW.dataset_id IS NOT OLD.dataset_id OR NEW.generation_seq IS NOT OLD.generation_seq OR NEW.ordinal IS NOT OLD.ordinal OR NEW.class IS NOT OLD.class
 OR NEW.bucket IS NOT OLD.bucket OR NEW.physical_key IS NOT OLD.physical_key OR NEW.incarnation_id IS NOT OLD.incarnation_id OR NEW.r2_etag IS NOT OLD.r2_etag OR NEW.encoded_bytes IS NOT OLD.encoded_bytes OR NEW.created_at_ms IS NOT OLD.created_at_ms
 OR NOT ((OLD.state='candidate' AND NEW.state='retire_committed') OR (OLD.state='retire_committed' AND NEW.state IN ('retire_committed','candidate','quarantined','delete_started')) OR (OLD.state='delete_started' AND NEW.state='absent_confirmed')
      OR (OLD.state='delete_started' AND NEW.state='candidate' AND EXISTS(SELECT 1 FROM v2_temp_retirement_abandonments b
        WHERE b.attempt_id=OLD.attempt_id AND b.abandoned_start_seq=OLD.fence_seq AND b.decision_digest_hex=OLD.decision_digest_hex))
      OR (OLD.state='quarantined' AND NEW.state='candidate' AND EXISTS(SELECT 1 FROM v2_temp_quarantine_resolutions q WHERE q.attempt_id=OLD.attempt_id AND q.decision_digest_hex=OLD.decision_digest_hex)))
 OR (OLD.state='delete_started' AND NEW.state!='candidate' AND (NEW.fence_seq IS NOT OLD.fence_seq OR NEW.decision_digest_hex IS NOT OLD.decision_digest_hex OR NEW.hold_epoch IS NOT OLD.hold_epoch OR NEW.policy_epoch IS NOT OLD.policy_epoch OR NEW.retire_committed_at_ms IS NOT OLD.retire_committed_at_ms OR NEW.delete_started_at_ms IS NOT OLD.delete_started_at_ms OR NEW.token_grant_revision IS NOT OLD.token_grant_revision
 OR NEW.token_expires_at_ms IS NOT OLD.token_expires_at_ms OR NEW.token_observed_at_ms IS NOT OLD.token_observed_at_ms))
BEGIN SELECT RAISE(ABORT,'V2 retirement immutable identity or irreversible delete_started transition'); END;
CREATE TRIGGER v2_temp_retirement_commit_guard BEFORE UPDATE ON v2_temp_copy_retirements
WHEN NEW.state='retire_committed' AND (
  EXISTS(SELECT 1 FROM v2_temp_fence_transitions WHERE completed_at_ms IS NULL)
  OR EXISTS(SELECT 1 FROM v2_temp_retirement_fence_log l WHERE l.attempt_id=NEW.attempt_id AND l.event_kind='delete_start'
      AND l.decision_digest_hex=NEW.decision_digest_hex)
  OR (NEW.class!='dead_orphan' AND (
       NEW.token_expires_at_ms<NEW.retire_committed_at_ms+3000000
       OR ABS(NEW.token_observed_at_ms-NEW.retire_committed_at_ms)>15000
       OR NOT EXISTS(SELECT 1 FROM credential_health h WHERE h.grant_id='gdrive-grant-1' AND h.sink_id='gdrive-canary'
           AND h.account_id='gdrive-acct-1' AND h.endpoint_generation='gdrive-canary-eg1' AND h.grant_revision=NEW.token_grant_revision)))
  OR
  ABS(NEW.retire_committed_at_ms-CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))>60000
  OR (OLD.state='retire_committed' AND NEW.hold_epoch=OLD.hold_epoch AND NEW.policy_epoch=OLD.policy_epoch)
  OR NEW.hold_epoch!=(SELECT hold_epoch FROM control_hold_state WHERE singleton=1) OR NEW.policy_epoch!=(SELECT policy_epoch FROM control_hold_state WHERE singleton=1)
  OR NOT EXISTS (SELECT 1 FROM v2_temp_retirement_eligibility e WHERE e.attempt_id=NEW.attempt_id AND e.base_eligible=1 AND e.stage_order_ready=1 AND (e.dead_eligible=1 OR e.published_eligible=1))
)
BEGIN SELECT RAISE(ABORT,'V2 retirement commit requires live exact eligibility and no pins'); END;
CREATE TRIGGER v2_temp_retirement_delete_start_guard BEFORE UPDATE ON v2_temp_copy_retirements
WHEN NEW.state='delete_started' AND (
  EXISTS(SELECT 1 FROM v2_temp_fence_transitions WHERE completed_at_ms IS NULL)
  OR NEW.decision_digest_hex IS NOT OLD.decision_digest_hex OR NEW.retire_committed_at_ms IS NOT OLD.retire_committed_at_ms
  OR NEW.hold_epoch IS NOT OLD.hold_epoch OR NEW.policy_epoch IS NOT OLD.policy_epoch
  OR NEW.token_grant_revision IS NOT OLD.token_grant_revision OR NEW.token_expires_at_ms IS NOT OLD.token_expires_at_ms
  OR NEW.token_observed_at_ms IS NOT OLD.token_observed_at_ms
  OR
  NEW.hold_epoch!=(SELECT hold_epoch FROM control_hold_state WHERE singleton=1) OR NEW.policy_epoch!=(SELECT policy_epoch FROM control_hold_state WHERE singleton=1)
  OR NEW.retire_committed_at_ms+660000>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
  OR NOT EXISTS (SELECT 1 FROM v2_temp_retirement_eligibility e WHERE e.attempt_id=NEW.attempt_id AND e.base_eligible=1 AND e.stage_order_ready=1 AND (e.dead_eligible=1 OR (e.published_eligible=1 AND e.lookup_after_drain=1 AND e.token_live=1)))
  OR NOT EXISTS (SELECT 1 FROM v2_temp_retirement_fence_log l WHERE l.fence_seq=NEW.fence_seq AND l.attempt_id=NEW.attempt_id
    AND l.decision_digest_hex=NEW.decision_digest_hex AND l.event_kind='delete_start'
    AND NOT EXISTS(SELECT 1 FROM v2_temp_retirement_fence_log b WHERE b.abandoned_start_seq=l.fence_seq))
  OR NOT EXISTS (SELECT 1 FROM v2_temp_retirement_executor_lock WHERE singleton=1 AND lease_id IS NOT NULL AND lease_expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))
)
BEGIN SELECT RAISE(ABORT,'V2 delete start requires current eligible drained decision and serialized fence log'); END;
CREATE TRIGGER v2_temp_retirement_pin_fence BEFORE INSERT ON v2_attempt_pins
WHEN EXISTS (SELECT 1 FROM v2_temp_copy_retirements r WHERE r.attempt_id=NEW.attempt_id
  AND (r.state IN ('retire_committed','delete_started','absent_confirmed')
      OR EXISTS(SELECT 1 FROM v2_temp_retirement_fence_log l WHERE l.attempt_id=r.attempt_id AND l.event_kind='delete_start')))
BEGIN SELECT RAISE(ABORT,'V2 temporary copy retirement fences new pins'); END;
CREATE TRIGGER v2_temp_retirement_log_sequence BEFORE INSERT ON v2_temp_retirement_fence_log
WHEN EXISTS(SELECT 1 FROM v2_temp_fence_transitions WHERE completed_at_ms IS NULL)
 OR NEW.fence_seq!=COALESCE((SELECT fence_seq+1 FROM v2_temp_retirement_fence_log ORDER BY fence_seq DESC LIMIT 1),1)
 OR NEW.prev_chain!=COALESCE((SELECT chain_hash FROM v2_temp_retirement_fence_log ORDER BY fence_seq DESC LIMIT 1),printf('%064d',0))
 OR NOT EXISTS (SELECT 1 FROM v2_temp_retirement_executor_lock WHERE singleton=1 AND lease_id=NEW.executor_lease_id
    AND lease_expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))
 OR (NEW.event_kind='delete_start' AND NOT EXISTS (SELECT 1 FROM v2_temp_copy_retirements r WHERE r.attempt_id=NEW.attempt_id AND r.state='retire_committed' AND r.decision_digest_hex=NEW.decision_digest_hex))
BEGIN SELECT RAISE(ABORT,'V2 retirement log must extend one exact committed decision'); END;
CREATE TRIGGER v2_temp_retirement_log_abandon_identity BEFORE INSERT ON v2_temp_retirement_fence_log
WHEN NEW.event_kind='abandon_started' AND NOT EXISTS(
 SELECT 1 FROM v2_temp_copy_retirements r JOIN v2_write_attempts a USING(attempt_id)
 JOIN v2_temp_retirement_fence_log start ON start.fence_seq=r.fence_seq AND start.attempt_id=r.attempt_id
 JOIN v2_occupancy o ON o.attempt_id=r.attempt_id
 WHERE r.attempt_id=NEW.attempt_id AND r.state='delete_started'
  AND start.event_kind='delete_start' AND start.decision_digest_hex=r.decision_digest_hex
  AND r.fence_seq=NEW.abandoned_start_seq
  AND ((r.class IN ('staging','ciphertext') AND a.state='published'
     AND r.token_expires_at_ms<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)+600000)
    OR (r.class='dead_orphan' AND a.state='dead'
      AND r.token_grant_revision IS NULL AND r.token_expires_at_ms IS NULL AND r.token_observed_at_ms IS NULL
      AND NOT EXISTS(SELECT 1 FROM v2_publication_winners w WHERE w.winning_attempt_id=a.attempt_id OR (w.bucket=a.bucket AND w.physical_key=a.physical_key))))
  AND a.late_write_window_ends_at_ms<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER) AND o.released_at_ms IS NULL
  AND json_extract(NEW.abandonment_json,'$.schema')='carrack-v2-temp-retirement-abandon/v1'
  AND json_extract(NEW.abandonment_json,'$.outcome')='retain'
  AND json_extract(NEW.abandonment_json,'$.attempt_id')=r.attempt_id
  AND json_extract(NEW.abandonment_json,'$.dataset_id')=r.dataset_id
  AND json_extract(NEW.abandonment_json,'$.generation_seq')=r.generation_seq
  AND json_extract(NEW.abandonment_json,'$.class')=r.class
  AND json_extract(NEW.abandonment_json,'$.bucket')=r.bucket
  AND json_extract(NEW.abandonment_json,'$.physical_key')=r.physical_key
  AND json_extract(NEW.abandonment_json,'$.incarnation_id')=r.incarnation_id
  AND json_extract(NEW.abandonment_json,'$.head.etag')=r.r2_etag
  AND json_extract(NEW.abandonment_json,'$.head.bytes')=r.encoded_bytes
  AND json_extract(NEW.abandonment_json,'$.started_decision_digest_hex')=r.decision_digest_hex
  AND json_extract(NEW.abandonment_json,'$.started_fence_seq')=r.fence_seq
  AND json_extract(NEW.abandonment_json,'$.token_grant_revision') IS r.token_grant_revision
  AND json_extract(NEW.abandonment_json,'$.token_expires_at_ms') IS r.token_expires_at_ms
  AND json_extract(NEW.abandonment_json,'$.token_observed_at_ms') IS r.token_observed_at_ms
  AND json_extract(NEW.abandonment_json,'$.observed_at_ms')=NEW.created_at_ms
  AND ABS(NEW.created_at_ms-CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))<=15000
)
BEGIN SELECT RAISE(ABORT,'V2 abandonment requires expired pinned token or unpinned dead orphan and exact present started identity'); END;
CREATE TRIGGER v2_temp_retirement_log_start AFTER INSERT ON v2_temp_retirement_fence_log
WHEN NEW.event_kind='delete_start'
BEGIN UPDATE v2_temp_copy_retirements SET state='delete_started',fence_seq=NEW.fence_seq,delete_started_at_ms=NEW.created_at_ms WHERE attempt_id=NEW.attempt_id; END;


CREATE TRIGGER v2_occupancy_confirmed_absence_guard BEFORE UPDATE OF released_at_ms ON v2_occupancy
WHEN NEW.released_at_ms IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM v2_temp_copy_retirements r JOIN v2_write_attempts a ON a.attempt_id=r.attempt_id
    WHERE r.attempt_id=NEW.attempt_id AND r.state='absent_confirmed'
      AND r.bucket=NEW.bucket AND r.physical_key=NEW.physical_key AND r.incarnation_id=NEW.incarnation_id
      AND NEW.released_at_ms>=r.absent_confirmed_at_ms AND NEW.released_at_ms>=a.late_write_window_ends_at_ms
      AND ((r.class!='dead_orphan' AND NEW.absence_evidence_sha256_hex=r.absence_evidence_sha256_hex)
          OR (r.class='dead_orphan' AND NEW.released_at_ms>a.late_write_window_ends_at_ms+86400000))
)
BEGIN SELECT RAISE(ABORT,'V2 occupancy release requires exact confirmed absence and late-write/lifecycle drain'); END;
CREATE TRIGGER v2_scrub_schedule_exact_sink_evidence BEFORE INSERT ON v2_replica_scrub_schedule
WHEN NEW.last_lookup_at_ms IS NOT NULL OR NEW.last_lookup_outcome IS NOT NULL OR NEW.last_lookup_receipt_sha256_hex IS NOT NULL
 OR NEW.last_full_at_ms IS NOT NULL OR NEW.last_full_outcome IS NOT NULL OR NEW.last_full_receipt_sha256_hex IS NOT NULL
 OR NOT EXISTS (SELECT 1 FROM v2_sink_publication_evidence e JOIN archive_generations_v2 g ON g.dataset_id=e.dataset_id AND g.generation_seq=e.generation_seq
    WHERE e.attempt_id=NEW.sink_attempt_id AND e.dataset_id=NEW.dataset_id AND e.generation_seq=NEW.generation_seq AND e.ordinal=NEW.ordinal
      AND e.sink_id=NEW.sink_id AND e.endpoint_generation=NEW.endpoint_generation AND e.provider_file_id=NEW.provider_file_id AND e.head_revision_id=NEW.head_revision_id AND g.state='committed'
      AND NEW.next_lookup_at_ms=g.committed_at_ms+604800000 AND NEW.next_full_at_ms=g.committed_at_ms+2592000000)
BEGIN SELECT RAISE(ABORT,'V2 scrub schedule must bind exact committed sink evidence'); END;
CREATE TRIGGER v2_scrub_schedule_no_replace BEFORE INSERT ON v2_replica_scrub_schedule
WHEN EXISTS (SELECT 1 FROM v2_replica_scrub_schedule s WHERE s.sink_attempt_id=NEW.sink_attempt_id OR (s.dataset_id=NEW.dataset_id AND s.generation_seq=NEW.generation_seq AND s.ordinal=NEW.ordinal AND s.sink_id=NEW.sink_id AND s.endpoint_generation=NEW.endpoint_generation))
BEGIN SELECT RAISE(ABORT,'V2 scrub schedule cannot be replaced'); END;
CREATE TRIGGER v2_scrub_schedule_no_delete BEFORE DELETE ON v2_replica_scrub_schedule
BEGIN SELECT RAISE(ABORT,'V2 scrub pinned schedule is durable'); END;
CREATE TRIGGER v2_temp_authority_epoch_advance BEFORE UPDATE ON v2_temp_retirement_authority
WHEN NEW.singleton IS NOT OLD.singleton OR NEW.epoch<=OLD.epoch
 OR NOT EXISTS(SELECT 1 FROM v2_temp_fence_transitions t WHERE t.completed_at_ms IS NULL AND t.kind='rearm'
     AND t.from_epoch=OLD.epoch AND t.to_epoch=NEW.epoch AND t.to_nonce_sha256_hex=NEW.nonce_sha256_hex)
BEGIN SELECT RAISE(ABORT,'V2 retirement authority epoch must advance'); END;
CREATE TRIGGER v2_temp_authority_no_replace BEFORE INSERT ON v2_temp_retirement_authority
WHEN EXISTS (SELECT 1 FROM v2_temp_retirement_authority)
BEGIN SELECT RAISE(ABORT,'V2 retirement authority cannot be replaced'); END;
CREATE TRIGGER v2_temp_authority_no_delete BEFORE DELETE ON v2_temp_retirement_authority
BEGIN SELECT RAISE(ABORT,'V2 retirement authority is durable'); END;
CREATE TRIGGER v2_temp_lock_bounded BEFORE UPDATE ON v2_temp_retirement_executor_lock
WHEN NEW.singleton IS NOT OLD.singleton
 OR (NEW.lease_id IS NOT NULL AND (
   NEW.lease_expires_at_ms<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
   OR NEW.lease_expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)+120000
   OR NEW.free_since_ms!=0
   OR (OLD.lease_id IS NOT NULL AND OLD.lease_expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))))
 OR (NEW.lease_id IS NULL AND (NEW.lease_expires_at_ms!=0 OR NEW.free_since_ms<OLD.free_since_ms))
BEGIN SELECT RAISE(ABORT,'V2 retirement executor lock requires bounded fresh lease'); END;
CREATE TRIGGER v2_temp_lock_no_replace BEFORE INSERT ON v2_temp_retirement_executor_lock
WHEN EXISTS (SELECT 1 FROM v2_temp_retirement_executor_lock)
BEGIN SELECT RAISE(ABORT,'V2 retirement lock cannot be replaced'); END;
CREATE TRIGGER v2_temp_lock_no_delete BEFORE DELETE ON v2_temp_retirement_executor_lock
BEGIN SELECT RAISE(ABORT,'V2 retirement lock is durable'); END;

-- Class C permanent compact authority and evidence.
CREATE TRIGGER v2_generation_object_plan_no_delete BEFORE DELETE ON v2_generation_object_plan
BEGIN SELECT RAISE(ABORT,'v2_generation_object_plan is permanent'); END;
CREATE TRIGGER v2_generation_signing_keys_no_delete BEFORE DELETE ON v2_generation_signing_keys
BEGIN SELECT RAISE(ABORT,'v2_generation_signing_keys is permanent'); END;
CREATE TRIGGER v2_stage_task_specs_no_delete BEFORE DELETE ON v2_stage_task_specs
BEGIN SELECT RAISE(ABORT,'v2_stage_task_specs is permanent'); END;
CREATE TRIGGER v2_seal_publication_evidence_no_delete BEFORE DELETE ON v2_seal_publication_evidence
BEGIN SELECT RAISE(ABORT,'v2_seal_publication_evidence is permanent'); END;
CREATE TRIGGER v2_sink_publication_evidence_no_delete BEFORE DELETE ON v2_sink_publication_evidence
BEGIN SELECT RAISE(ABORT,'v2_sink_publication_evidence is permanent'); END;
CREATE TRIGGER v2_canary_grant_sources_no_delete BEFORE DELETE ON v2_canary_grant_sources
BEGIN SELECT RAISE(ABORT,'v2_canary_grant_sources is permanent'); END;
CREATE TRIGGER v2_generation_commit_attestations_no_delete BEFORE DELETE ON v2_generation_commit_attestations
BEGIN SELECT RAISE(ABORT,'v2_generation_commit_attestations is permanent'); END;
CREATE TRIGGER v2_keyring_audits_no_delete BEFORE DELETE ON v2_keyring_audits
BEGIN SELECT RAISE(ABORT,'v2_keyring_audits is permanent'); END;
CREATE TRIGGER v2_spend_ledger_no_delete BEFORE DELETE ON v2_spend_ledger
BEGIN SELECT RAISE(ABORT,'v2_spend_ledger is permanent'); END;
CREATE TRIGGER v2_staging_upload_sessions_no_delete BEFORE DELETE ON v2_staging_upload_sessions
BEGIN SELECT RAISE(ABORT,'v2_staging_upload_sessions is permanent'); END;
CREATE TRIGGER v2_temp_retirement_fence_log_no_delete BEFORE DELETE ON v2_temp_retirement_fence_log
BEGIN SELECT RAISE(ABORT,'v2_temp_retirement_fence_log is permanent'); END;
CREATE TRIGGER v2_admission_holds_no_delete BEFORE DELETE ON v2_admission_holds
BEGIN SELECT RAISE(ABORT,'v2_admission_holds is permanent'); END;
CREATE TRIGGER v2_occupancy_no_delete BEFORE DELETE ON v2_occupancy
BEGIN SELECT RAISE(ABORT,'v2_occupancy is permanent'); END;
CREATE TRIGGER v2_scrub_executions_no_delete BEFORE DELETE ON v2_scrub_executions
BEGIN SELECT RAISE(ABORT,'v2_scrub_executions is permanent'); END;
CREATE TRIGGER v2_temp_copy_retirements_no_delete BEFORE DELETE ON v2_temp_copy_retirements
BEGIN SELECT RAISE(ABORT,'v2_temp_copy_retirements is permanent'); END;
CREATE TRIGGER v2_generation_object_plan_no_update BEFORE UPDATE ON v2_generation_object_plan
BEGIN SELECT RAISE(ABORT,'v2_generation_object_plan is immutable'); END;
CREATE TRIGGER v2_generation_signing_keys_no_update BEFORE UPDATE ON v2_generation_signing_keys
BEGIN SELECT RAISE(ABORT,'v2_generation_signing_keys is immutable'); END;
CREATE TRIGGER v2_stage_task_specs_no_update BEFORE UPDATE ON v2_stage_task_specs
BEGIN SELECT RAISE(ABORT,'v2_stage_task_specs is immutable'); END;
CREATE TRIGGER v2_seal_publication_evidence_no_update BEFORE UPDATE ON v2_seal_publication_evidence
BEGIN SELECT RAISE(ABORT,'v2_seal_publication_evidence is immutable'); END;
CREATE TRIGGER v2_sink_publication_evidence_no_update BEFORE UPDATE ON v2_sink_publication_evidence
BEGIN SELECT RAISE(ABORT,'v2_sink_publication_evidence is immutable'); END;
CREATE TRIGGER v2_canary_grant_sources_no_update BEFORE UPDATE ON v2_canary_grant_sources
BEGIN SELECT RAISE(ABORT,'v2_canary_grant_sources is immutable'); END;
CREATE TRIGGER v2_generation_commit_attestations_no_update BEFORE UPDATE ON v2_generation_commit_attestations
BEGIN SELECT RAISE(ABORT,'v2_generation_commit_attestations is immutable'); END;
CREATE TRIGGER v2_keyring_audits_no_update BEFORE UPDATE ON v2_keyring_audits
BEGIN SELECT RAISE(ABORT,'v2_keyring_audits is immutable'); END;
CREATE TRIGGER v2_spend_ledger_no_update BEFORE UPDATE ON v2_spend_ledger
BEGIN SELECT RAISE(ABORT,'v2_spend_ledger is immutable'); END;
CREATE TRIGGER v2_staging_upload_sessions_no_update BEFORE UPDATE ON v2_staging_upload_sessions
BEGIN SELECT RAISE(ABORT,'v2_staging_upload_sessions is immutable'); END;
CREATE TRIGGER v2_temp_retirement_fence_log_no_update BEFORE UPDATE ON v2_temp_retirement_fence_log
BEGIN SELECT RAISE(ABORT,'v2_temp_retirement_fence_log is immutable'); END;
CREATE TRIGGER v2_generation_object_plan_no_replace BEFORE INSERT ON v2_generation_object_plan
WHEN EXISTS (SELECT 1 FROM v2_generation_object_plan WHERE dataset_id=NEW.dataset_id AND generation_seq=NEW.generation_seq AND ordinal=NEW.ordinal)
BEGIN SELECT RAISE(ABORT,'v2_generation_object_plan rejects replacement'); END;
CREATE TRIGGER v2_generation_signing_keys_no_replace BEFORE INSERT ON v2_generation_signing_keys
WHEN EXISTS (SELECT 1 FROM v2_generation_signing_keys WHERE dataset_id=NEW.dataset_id AND generation_seq=NEW.generation_seq)
BEGIN SELECT RAISE(ABORT,'v2_generation_signing_keys rejects replacement'); END;
CREATE TRIGGER v2_stage_task_specs_no_replace BEFORE INSERT ON v2_stage_task_specs
WHEN EXISTS (SELECT 1 FROM v2_stage_task_specs WHERE task_id=NEW.task_id)
BEGIN SELECT RAISE(ABORT,'v2_stage_task_specs rejects replacement'); END;
CREATE TRIGGER v2_seal_publication_evidence_no_replace BEFORE INSERT ON v2_seal_publication_evidence
WHEN EXISTS (SELECT 1 FROM v2_seal_publication_evidence WHERE attempt_id=NEW.attempt_id)
BEGIN SELECT RAISE(ABORT,'v2_seal_publication_evidence rejects replacement'); END;
CREATE TRIGGER v2_sink_publication_evidence_no_replace BEFORE INSERT ON v2_sink_publication_evidence
WHEN EXISTS (SELECT 1 FROM v2_sink_publication_evidence WHERE attempt_id=NEW.attempt_id OR (dataset_id=NEW.dataset_id AND generation_seq=NEW.generation_seq AND ordinal=NEW.ordinal AND sink_id=NEW.sink_id AND endpoint_generation=NEW.endpoint_generation))
BEGIN SELECT RAISE(ABORT,'v2_sink_publication_evidence rejects replacement'); END;
CREATE TRIGGER v2_canary_grant_sources_no_replace BEFORE INSERT ON v2_canary_grant_sources
WHEN EXISTS (SELECT 1 FROM v2_canary_grant_sources WHERE attempt_id=NEW.attempt_id)
BEGIN SELECT RAISE(ABORT,'v2_canary_grant_sources rejects replacement'); END;
CREATE TRIGGER v2_generation_commit_attestations_no_replace BEFORE INSERT ON v2_generation_commit_attestations
WHEN EXISTS (SELECT 1 FROM v2_generation_commit_attestations WHERE (dataset_id=NEW.dataset_id AND generation_seq=NEW.generation_seq) OR proof_id=NEW.proof_id)
BEGIN SELECT RAISE(ABORT,'v2_generation_commit_attestations rejects replacement'); END;
CREATE TRIGGER v2_keyring_audits_no_replace BEFORE INSERT ON v2_keyring_audits
WHEN EXISTS (SELECT 1 FROM v2_keyring_audits WHERE audit_id=NEW.audit_id)
BEGIN SELECT RAISE(ABORT,'v2_keyring_audits rejects replacement'); END;
CREATE TRIGGER v2_spend_ledger_no_replace BEFORE INSERT ON v2_spend_ledger
WHEN EXISTS (SELECT 1 FROM v2_spend_ledger WHERE entry_id=NEW.entry_id OR (entry_kind=NEW.entry_kind AND ((NEW.entry_kind='generation_estimate' AND dataset_id=NEW.dataset_id AND generation_seq=NEW.generation_seq) OR (NEW.entry_kind='daily_actual' AND utc_day=NEW.utc_day AND sample_sha256_hex=NEW.sample_sha256_hex))))
BEGIN SELECT RAISE(ABORT,'v2_spend_ledger rejects replacement'); END;
CREATE TRIGGER v2_staging_upload_sessions_no_replace BEFORE INSERT ON v2_staging_upload_sessions
WHEN EXISTS (SELECT 1 FROM v2_staging_upload_sessions WHERE attempt_id=NEW.attempt_id OR (bucket=NEW.bucket AND physical_key=NEW.physical_key AND upload_id=NEW.upload_id))
BEGIN SELECT RAISE(ABORT,'v2_staging_upload_sessions rejects replacement'); END;
CREATE TRIGGER v2_temp_retirement_fence_log_no_replace BEFORE INSERT ON v2_temp_retirement_fence_log
WHEN EXISTS (SELECT 1 FROM v2_temp_retirement_fence_log WHERE fence_seq=NEW.fence_seq
 OR (attempt_id=NEW.attempt_id AND decision_digest_hex=NEW.decision_digest_hex)
 OR abandoned_start_seq=NEW.abandoned_start_seq)
BEGIN SELECT RAISE(ABORT,'v2_temp_retirement_fence_log rejects replacement'); END;
CREATE TRIGGER v2_admission_holds_no_replace BEFORE INSERT ON v2_admission_holds
WHEN EXISTS (SELECT 1 FROM v2_admission_holds WHERE hold_id=NEW.hold_id OR (kind=NEW.kind AND scope=NEW.scope AND dataset_id IS NEW.dataset_id AND cleared_at_ms IS NULL AND NEW.cleared_at_ms IS NULL))
BEGIN SELECT RAISE(ABORT,'v2_admission_holds rejects replacement'); END;
CREATE TRIGGER v2_occupancy_no_replace BEFORE INSERT ON v2_occupancy
WHEN EXISTS (SELECT 1 FROM v2_occupancy WHERE attempt_id=NEW.attempt_id)
BEGIN SELECT RAISE(ABORT,'v2_occupancy rejects replacement'); END;
CREATE TRIGGER v2_scrub_executions_no_replace BEFORE INSERT ON v2_scrub_executions
WHEN EXISTS (SELECT 1 FROM v2_scrub_executions WHERE scrub_id=NEW.scrub_id)
BEGIN SELECT RAISE(ABORT,'v2_scrub_executions rejects replacement'); END;
CREATE TRIGGER v2_temp_copy_retirements_no_replace BEFORE INSERT ON v2_temp_copy_retirements
WHEN EXISTS (SELECT 1 FROM v2_temp_copy_retirements WHERE attempt_id=NEW.attempt_id)
BEGIN SELECT RAISE(ABORT,'v2_temp_copy_retirements rejects replacement'); END;

-- Additional list-price meters in B4; existing rows remain unknown.
ALTER TABLE v2_cf_cost_perf_rollups ADD COLUMN do_duration_gb_ms INTEGER CHECK (do_duration_gb_ms IS NULL OR (typeof(do_duration_gb_ms)='integer' AND do_duration_gb_ms>=0));
ALTER TABLE v2_cf_cost_perf_rollups ADD COLUMN d1_storage_byte_months INTEGER CHECK (d1_storage_byte_months IS NULL OR (typeof(d1_storage_byte_months)='integer' AND d1_storage_byte_months>=0));
ALTER TABLE v2_cf_cost_perf_rollups ADD COLUMN do_rows_read INTEGER CHECK (do_rows_read IS NULL OR (typeof(do_rows_read)='integer' AND do_rows_read>=0));
ALTER TABLE v2_cf_cost_perf_rollups ADD COLUMN do_rows_written INTEGER CHECK (do_rows_written IS NULL OR (typeof(do_rows_written)='integer' AND do_rows_written>=0));
ALTER TABLE v2_cf_cost_perf_rollups ADD COLUMN do_storage_byte_months INTEGER CHECK (do_storage_byte_months IS NULL OR (typeof(do_storage_byte_months)='integer' AND do_storage_byte_months>=0));
ALTER TABLE v2_cf_cost_perf_rollups ADD COLUMN log_ingested_bytes INTEGER CHECK (log_ingested_bytes IS NULL OR (typeof(log_ingested_bytes)='integer' AND log_ingested_bytes>=0));
ALTER TABLE v2_cf_cost_perf_rollups ADD COLUMN log_retained_byte_days INTEGER CHECK (log_retained_byte_days IS NULL OR (typeof(log_retained_byte_days)='integer' AND log_retained_byte_days>=0));
ALTER TABLE v2_cf_cost_perf_rollups ADD COLUMN r2_egress_bytes INTEGER CHECK (r2_egress_bytes IS NULL OR (typeof(r2_egress_bytes)='integer' AND r2_egress_bytes>=0));

CREATE TRIGGER v2_admission_hold_observations_no_update BEFORE UPDATE ON v2_admission_hold_observations
BEGIN SELECT RAISE(ABORT,'v2_admission_hold_observations evidence is immutable'); END;

CREATE TRIGGER v2_admission_hold_observations_no_delete BEFORE DELETE ON v2_admission_hold_observations
BEGIN SELECT RAISE(ABORT,'v2_admission_hold_observations evidence is immutable'); END;

CREATE TRIGGER v2_admission_hold_observations_no_replace BEFORE INSERT ON v2_admission_hold_observations
WHEN EXISTS(SELECT 1 FROM v2_admission_hold_observations WHERE observation_id=NEW.observation_id)
BEGIN SELECT RAISE(ABORT,'v2_admission_hold_observations evidence is immutable'); END;

CREATE TRIGGER v2_generation_escrow_bindings_no_update BEFORE UPDATE ON v2_generation_escrow_bindings
BEGIN SELECT RAISE(ABORT,'v2_generation_escrow_bindings evidence is immutable'); END;

CREATE TRIGGER v2_generation_escrow_bindings_no_delete BEFORE DELETE ON v2_generation_escrow_bindings
BEGIN SELECT RAISE(ABORT,'v2_generation_escrow_bindings evidence is immutable'); END;

CREATE TRIGGER v2_generation_escrow_bindings_no_replace BEFORE INSERT ON v2_generation_escrow_bindings
WHEN EXISTS(SELECT 1 FROM v2_generation_escrow_bindings WHERE dataset_id=NEW.dataset_id AND generation_seq=NEW.generation_seq)
BEGIN SELECT RAISE(ABORT,'v2_generation_escrow_bindings evidence is immutable'); END;

CREATE TRIGGER v2_canary_drill_evidence_no_update BEFORE UPDATE ON v2_canary_drill_evidence
BEGIN SELECT RAISE(ABORT,'V2 canary drill evidence is immutable'); END;

CREATE TRIGGER v2_canary_drill_evidence_no_delete BEFORE DELETE ON v2_canary_drill_evidence
BEGIN SELECT RAISE(ABORT,'V2 canary drill evidence is immutable'); END;

CREATE TRIGGER v2_canary_drill_evidence_no_replace BEFORE INSERT ON v2_canary_drill_evidence
WHEN EXISTS(SELECT 1 FROM v2_canary_drill_evidence WHERE receipt_id=NEW.receipt_id OR run_id=NEW.run_id OR online_consent_id=NEW.online_consent_id OR offline_evidence_sha256_hex=NEW.offline_evidence_sha256_hex)
BEGIN SELECT RAISE(ABORT,'V2 canary drill evidence is immutable'); END;

CREATE TRIGGER v2_temp_fence_transitions_no_delete BEFORE DELETE ON v2_temp_fence_transitions
BEGIN SELECT RAISE(ABORT,'v2_temp_fence_transitions is durable'); END;

CREATE TRIGGER v2_temp_fence_transitions_no_replace BEFORE INSERT ON v2_temp_fence_transitions
WHEN EXISTS(SELECT 1 FROM v2_temp_fence_transitions WHERE transition_id=NEW.transition_id)
BEGIN SELECT RAISE(ABORT,'v2_temp_fence_transitions is durable'); END;

CREATE TRIGGER v2_temp_quarantine_resolutions_no_update BEFORE UPDATE ON v2_temp_quarantine_resolutions
BEGIN SELECT RAISE(ABORT,'v2_temp_quarantine_resolutions is durable'); END;

CREATE TRIGGER v2_temp_quarantine_resolutions_no_delete BEFORE DELETE ON v2_temp_quarantine_resolutions
BEGIN SELECT RAISE(ABORT,'v2_temp_quarantine_resolutions is durable'); END;

CREATE TRIGGER v2_temp_quarantine_resolutions_no_replace BEFORE INSERT ON v2_temp_quarantine_resolutions
WHEN EXISTS(SELECT 1 FROM v2_temp_quarantine_resolutions WHERE resolution_id=NEW.resolution_id OR decision_digest_hex=NEW.decision_digest_hex)
BEGIN SELECT RAISE(ABORT,'v2_temp_quarantine_resolutions is durable'); END;

CREATE TRIGGER v2_temp_retirement_inspections_no_delete BEFORE DELETE ON v2_temp_retirement_inspections
BEGIN SELECT RAISE(ABORT,'v2_temp_retirement_inspections is durable'); END;

CREATE TRIGGER v2_temp_retirement_inspections_no_replace BEFORE INSERT ON v2_temp_retirement_inspections
WHEN EXISTS(SELECT 1 FROM v2_temp_retirement_inspections WHERE attempt_id=NEW.attempt_id)
BEGIN SELECT RAISE(ABORT,'v2_temp_retirement_inspections is durable'); END;
