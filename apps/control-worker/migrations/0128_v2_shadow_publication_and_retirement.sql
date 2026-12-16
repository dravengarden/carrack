-- The D1 committed head is not discoverable until a separate verified
-- create-only marker and identical signed metadata exports in both pinned
-- custody domains exist. No old canary marker/drill/fence authority is used.
CREATE TABLE v2_shadow_marker_intents (
    reservation_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_generations(reservation_id),
    commit_attestation_sha256_hex TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE v2_shadow_marker_plans (
    reservation_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_marker_intents(reservation_id),
    schema_id TEXT NOT NULL CHECK(schema_id='carrack-v2-shadow-commit-marker/v1'),
    marker_sha256_hex TEXT NOT NULL CHECK(length(marker_sha256_hex)=64 AND marker_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    plaintext_bytes INTEGER NOT NULL CHECK(plaintext_bytes BETWEEN 1 AND 2097152),
    ciphertext_bytes INTEGER NOT NULL CHECK(ciphertext_bytes=64+plaintext_bytes+16*((plaintext_bytes+1048559)/1048560)),
    key_id TEXT NOT NULL,
    signer_key_id TEXT NOT NULL,
    signature_b64 TEXT NOT NULL CHECK(length(signature_b64)=88),
    frozen_at_ms INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE v2_shadow_marker_evidence (
    reservation_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_marker_plans(reservation_id),
    copy_attempt_id TEXT NOT NULL UNIQUE REFERENCES v2_shadow_attempts(attempt_id),
    sink_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    endpoint_generation TEXT NOT NULL,
    grant_revision INTEGER NOT NULL CHECK(grant_revision>0),
    provider_file_id TEXT NOT NULL CHECK(length(provider_file_id)>0),
    head_revision_id TEXT NOT NULL CHECK(length(head_revision_id)>0),
    parent_id TEXT NOT NULL,
    object_name TEXT NOT NULL,
    encoded_bytes INTEGER NOT NULL CHECK(encoded_bytes BETWEEN 1 AND 2097264),
    cipher_sha256_hex TEXT NOT NULL CHECK(length(cipher_sha256_hex)=64 AND cipher_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    receipt_sha256_hex TEXT NOT NULL CHECK(length(receipt_sha256_hex)=64 AND receipt_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    verified_at_ms INTEGER NOT NULL,
    UNIQUE(account_id,provider_file_id),
    UNIQUE(account_id,parent_id,object_name)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER v2_shadow_marker_intent_guard BEFORE INSERT ON v2_shadow_marker_intents
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_generations g JOIN v2_shadow_commit_attestations c USING(reservation_id)
 WHERE g.reservation_id=NEW.reservation_id AND g.state='committed' AND c.commit_attestation_sha256_hex=NEW.commit_attestation_sha256_hex
   AND g.terminal_at_ms=NEW.created_at_ms)
BEGIN SELECT RAISE(ABORT,'shadow marker intent requires exact committed attestation'); END;
CREATE TRIGGER v2_shadow_marker_plan_guard BEFORE INSERT ON v2_shadow_marker_plans
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_marker_intents i JOIN v2_shadow_generations g USING(reservation_id)
 JOIN v2_shadow_generation_signing_keys k USING(reservation_id)
 JOIN v2_shadow_generation_escrow_bindings b USING(reservation_id)
 JOIN v2_shadow_keyring_audits a ON a.audit_id=b.audit_id
 WHERE i.reservation_id=NEW.reservation_id AND g.state='committed' AND k.signer_key_id=NEW.signer_key_id
   AND NEW.key_id IN (SELECT value FROM json_each(a.key_ids_json)) AND NEW.frozen_at_ms>=i.created_at_ms)
BEGIN SELECT RAISE(ABORT,'shadow marker requires frozen signer/key and committed intent'); END;
CREATE TRIGGER v2_shadow_marker_evidence_guard BEFORE INSERT ON v2_shadow_marker_evidence
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_marker_plans p JOIN v2_shadow_generations g USING(reservation_id)
 JOIN v2_shadow_policy_activations a USING(enrollment_id,activation_seq)
 JOIN v2_shadow_fresh_sink s USING(enrollment_id,activation_seq)
 JOIN v2_shadow_attempts x ON x.attempt_id=NEW.copy_attempt_id AND x.reservation_id=g.reservation_id
 WHERE p.reservation_id=NEW.reservation_id AND g.state='committed' AND x.kind='marker_copy'
   AND x.state='verified' AND x.plan_binding_digest_hex=p.marker_sha256_hex
   AND a.sink_id=NEW.sink_id AND a.account_id=NEW.account_id AND a.endpoint_generation=NEW.endpoint_generation
   AND s.grant_revision=NEW.grant_revision AND a.root_folder_id=NEW.parent_id
   AND NEW.object_name=a.object_prefix||'gen-'||g.generation_seq||'-'||g.reserved_checkpoint_sha256||'-att-'||x.attempt_id||'.committed.enc'
   AND x.physical_key=NEW.object_name AND p.ciphertext_bytes=NEW.encoded_bytes AND NEW.verified_at_ms>=x.terminal_at_ms)
 OR ABS(NEW.verified_at_ms-CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))>60000
BEGIN SELECT RAISE(ABORT,'shadow marker evidence requires exact verified attempt-qualified remote revision'); END;

-- Marker publication releases only the unused allowance, never the
-- physical occupancy. Invalidate pre-publication capacity snapshots.
CREATE TRIGGER v2_shadow_marker_capacity_advance AFTER INSERT ON v2_shadow_marker_evidence
BEGIN UPDATE v2_shadow_capacity_revision SET revision=revision+1 WHERE singleton=1; END;

CREATE TABLE v2_shadow_marker_verifications (
    verification_id TEXT PRIMARY KEY NOT NULL,
    reservation_id TEXT NOT NULL REFERENCES v2_shadow_marker_evidence(reservation_id),
    provider_file_id TEXT NOT NULL,
    head_revision_id TEXT NOT NULL,
    encoded_bytes INTEGER NOT NULL,
    cipher_sha256_hex TEXT NOT NULL,
    grant_revision INTEGER NOT NULL CHECK(grant_revision>0),
    verified_at_ms INTEGER NOT NULL,
    receipt_sha256_hex TEXT NOT NULL CHECK(length(receipt_sha256_hex)=64 AND receipt_sha256_hex NOT GLOB '*[^0-9a-f]*')
) STRICT, WITHOUT ROWID;
CREATE INDEX v2_shadow_marker_verification_due ON v2_shadow_marker_verifications(reservation_id,verified_at_ms DESC);
CREATE TRIGGER v2_shadow_marker_verification_guard BEFORE INSERT ON v2_shadow_marker_verifications
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_marker_evidence e JOIN v2_shadow_generations g USING(reservation_id)
 JOIN v2_shadow_fresh_sink s USING(enrollment_id,activation_seq)
 WHERE e.reservation_id=NEW.reservation_id AND e.provider_file_id=NEW.provider_file_id AND e.head_revision_id=NEW.head_revision_id
   AND e.encoded_bytes=NEW.encoded_bytes AND e.cipher_sha256_hex=NEW.cipher_sha256_hex
   AND s.grant_revision=NEW.grant_revision AND NEW.verified_at_ms>=e.verified_at_ms)
 OR ABS(NEW.verified_at_ms-CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))>60000
BEGIN SELECT RAISE(ABORT,'shadow marker re-verification must pin exact immutable remote evidence'); END;

CREATE TABLE v2_shadow_head_anchors (
    enrollment_id TEXT NOT NULL REFERENCES v2_shadow_enrollments(enrollment_id),
    anchor_revision INTEGER NOT NULL CHECK(anchor_revision>0),
    previous_anchor_sha256_hex TEXT NOT NULL CHECK(length(previous_anchor_sha256_hex)=64 AND previous_anchor_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    anchor_sha256_hex TEXT NOT NULL UNIQUE CHECK(length(anchor_sha256_hex)=64 AND anchor_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    schema_id TEXT NOT NULL CHECK(schema_id='carrack-v2-shadow-head-anchor/v1'),
    reservation_id TEXT NOT NULL REFERENCES v2_shadow_generations(reservation_id),
    generation_seq INTEGER NOT NULL CHECK(generation_seq>0),
    checkpoint_sha256_hex TEXT NOT NULL,
    commit_attestation_sha256_hex TEXT NOT NULL,
    marker_verification_id TEXT NOT NULL REFERENCES v2_shadow_marker_verifications(verification_id),
    activation_seq INTEGER NOT NULL,
    policy_content_digest_hex TEXT NOT NULL,
    signer_key_id TEXT NOT NULL,
    signed_anchor_b64 TEXT NOT NULL CHECK(length(signed_anchor_b64) BETWEEN 4 AND 65536),
    retained_metadata_sha256_hex TEXT NOT NULL CHECK(length(retained_metadata_sha256_hex)=64 AND retained_metadata_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    issued_at_ms INTEGER NOT NULL,
    PRIMARY KEY(enrollment_id,anchor_revision),
    FOREIGN KEY(enrollment_id,activation_seq) REFERENCES v2_shadow_policy_activations(enrollment_id,activation_seq)
) STRICT, WITHOUT ROWID;

CREATE TABLE v2_shadow_anchor_receipts (
    enrollment_id TEXT NOT NULL,
    anchor_revision INTEGER NOT NULL,
    custody_domain TEXT NOT NULL,
    custody_signer TEXT NOT NULL,
    anchor_sha256_hex TEXT NOT NULL,
    retained_metadata_sha256_hex TEXT NOT NULL,
    receipt_sha256_hex TEXT NOT NULL UNIQUE CHECK(length(receipt_sha256_hex)=64 AND receipt_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    stored_at_ms INTEGER NOT NULL,
    PRIMARY KEY(enrollment_id,anchor_revision,custody_domain),
    FOREIGN KEY(enrollment_id,anchor_revision) REFERENCES v2_shadow_head_anchors(enrollment_id,anchor_revision)
) STRICT, WITHOUT ROWID;

CREATE VIEW v2_shadow_anchored_heads AS
SELECT a.*,min(r1.stored_at_ms,r2.stored_at_ms) AS oldest_export_ms
FROM v2_shadow_head_anchors a JOIN v2_shadow_enrollments e USING(enrollment_id)
JOIN v2_shadow_anchor_receipts r1 ON r1.enrollment_id=a.enrollment_id AND r1.anchor_revision=a.anchor_revision AND r1.custody_domain=e.custody_domain_a
JOIN v2_shadow_anchor_receipts r2 ON r2.enrollment_id=a.enrollment_id AND r2.anchor_revision=a.anchor_revision AND r2.custody_domain=e.custody_domain_b;
CREATE VIEW v2_shadow_fresh_heads AS
SELECT a.* FROM v2_shadow_anchored_heads a JOIN v2_shadow_enrollments e USING(enrollment_id)
JOIN v2_shadow_heads h ON h.archive_id=e.archive_id AND h.reservation_id=a.reservation_id
JOIN v2_shadow_marker_verifications v ON v.verification_id=a.marker_verification_id
WHERE a.anchor_revision=(SELECT max(anchor_revision) FROM v2_shadow_head_anchors WHERE enrollment_id=a.enrollment_id)
 AND a.oldest_export_ms<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
 AND a.oldest_export_ms+86400000>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
    AND v.verified_at_ms+86400000>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER);

CREATE TRIGGER v2_shadow_anchor_guard BEFORE INSERT ON v2_shadow_head_anchors
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_enrollments e JOIN v2_shadow_heads h ON h.archive_id=e.archive_id
 JOIN v2_shadow_generations g ON g.reservation_id=h.reservation_id
 JOIN v2_shadow_commit_attestations c USING(reservation_id)
 JOIN v2_shadow_generation_signing_keys k USING(reservation_id)
 JOIN v2_shadow_marker_verifications v ON v.verification_id=NEW.marker_verification_id AND v.reservation_id=g.reservation_id
 JOIN v2_shadow_policy_activations a ON a.enrollment_id=g.enrollment_id AND a.activation_seq=g.activation_seq
 WHERE e.enrollment_id=NEW.enrollment_id AND g.state='committed' AND h.reservation_id=NEW.reservation_id AND h.generation_seq=NEW.generation_seq
  AND h.checkpoint_sha256=NEW.checkpoint_sha256_hex AND c.commit_attestation_sha256_hex=NEW.commit_attestation_sha256_hex
  AND a.activation_seq=NEW.activation_seq AND a.policy_content_digest_hex=NEW.policy_content_digest_hex AND k.signer_key_id=NEW.signer_key_id
  AND NEW.issued_at_ms>=v.verified_at_ms AND NEW.issued_at_ms-v.verified_at_ms<86400000)
 OR NEW.anchor_revision!=1+COALESCE((SELECT anchor_revision FROM v2_shadow_head_anchors WHERE enrollment_id=NEW.enrollment_id ORDER BY anchor_revision DESC LIMIT 1),0)
 OR (NEW.anchor_revision=1 AND NEW.previous_anchor_sha256_hex!=printf('%064d',0))
 OR (NEW.anchor_revision>1 AND NOT EXISTS(SELECT 1 FROM v2_shadow_anchored_heads a WHERE a.enrollment_id=NEW.enrollment_id
    AND a.anchor_revision=NEW.anchor_revision-1 AND a.anchor_sha256_hex=NEW.previous_anchor_sha256_hex AND NEW.generation_seq>=a.generation_seq))
 OR ABS(NEW.issued_at_ms-CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))>60000
BEGIN SELECT RAISE(ABORT,'shadow head anchor requires exact current verified marker and completed previous dual export'); END;
CREATE TRIGGER v2_shadow_anchor_receipt_guard BEFORE INSERT ON v2_shadow_anchor_receipts
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_head_anchors a JOIN v2_shadow_enrollments e USING(enrollment_id)
 WHERE a.enrollment_id=NEW.enrollment_id AND a.anchor_revision=NEW.anchor_revision AND a.anchor_sha256_hex=NEW.anchor_sha256_hex
  AND a.retained_metadata_sha256_hex=NEW.retained_metadata_sha256_hex AND NEW.stored_at_ms>=a.issued_at_ms
  AND ((NEW.custody_domain=e.custody_domain_a AND NEW.custody_signer=e.custody_signer_a)
    OR (NEW.custody_domain=e.custody_domain_b AND NEW.custody_signer=e.custody_signer_b)))
 OR ABS(NEW.stored_at_ms-CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))>60000
BEGIN SELECT RAISE(ABORT,'shadow anchor receipt requires exact signed metadata and pinned independent custody'); END;

CREATE TABLE v2_shadow_drill_batches (
    batch_id TEXT PRIMARY KEY NOT NULL,
    enrollment_id TEXT NOT NULL,
    anchor_revision INTEGER NOT NULL,
    target_count INTEGER NOT NULL CHECK(target_count BETWEEN 1 AND 2),
    target_set_sha256_hex TEXT NOT NULL CHECK(length(target_set_sha256_hex)=64 AND target_set_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    captured_at_ms INTEGER NOT NULL,
    reason TEXT NOT NULL CHECK(reason IN ('initial','two_windows','age','capacity','quarterly','successor')),
    FOREIGN KEY(enrollment_id,anchor_revision) REFERENCES v2_shadow_head_anchors(enrollment_id,anchor_revision)
) STRICT, WITHOUT ROWID;

CREATE TABLE v2_shadow_drill_targets (
    batch_id TEXT NOT NULL REFERENCES v2_shadow_drill_batches(batch_id),
    reservation_id TEXT NOT NULL REFERENCES v2_shadow_generations(reservation_id),
    proof_id TEXT NOT NULL REFERENCES v2_shadow_proofs(proof_id),
    PRIMARY KEY(batch_id,reservation_id)
) STRICT, WITHOUT ROWID;
CREATE TABLE v2_shadow_drill_batch_seals (
    batch_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_drill_batches(batch_id),
    sealed_at_ms INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE v2_shadow_drill_receipts (
    receipt_id TEXT PRIMARY KEY NOT NULL,
    batch_id TEXT NOT NULL REFERENCES v2_shadow_drill_batch_seals(batch_id),
    mode TEXT NOT NULL CHECK(mode IN ('api_clean_restore','local_dir_restore')),
    custody_domain TEXT NOT NULL,
    custody_signer TEXT NOT NULL,
    anchor_sha256_hex TEXT NOT NULL,
    target_set_sha256_hex TEXT NOT NULL,
    signed_result_sha256_hex TEXT NOT NULL UNIQUE CHECK(length(signed_result_sha256_hex)=64 AND signed_result_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    chain_metadata_sha256_hex TEXT NOT NULL CHECK(length(chain_metadata_sha256_hex)=64 AND chain_metadata_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    verified_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL CHECK(expires_at_ms>verified_at_ms AND expires_at_ms-verified_at_ms<=7776000000)
) STRICT, WITHOUT ROWID;
CREATE INDEX v2_shadow_drill_receipts_batch ON v2_shadow_drill_receipts(batch_id,mode,custody_domain,expires_at_ms);

CREATE TABLE v2_shadow_drill_generation_evidence (
    receipt_id TEXT NOT NULL REFERENCES v2_shadow_drill_receipts(receipt_id),
    reservation_id TEXT NOT NULL REFERENCES v2_shadow_generations(reservation_id),
    generation_seq INTEGER NOT NULL,
    proof_id TEXT NOT NULL REFERENCES v2_shadow_proofs(proof_id),
    checkpoint_sha256_hex TEXT NOT NULL,
    authority_digest_hex TEXT NOT NULL,
    replica_root_sha256_hex TEXT NOT NULL,
    namespace_root_sha256_hex TEXT NOT NULL,
    disposition TEXT NOT NULL CHECK(disposition IN ('qualified','failed','metadata_only','excluded_confirmed_loss')),
    incident_id TEXT REFERENCES v2_shadow_loss_incidents(incident_id),
    evidence_sha256_hex TEXT NOT NULL CHECK(length(evidence_sha256_hex)=64 AND evidence_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    PRIMARY KEY(receipt_id,reservation_id),
    UNIQUE(receipt_id,generation_seq),
    CHECK((disposition='excluded_confirmed_loss')=(incident_id IS NOT NULL))
) STRICT, WITHOUT ROWID;
CREATE INDEX v2_shadow_drill_generation_proof ON v2_shadow_drill_generation_evidence(proof_id,disposition,receipt_id);
CREATE TABLE v2_shadow_drill_seals (
    receipt_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_drill_receipts(receipt_id),
    sealed_at_ms INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TRIGGER v2_shadow_drill_batch_guard BEFORE INSERT ON v2_shadow_drill_batches
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_anchored_heads a WHERE a.enrollment_id=NEW.enrollment_id AND a.anchor_revision=NEW.anchor_revision
 AND NEW.captured_at_ms>=a.oldest_export_ms)
 OR ABS(NEW.captured_at_ms-CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))>60000
BEGIN SELECT RAISE(ABORT,'shadow drill batch requires exact anchored snapshot'); END;
CREATE TRIGGER v2_shadow_drill_target_guard BEFORE INSERT ON v2_shadow_drill_targets
WHEN EXISTS(SELECT 1 FROM v2_shadow_drill_batch_seals WHERE batch_id=NEW.batch_id)
 OR NOT EXISTS(SELECT 1 FROM v2_shadow_drill_batches b JOIN v2_shadow_head_anchors a USING(enrollment_id,anchor_revision)
 JOIN v2_shadow_generations g ON g.enrollment_id=b.enrollment_id JOIN v2_shadow_proofs p ON p.reservation_id=g.reservation_id
 WHERE b.batch_id=NEW.batch_id AND g.reservation_id=NEW.reservation_id AND p.proof_id=NEW.proof_id AND g.state='committed'
 AND g.generation_seq<=a.generation_seq AND b.target_count>(SELECT COUNT(*) FROM v2_shadow_drill_targets WHERE batch_id=b.batch_id))
BEGIN SELECT RAISE(ABORT,'shadow drill target must be exact committed member of pinned chain'); END;
CREATE TRIGGER v2_shadow_drill_batch_seal_guard BEFORE INSERT ON v2_shadow_drill_batch_seals
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_drill_batches b WHERE b.batch_id=NEW.batch_id AND NEW.sealed_at_ms>=b.captured_at_ms
 AND b.target_count=(SELECT COUNT(*) FROM v2_shadow_drill_targets t WHERE t.batch_id=b.batch_id))
BEGIN SELECT RAISE(ABORT,'shadow drill target set must be complete before receipts'); END;
CREATE TRIGGER v2_shadow_drill_batch_freeze AFTER INSERT ON v2_shadow_drill_batch_seals
BEGIN UPDATE v2_shadow_integrity_holds SET drill_hold=1,revision=revision+1,
 updated_at_ms=max(updated_at_ms,NEW.sealed_at_ms),audit_reason='Freeze exact anchored drill batch'
 WHERE enrollment_id=(SELECT enrollment_id FROM v2_shadow_drill_batches WHERE batch_id=NEW.batch_id); END;

CREATE TRIGGER v2_shadow_drill_receipt_guard BEFORE INSERT ON v2_shadow_drill_receipts
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_drill_batches b JOIN v2_shadow_drill_batch_seals s USING(batch_id)
 JOIN v2_shadow_anchored_heads a USING(enrollment_id,anchor_revision) JOIN v2_shadow_enrollments e USING(enrollment_id)
 WHERE b.batch_id=NEW.batch_id AND b.target_set_sha256_hex=NEW.target_set_sha256_hex AND a.anchor_sha256_hex=NEW.anchor_sha256_hex
 AND a.retained_metadata_sha256_hex=NEW.chain_metadata_sha256_hex AND NEW.verified_at_ms>=s.sealed_at_ms
 AND ((NEW.custody_domain=e.custody_domain_a AND NEW.custody_signer=e.custody_signer_a)
  OR (NEW.custody_domain=e.custody_domain_b AND NEW.custody_signer=e.custody_signer_b)))
 OR ABS(NEW.verified_at_ms-CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))>60000
BEGIN SELECT RAISE(ABORT,'shadow drill requires exact anchor, target set and independent pinned custody'); END;

-- Incident exclusion is validated at the pinned snapshot, not invented by a
-- failed restore. Qualified targets must be targets, and all earlier open
-- confirmed-loss members must have exact exclusion evidence.
CREATE TRIGGER v2_shadow_drill_generation_guard BEFORE INSERT ON v2_shadow_drill_generation_evidence
WHEN EXISTS(SELECT 1 FROM v2_shadow_drill_seals WHERE receipt_id=NEW.receipt_id)
 OR NOT EXISTS(SELECT 1 FROM v2_shadow_drill_receipts r JOIN v2_shadow_drill_batches b USING(batch_id)
 JOIN v2_shadow_head_anchors a USING(enrollment_id,anchor_revision)
 JOIN v2_shadow_generations g ON g.enrollment_id=b.enrollment_id AND g.reservation_id=NEW.reservation_id
 JOIN v2_shadow_proofs p ON p.reservation_id=g.reservation_id
 WHERE r.receipt_id=NEW.receipt_id AND g.state='committed' AND g.generation_seq=NEW.generation_seq AND g.generation_seq<=a.generation_seq
  AND p.proof_id=NEW.proof_id AND p.checkpoint_sha256_hex=NEW.checkpoint_sha256_hex AND p.authority_digest_hex=NEW.authority_digest_hex
  AND p.replica_root_sha256_hex=NEW.replica_root_sha256_hex AND p.namespace_root_sha256_hex=NEW.namespace_root_sha256_hex
  AND (NEW.disposition='excluded_confirmed_loss' OR
      ((NEW.disposition IN ('qualified','failed'))=EXISTS(SELECT 1 FROM v2_shadow_drill_targets t WHERE t.batch_id=b.batch_id AND t.reservation_id=g.reservation_id AND t.proof_id=p.proof_id)))
  AND ((NEW.disposition='excluded_confirmed_loss')=EXISTS(SELECT 1 FROM v2_shadow_loss_incidents i WHERE i.enrollment_id=g.enrollment_id
       AND i.affected_reservation_id=g.reservation_id AND i.affected_proof_id=p.proof_id AND i.kind='committed_loss' AND i.confirmed_at_ms<=b.captured_at_ms
       AND NOT EXISTS(SELECT 1 FROM v2_shadow_incident_resolutions x WHERE x.incident_id=i.incident_id AND x.resolved_at_ms<=b.captured_at_ms)))
  AND (NEW.incident_id IS NULL OR EXISTS(SELECT 1 FROM v2_shadow_loss_incidents i WHERE i.incident_id=NEW.incident_id
       AND i.enrollment_id=g.enrollment_id AND i.affected_reservation_id=g.reservation_id AND i.affected_proof_id=p.proof_id
       AND i.kind='committed_loss' AND i.confirmed_at_ms<=b.captured_at_ms
       AND NOT EXISTS(SELECT 1 FROM v2_shadow_incident_resolutions x WHERE x.incident_id=i.incident_id AND x.resolved_at_ms<=b.captured_at_ms))))
BEGIN SELECT RAISE(ABORT,'shadow drill generation evidence must bind exact target/chain proof and snapshot incident exclusion'); END;

CREATE TRIGGER v2_shadow_drill_seal_guard BEFORE INSERT ON v2_shadow_drill_seals
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_drill_receipts r JOIN v2_shadow_drill_batches b USING(batch_id)
 JOIN v2_shadow_head_anchors a USING(enrollment_id,anchor_revision)
 WHERE r.receipt_id=NEW.receipt_id AND NEW.sealed_at_ms>=r.verified_at_ms AND NEW.sealed_at_ms<r.expires_at_ms
 AND a.generation_seq=(SELECT COUNT(*) FROM v2_shadow_drill_generation_evidence d WHERE d.receipt_id=r.receipt_id))
BEGIN SELECT RAISE(ABORT,'shadow drill receipt requires complete anchored chain evidence'); END;

-- Each target qualifies independently. A sealed exclusion is never a proof.
CREATE VIEW v2_shadow_drill_mode_evidence AS
SELECT d.reservation_id,d.proof_id,d.disposition,r.mode,r.custody_domain,r.verified_at_ms,r.expires_at_ms,r.batch_id
FROM v2_shadow_drill_generation_evidence d JOIN v2_shadow_drill_receipts r USING(receipt_id)
JOIN v2_shadow_drill_seals s USING(receipt_id);
CREATE VIEW v2_shadow_drill_qualification AS
SELECT api.reservation_id,api.proof_id,max(api.verified_at_ms,local.verified_at_ms) AS qualified_at_ms,
 min(api.expires_at_ms,local.expires_at_ms) AS expires_at_ms
FROM v2_shadow_drill_mode_evidence api JOIN v2_shadow_drill_mode_evidence local USING(reservation_id,proof_id,batch_id)
WHERE api.mode='api_clean_restore' AND local.mode='local_dir_restore' AND api.custody_domain!=local.custody_domain
 AND api.disposition='qualified' AND local.disposition='qualified'
 AND min(api.expires_at_ms,local.expires_at_ms)>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
 AND NOT EXISTS(SELECT 1 FROM v2_shadow_loss_incidents i WHERE i.affected_reservation_id=api.reservation_id AND i.kind='committed_loss'
   AND NOT EXISTS(SELECT 1 FROM v2_shadow_incident_resolutions r WHERE r.incident_id=i.incident_id))
 AND NOT EXISTS(SELECT 1 FROM v2_shadow_supersession_links l JOIN v2_shadow_generations g ON g.reservation_id=l.successor_reservation_id
   WHERE l.affected_reservation_id=api.reservation_id AND g.state='committed')
 AND NOT EXISTS(SELECT 1 FROM v2_shadow_drill_mode_evidence f WHERE f.proof_id=api.proof_id AND f.disposition='failed'
    AND ((f.mode=api.mode AND f.verified_at_ms>=api.verified_at_ms) OR (f.mode=local.mode AND f.verified_at_ms>=local.verified_at_ms)));

CREATE TABLE v2_shadow_drill_batch_completions (
    batch_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_drill_batch_seals(batch_id),
    completed_at_ms INTEGER NOT NULL,
    evidence_sha256_hex TEXT NOT NULL CHECK(length(evidence_sha256_hex)=64 AND evidence_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    audit_reason TEXT NOT NULL CHECK(length(trim(audit_reason)) BETWEEN 8 AND 512)
) STRICT, WITHOUT ROWID;
CREATE TRIGGER v2_shadow_drill_batch_complete_guard BEFORE INSERT ON v2_shadow_drill_batch_completions
WHEN EXISTS(SELECT 1 FROM v2_shadow_drill_targets t WHERE t.batch_id=NEW.batch_id
  AND NOT EXISTS(SELECT 1 FROM v2_shadow_drill_qualification q WHERE q.reservation_id=t.reservation_id AND q.proof_id=t.proof_id)
  AND NOT EXISTS(SELECT 1 FROM v2_shadow_loss_incidents i WHERE i.affected_reservation_id=t.reservation_id AND i.affected_proof_id=t.proof_id))
BEGIN SELECT RAISE(ABORT,'shadow drill batch cannot complete with unresolved unqualified targets'); END;
CREATE TRIGGER v2_shadow_drill_batch_unfreeze AFTER INSERT ON v2_shadow_drill_batch_completions
BEGIN UPDATE v2_shadow_integrity_holds SET drill_hold=0,revision=revision+1,updated_at_ms=max(updated_at_ms,NEW.completed_at_ms),audit_reason=NEW.audit_reason
 WHERE enrollment_id=(SELECT enrollment_id FROM v2_shadow_drill_batches WHERE batch_id=NEW.batch_id)
 AND NOT EXISTS(SELECT 1 FROM v2_shadow_drill_batches b JOIN v2_shadow_drill_batch_seals s USING(batch_id)
   WHERE b.enrollment_id=v2_shadow_integrity_holds.enrollment_id AND NOT EXISTS(SELECT 1 FROM v2_shadow_drill_batch_completions c WHERE c.batch_id=b.batch_id)); END;
CREATE TRIGGER v2_shadow_drill_hold_guard BEFORE UPDATE OF drill_hold ON v2_shadow_integrity_holds
WHEN NEW.drill_hold=0 AND EXISTS(SELECT 1 FROM v2_shadow_drill_batches b JOIN v2_shadow_drill_batch_seals s USING(batch_id)
 WHERE b.enrollment_id=NEW.enrollment_id AND NOT EXISTS(SELECT 1 FROM v2_shadow_drill_batch_completions c WHERE c.batch_id=b.batch_id))
BEGIN SELECT RAISE(ABORT,'shadow ordinary freeze cannot clear before batch reconciliation'); END;

CREATE VIEW v2_shadow_unqualified_windows AS
SELECT g.* FROM v2_shadow_generations g
WHERE g.state='committed' AND NOT EXISTS(SELECT 1 FROM v2_shadow_drill_qualification q WHERE q.reservation_id=g.reservation_id)
 AND NOT EXISTS(SELECT 1 FROM v2_shadow_incident_resolutions r JOIN v2_shadow_loss_incidents i USING(incident_id) WHERE i.affected_reservation_id=g.reservation_id);
CREATE TRIGGER v2_shadow_ordinary_continuation BEFORE INSERT ON v2_shadow_generations
WHEN NEW.kind='ordinary' AND NEW.generation_seq>1 AND (
 NOT EXISTS(SELECT 1 FROM v2_shadow_fresh_heads h WHERE h.reservation_id=NEW.predecessor_reservation_id)
 OR (NEW.generation_seq=2 AND NOT EXISTS(SELECT 1 FROM v2_shadow_drill_qualification q WHERE q.reservation_id=NEW.predecessor_reservation_id))
 OR (SELECT COUNT(*) FROM v2_shadow_unqualified_windows u WHERE u.enrollment_id=NEW.enrollment_id)>=2
 OR EXISTS(SELECT 1 FROM v2_shadow_unqualified_windows u WHERE u.enrollment_id=NEW.enrollment_id
   AND u.terminal_at_ms+86400000<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)))
BEGIN SELECT RAISE(ABORT,'ordinary shadow continuation requires fresh dual anchor and unfrozen bounded drill batch'); END;
CREATE TRIGGER v2_shadow_commit_predecessor_anchor BEFORE UPDATE OF state ON v2_shadow_generations
WHEN NEW.state='committed' AND NEW.kind='ordinary' AND NEW.generation_seq>1
 AND NOT EXISTS(SELECT 1 FROM v2_shadow_fresh_heads h WHERE h.reservation_id=NEW.predecessor_reservation_id)
BEGIN SELECT RAISE(ABORT,'ordinary shadow commit requires fresh dual predecessor anchor'); END;

-- A commit atomically makes durable all publication/scrub intentions.
CREATE TABLE v2_shadow_scrub_intents (
    reservation_id TEXT NOT NULL REFERENCES v2_shadow_generations(reservation_id),
    ordinal TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    PRIMARY KEY(reservation_id,ordinal)
) STRICT, WITHOUT ROWID;
CREATE TRIGGER v2_shadow_scrub_intent_guard BEFORE INSERT ON v2_shadow_scrub_intents
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_generations g WHERE g.reservation_id=NEW.reservation_id AND g.state='committed'
 AND g.terminal_at_ms=NEW.created_at_ms AND (NEW.ordinal='marker' OR EXISTS(SELECT 1 FROM v2_shadow_object_plan p WHERE p.reservation_id=g.reservation_id AND p.ordinal=NEW.ordinal)))
BEGIN SELECT RAISE(ABORT,'shadow scrub intent requires exact committed object'); END;
CREATE TRIGGER v2_shadow_commit_publication_intents AFTER UPDATE OF state ON v2_shadow_generations
WHEN NEW.state='committed'
BEGIN
 INSERT INTO v2_shadow_marker_intents SELECT NEW.reservation_id,c.commit_attestation_sha256_hex,NEW.terminal_at_ms FROM v2_shadow_commit_attestations c WHERE c.reservation_id=NEW.reservation_id;
 INSERT INTO v2_shadow_scrub_intents SELECT reservation_id,ordinal,NEW.terminal_at_ms FROM v2_shadow_object_plan WHERE reservation_id=NEW.reservation_id;
 INSERT INTO v2_shadow_scrub_intents VALUES(NEW.reservation_id,'marker',NEW.terminal_at_ms);
END;

CREATE TABLE v2_shadow_scrub_schedule (
    reservation_id TEXT NOT NULL,
    ordinal TEXT NOT NULL,
    copy_attempt_id TEXT NOT NULL REFERENCES v2_shadow_attempts(attempt_id),
    sink_id TEXT NOT NULL,
    endpoint_generation TEXT NOT NULL,
    provider_file_id TEXT NOT NULL,
    head_revision_id TEXT NOT NULL,
    encoded_bytes INTEGER NOT NULL,
    cipher_sha256_hex TEXT NOT NULL,
    next_lookup_at_ms INTEGER NOT NULL,
    next_full_at_ms INTEGER NOT NULL,
    last_lookup_at_ms INTEGER,
    last_full_at_ms INTEGER,
    revision INTEGER NOT NULL CHECK(revision>=0),
    PRIMARY KEY(reservation_id,ordinal),
    FOREIGN KEY(reservation_id,ordinal) REFERENCES v2_shadow_scrub_intents(reservation_id,ordinal)
) STRICT, WITHOUT ROWID;
CREATE INDEX v2_shadow_scrub_lookup_due ON v2_shadow_scrub_schedule(next_lookup_at_ms,reservation_id,ordinal);
CREATE INDEX v2_shadow_scrub_full_due ON v2_shadow_scrub_schedule(next_full_at_ms,reservation_id,ordinal);

CREATE TABLE v2_shadow_scrub_executions (
    scrub_id TEXT PRIMARY KEY NOT NULL,
    reservation_id TEXT NOT NULL,
    ordinal TEXT NOT NULL,
    copy_attempt_id TEXT NOT NULL,
    schedule_revision INTEGER NOT NULL,
    provider_file_id TEXT NOT NULL,
    head_revision_id TEXT NOT NULL,
    grant_revision INTEGER NOT NULL CHECK(grant_revision>0),
    mode TEXT NOT NULL CHECK(mode IN ('lookup','full')),
    grant_sha256_hex TEXT NOT NULL UNIQUE CHECK(length(grant_sha256_hex)=64 AND grant_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    issued_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL CHECK(expires_at_ms>issued_at_ms AND expires_at_ms-issued_at_ms<=600000),
    FOREIGN KEY(reservation_id,ordinal) REFERENCES v2_shadow_scrub_schedule(reservation_id,ordinal)
) STRICT, WITHOUT ROWID;
CREATE TABLE v2_shadow_scrub_results (
    scrub_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_scrub_executions(scrub_id),
    outcome TEXT NOT NULL CHECK(outcome IN ('verified','missing','mismatch','inconclusive')),
    receipt_sha256_hex TEXT NOT NULL UNIQUE CHECK(length(receipt_sha256_hex)=64 AND receipt_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    recorded_at_ms INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TRIGGER v2_shadow_scrub_execution_guard BEFORE INSERT ON v2_shadow_scrub_executions
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_scrub_schedule s JOIN v2_shadow_generations g USING(reservation_id)
 JOIN v2_shadow_fresh_sink f USING(enrollment_id,activation_seq)
 WHERE s.reservation_id=NEW.reservation_id AND s.ordinal=NEW.ordinal AND s.copy_attempt_id=NEW.copy_attempt_id
 AND s.revision=NEW.schedule_revision AND s.provider_file_id=NEW.provider_file_id AND s.head_revision_id=NEW.head_revision_id AND f.grant_revision=NEW.grant_revision)
 OR EXISTS(SELECT 1 FROM v2_shadow_scrub_executions x WHERE x.reservation_id=NEW.reservation_id AND x.ordinal=NEW.ordinal
 AND NOT EXISTS(SELECT 1 FROM v2_shadow_scrub_results r WHERE r.scrub_id=x.scrub_id))
 OR ABS(NEW.issued_at_ms-CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))>60000
BEGIN SELECT RAISE(ABORT,'shadow scrub requires exact live schedule revision and reconciled prior grant'); END;

CREATE TRIGGER v2_shadow_scrub_result_guard BEFORE INSERT ON v2_shadow_scrub_results
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_scrub_executions x JOIN v2_shadow_scrub_schedule s USING(reservation_id,ordinal)
 WHERE x.scrub_id=NEW.scrub_id AND NEW.recorded_at_ms>=x.issued_at_ms
 AND (NEW.outcome='inconclusive' OR (NEW.recorded_at_ms<=x.expires_at_ms AND x.schedule_revision=s.revision
    AND EXISTS(SELECT 1 FROM v2_shadow_generations g JOIN v2_shadow_fresh_sink f USING(enrollment_id,activation_seq)
      WHERE g.reservation_id=x.reservation_id AND f.grant_revision=x.grant_revision)
    AND CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)<=x.expires_at_ms)))
BEGIN SELECT RAISE(ABORT,'shadow scrub stale/expired result is inconclusive only'); END;
CREATE TRIGGER v2_shadow_scrub_result_advance AFTER INSERT ON v2_shadow_scrub_results
WHEN NEW.outcome='verified'
BEGIN UPDATE v2_shadow_scrub_schedule SET revision=revision+1,
 last_lookup_at_ms= CASE WHEN (SELECT mode FROM v2_shadow_scrub_executions WHERE scrub_id=NEW.scrub_id)='lookup' THEN NEW.recorded_at_ms ELSE last_lookup_at_ms END ,
 next_lookup_at_ms= CASE WHEN (SELECT mode FROM v2_shadow_scrub_executions WHERE scrub_id=NEW.scrub_id)='lookup' THEN NEW.recorded_at_ms+604800000 ELSE next_lookup_at_ms END ,
 last_full_at_ms= CASE WHEN (SELECT mode FROM v2_shadow_scrub_executions WHERE scrub_id=NEW.scrub_id)='full' THEN NEW.recorded_at_ms ELSE last_full_at_ms END ,
 next_full_at_ms= CASE WHEN (SELECT mode FROM v2_shadow_scrub_executions WHERE scrub_id=NEW.scrub_id)='full' THEN NEW.recorded_at_ms+2592000000 ELSE next_full_at_ms END
 WHERE (reservation_id,ordinal)=(SELECT reservation_id,ordinal FROM v2_shadow_scrub_executions WHERE scrub_id=NEW.scrub_id); END;
CREATE TRIGGER v2_shadow_scrub_schedule_cas BEFORE UPDATE ON v2_shadow_scrub_schedule
WHEN NEW.reservation_id!=OLD.reservation_id OR NEW.ordinal!=OLD.ordinal OR NEW.copy_attempt_id!=OLD.copy_attempt_id OR NEW.sink_id!=OLD.sink_id
 OR NEW.endpoint_generation!=OLD.endpoint_generation OR NEW.provider_file_id!=OLD.provider_file_id OR NEW.head_revision_id!=OLD.head_revision_id
 OR NEW.encoded_bytes!=OLD.encoded_bytes OR NEW.cipher_sha256_hex!=OLD.cipher_sha256_hex OR NEW.revision!=OLD.revision+1
 OR NOT EXISTS(SELECT 1 FROM v2_shadow_scrub_executions x JOIN v2_shadow_scrub_results r USING(scrub_id)
  WHERE x.reservation_id=OLD.reservation_id AND x.ordinal=OLD.ordinal AND x.schedule_revision=OLD.revision AND r.outcome='verified'
    AND ((x.mode='lookup' AND NEW.last_lookup_at_ms=r.recorded_at_ms AND NEW.next_lookup_at_ms=r.recorded_at_ms+604800000 AND NEW.last_full_at_ms IS OLD.last_full_at_ms AND NEW.next_full_at_ms=OLD.next_full_at_ms)
      OR (x.mode='full' AND NEW.last_full_at_ms=r.recorded_at_ms AND NEW.next_full_at_ms=r.recorded_at_ms+2592000000 AND NEW.last_lookup_at_ms IS OLD.last_lookup_at_ms AND NEW.next_lookup_at_ms=OLD.next_lookup_at_ms)))
BEGIN SELECT RAISE(ABORT,'shadow scrub schedule can advance only on exact verified result CAS'); END;

CREATE VIEW v2_shadow_full_scrub_qualified AS
SELECT g.reservation_id FROM v2_shadow_generations g WHERE g.state='committed'
 AND (SELECT COUNT(*) FROM v2_shadow_scrub_schedule s WHERE s.reservation_id=g.reservation_id
   AND s.last_full_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)-86400000
   AND s.last_full_at_ms<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
   AND NOT EXISTS(SELECT 1 FROM v2_shadow_scrub_executions x JOIN v2_shadow_scrub_results r USING(scrub_id)
       WHERE x.reservation_id=s.reservation_id AND x.ordinal=s.ordinal AND r.outcome!='verified' AND r.recorded_at_ms>=s.last_full_at_ms))
   =g.planned_object_count+1;

-- One physical-key owner, one independent shadow fence. Reference acquisition
-- and retirement contend on the same D1 authority; no new refs after start.
CREATE TABLE v2_shadow_copy_references (
    reference_id TEXT PRIMARY KEY NOT NULL,
    attempt_id TEXT NOT NULL REFERENCES v2_shadow_occupancy(attempt_id),
    holder_reservation_id TEXT NOT NULL REFERENCES v2_shadow_generations(reservation_id),
    kind TEXT NOT NULL CHECK(kind IN ('source_pin','retained_ciphertext','read_grant','live_work')),
    created_at_ms INTEGER NOT NULL,
    released_at_ms INTEGER,
    CHECK(released_at_ms IS NULL OR released_at_ms>=created_at_ms)
) STRICT, WITHOUT ROWID;
CREATE INDEX v2_shadow_live_copy_refs ON v2_shadow_copy_references(attempt_id) WHERE released_at_ms IS NULL;

CREATE TABLE v2_shadow_retirement_authority (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    epoch INTEGER NOT NULL CHECK(epoch>=0),
    nonce_sha256_hex TEXT NOT NULL CHECK(length(nonce_sha256_hex)=64 AND nonce_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    state TEXT NOT NULL CHECK(state IN ('disarmed','armed')),
    external_fence_sha256_hex TEXT NOT NULL CHECK(length(external_fence_sha256_hex)=64 AND external_fence_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    updated_at_ms INTEGER NOT NULL,
    audit_reason TEXT NOT NULL CHECK(length(trim(audit_reason)) BETWEEN 8 AND 512)
) STRICT, WITHOUT ROWID;
INSERT INTO v2_shadow_retirement_authority VALUES(1,0,printf('%064d',0),'disarmed',printf('%064d',0),0,'Default disabled shadow fence');

CREATE TABLE v2_shadow_retirement_allowlist (
    enrollment_id TEXT NOT NULL REFERENCES v2_shadow_enrollments(enrollment_id),
    epoch INTEGER NOT NULL CHECK(epoch>0),
    nonce_sha256_hex TEXT NOT NULL,
    capability_revision INTEGER NOT NULL,
    audit_reason TEXT NOT NULL CHECK(length(trim(audit_reason)) BETWEEN 8 AND 512),
    PRIMARY KEY(enrollment_id,epoch)
) STRICT, WITHOUT ROWID;

CREATE TABLE v2_shadow_retirement_lock (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    lease_id TEXT,
    lease_expires_at_ms INTEGER NOT NULL,
    free_since_ms INTEGER NOT NULL,
    CHECK((lease_id IS NULL AND lease_expires_at_ms=0) OR (lease_id IS NOT NULL AND lease_expires_at_ms>0 AND free_since_ms=0))
) STRICT, WITHOUT ROWID;
INSERT INTO v2_shadow_retirement_lock VALUES(1,NULL,0,0);

CREATE TABLE v2_shadow_retirement_lookups (
    lookup_id TEXT PRIMARY KEY NOT NULL,
    attempt_id TEXT NOT NULL REFERENCES v2_shadow_occupancy(attempt_id),
    reservation_id TEXT NOT NULL REFERENCES v2_shadow_generations(reservation_id),
    grant_revision INTEGER NOT NULL CHECK(grant_revision>0),
    target_set_sha256_hex TEXT NOT NULL CHECK(length(target_set_sha256_hex)=64 AND target_set_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    authority_digest_hex TEXT NOT NULL CHECK(length(authority_digest_hex)=64 AND authority_digest_hex NOT GLOB '*[^0-9a-f]*'),
    receipt_sha256_hex TEXT NOT NULL CHECK(length(receipt_sha256_hex)=64 AND receipt_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    verified_at_ms INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE v2_shadow_retirement_decisions (
    decision_id TEXT PRIMARY KEY NOT NULL,
    attempt_id TEXT NOT NULL REFERENCES v2_shadow_occupancy(attempt_id),
    class TEXT NOT NULL CHECK(class IN ('recovery_proven','abandoned','superseded_revision','incident_superseded','early','dead_orphan')),
    incident_id TEXT REFERENCES v2_shadow_loss_incidents(incident_id),
    bucket TEXT NOT NULL,
    physical_key TEXT NOT NULL,
    incarnation_id TEXT NOT NULL,
    r2_etag TEXT CHECK(r2_etag IS NULL OR length(r2_etag)>0),
    encoded_bytes INTEGER NOT NULL CHECK(encoded_bytes>=0),
    inspection_id TEXT REFERENCES v2_shadow_retirement_inspections(inspection_id),
    epoch INTEGER NOT NULL,
    nonce_sha256_hex TEXT NOT NULL,
    hold_revision INTEGER NOT NULL,
    control_hold_epoch INTEGER NOT NULL,
    control_policy_epoch INTEGER NOT NULL,
    policy_revision INTEGER NOT NULL,
    capability_revision INTEGER NOT NULL,
    token_grant_revision INTEGER,
    token_expires_at_ms INTEGER,
    token_observed_at_ms INTEGER,
    lookup_id TEXT REFERENCES v2_shadow_retirement_lookups(lookup_id),
    decision_sha256_hex TEXT NOT NULL UNIQUE CHECK(length(decision_sha256_hex)=64 AND decision_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    decided_at_ms INTEGER NOT NULL,
    audit_reason TEXT NOT NULL CHECK(length(trim(audit_reason)) BETWEEN 8 AND 512),
    CHECK((class='incident_superseded')=(incident_id IS NOT NULL)),
    CHECK((class='dead_orphan')=(inspection_id IS NOT NULL)),
    CHECK(class='dead_orphan' OR (r2_etag IS NOT NULL AND encoded_bytes>0)),
    CHECK((class IN ('recovery_proven','early','incident_superseded') AND token_grant_revision IS NOT NULL AND token_expires_at_ms IS NOT NULL AND token_observed_at_ms IS NOT NULL AND lookup_id IS NOT NULL)
      OR (class IN ('abandoned','superseded_revision','dead_orphan') AND token_grant_revision IS NULL AND token_expires_at_ms IS NULL AND token_observed_at_ms IS NULL AND lookup_id IS NULL))
) STRICT, WITHOUT ROWID;
CREATE INDEX v2_shadow_retirement_attempt ON v2_shadow_retirement_decisions(attempt_id,decided_at_ms);

CREATE TABLE v2_shadow_retirement_fence_log (
    fence_seq INTEGER PRIMARY KEY CHECK(fence_seq>0),
    decision_id TEXT NOT NULL UNIQUE REFERENCES v2_shadow_retirement_decisions(decision_id),
    previous_chain_sha256_hex TEXT NOT NULL CHECK(length(previous_chain_sha256_hex)=64 AND previous_chain_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    chain_sha256_hex TEXT NOT NULL UNIQUE CHECK(length(chain_sha256_hex)=64 AND chain_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    lease_id TEXT NOT NULL,
    started_at_ms INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE v2_shadow_fence_acknowledgements (
    fence_seq INTEGER PRIMARY KEY REFERENCES v2_shadow_retirement_fence_log(fence_seq),
    chain_sha256_hex TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    nonce_sha256_hex TEXT NOT NULL,
    external_etag TEXT NOT NULL,
    acknowledged_at_ms INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE v2_shadow_absence_receipts (
    attempt_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_occupancy(attempt_id),
    fence_seq INTEGER NOT NULL UNIQUE REFERENCES v2_shadow_fence_acknowledgements(fence_seq),
    bucket TEXT NOT NULL,
    physical_key TEXT NOT NULL,
    incarnation_id TEXT NOT NULL,
    absent_head INTEGER NOT NULL CHECK(absent_head=1),
    multipart_empty_complete INTEGER NOT NULL CHECK(multipart_empty_complete IN (0,1)),
    completed_session_provenance INTEGER NOT NULL CHECK(completed_session_provenance IN (0,1)),
    confirmed_at_ms INTEGER NOT NULL,
    absence_evidence_sha256_hex TEXT NOT NULL CHECK(length(absence_evidence_sha256_hex)=64 AND absence_evidence_sha256_hex NOT GLOB '*[^0-9a-f]*')
) STRICT, WITHOUT ROWID;

CREATE VIEW v2_shadow_started_retirements AS
SELECT d.*,l.fence_seq FROM v2_shadow_retirement_fence_log l JOIN v2_shadow_retirement_decisions d USING(decision_id)
WHERE NOT EXISTS(SELECT 1 FROM v2_shadow_absence_receipts a WHERE a.fence_seq=l.fence_seq)
 AND NOT EXISTS(SELECT 1 FROM v2_shadow_fence_start_reconciliations r WHERE r.fence_seq=l.fence_seq);

CREATE TRIGGER v2_shadow_fence_epoch_cas BEFORE UPDATE ON v2_shadow_retirement_authority
WHEN NEW.singleton!=OLD.singleton OR NEW.epoch!=OLD.epoch+1 OR NEW.updated_at_ms<OLD.updated_at_ms
 OR EXISTS(SELECT 1 FROM v2_shadow_started_retirements)
 OR EXISTS(SELECT 1 FROM v2_shadow_retirement_lock l WHERE l.lease_id IS NOT NULL OR l.free_since_ms+120000>NEW.updated_at_ms)
 OR (NEW.state='armed' AND (NEW.nonce_sha256_hex=OLD.nonce_sha256_hex OR NOT EXISTS(SELECT 1 FROM v2_shadow_retirement_allowlist a WHERE a.epoch=NEW.epoch AND a.nonce_sha256_hex=NEW.nonce_sha256_hex)))
 OR (NEW.state='disarmed' AND EXISTS(SELECT 1 FROM v2_shadow_retirement_allowlist a WHERE a.epoch=NEW.epoch))
BEGIN SELECT RAISE(ABORT,'shadow fence transition requires drained starts, fresh epoch/nonce and exact allowlist'); END;
CREATE TRIGGER v2_shadow_allowlist_guard BEFORE INSERT ON v2_shadow_retirement_allowlist
WHEN NEW.epoch!=(SELECT epoch+1 FROM v2_shadow_retirement_authority)
 OR NOT EXISTS(SELECT 1 FROM v2_shadow_capabilities c WHERE c.enrollment_id=NEW.enrollment_id AND c.revision=NEW.capability_revision)
BEGIN SELECT RAISE(ABORT,'shadow fence allowlist requires next epoch and exact capability'); END;
CREATE TRIGGER v2_shadow_retirement_lock_cas BEFORE UPDATE ON v2_shadow_retirement_lock
WHEN NEW.singleton!=OLD.singleton
 OR (NEW.lease_id IS NOT NULL AND (NEW.lease_expires_at_ms<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
   OR NEW.lease_expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)+90000
   OR (OLD.lease_id IS NOT NULL AND OLD.lease_expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))))
 OR (NEW.lease_id IS NULL AND (NEW.free_since_ms<OLD.free_since_ms OR ABS(NEW.free_since_ms-CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))>5000))
BEGIN SELECT RAISE(ABORT,'shadow retirement lock requires bounded fresh lease'); END;
CREATE TRIGGER v2_shadow_copy_reference_guard BEFORE INSERT ON v2_shadow_copy_references
WHEN NEW.released_at_ms IS NOT NULL OR EXISTS(SELECT 1 FROM v2_shadow_retirement_fence_log l JOIN v2_shadow_retirement_decisions d USING(decision_id) WHERE d.attempt_id=NEW.attempt_id)
 OR NOT EXISTS(SELECT 1 FROM v2_shadow_occupancy o WHERE o.attempt_id=NEW.attempt_id AND o.released_at_ms IS NULL)
BEGIN SELECT RAISE(ABORT,'shadow copy reference cannot cross physical retirement fence'); END;
CREATE TRIGGER v2_shadow_copy_reference_release BEFORE UPDATE ON v2_shadow_copy_references
WHEN NEW.reference_id!=OLD.reference_id OR NEW.attempt_id!=OLD.attempt_id OR NEW.holder_reservation_id!=OLD.holder_reservation_id
 OR NEW.kind!=OLD.kind OR NEW.created_at_ms!=OLD.created_at_ms OR OLD.released_at_ms IS NOT NULL OR NEW.released_at_ms IS NULL
BEGIN SELECT RAISE(ABORT,'shadow copy reference changes only by terminal release'); END;

CREATE TRIGGER v2_shadow_retirement_lookup_guard BEFORE INSERT ON v2_shadow_retirement_lookups
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_occupancy o JOIN v2_shadow_attempts a USING(attempt_id)
 JOIN v2_shadow_generations g ON g.reservation_id=NEW.reservation_id JOIN v2_shadow_fresh_sink s USING(enrollment_id,activation_seq)
 WHERE o.attempt_id=NEW.attempt_id AND o.released_at_ms IS NULL
  AND (o.reservation_id=NEW.reservation_id OR EXISTS(SELECT 1 FROM v2_shadow_loss_incidents i JOIN v2_shadow_incident_resolutions r USING(incident_id)
    WHERE i.affected_reservation_id=o.reservation_id AND r.replacement_reservation_id=NEW.reservation_id))
  AND ((g.state='committed' AND EXISTS(SELECT 1 FROM v2_shadow_proofs p WHERE p.reservation_id=g.reservation_id AND p.authority_digest_hex=NEW.authority_digest_hex))
    OR (g.state='reserved' AND g.reservation_id=o.reservation_id AND EXISTS(SELECT 1 FROM v2_shadow_precommit_verifications v
      WHERE v.reservation_id=g.reservation_id AND v.ordinal=o.ordinal AND v.revision=o.attempt_set_revision AND v.receipt_sha256_hex=NEW.authority_digest_hex)))
  AND s.grant_revision=NEW.grant_revision AND NEW.verified_at_ms>=a.late_write_ends_at_ms+660000)
 OR ABS(NEW.verified_at_ms-CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))>30000
BEGIN SELECT RAISE(ABORT,'shadow target lookup requires exact post-drain scope and live grant'); END;

-- Per-generation qualification and per-ordinal retirement classes remain
-- disjoint. Open incidents only inhibit the affected proof, not healthy
-- targets in a frozen batch.
CREATE VIEW v2_shadow_basic_retirement_candidates AS
SELECT o.attempt_id,'recovery_proven' AS class,NULL AS incident_id
FROM v2_shadow_occupancy o JOIN v2_shadow_generations g USING(reservation_id)
WHERE g.state='committed' AND EXISTS(SELECT 1 FROM v2_shadow_drill_qualification q WHERE q.reservation_id=g.reservation_id)
 AND EXISTS(SELECT 1 FROM v2_shadow_full_scrub_qualified s WHERE s.reservation_id=g.reservation_id)
UNION ALL
SELECT o.attempt_id,'abandoned',NULL FROM v2_shadow_occupancy o JOIN v2_shadow_generations g USING(reservation_id)
WHERE g.state='abandoned' AND EXISTS(SELECT 1 FROM v2_shadow_abandonment_reconciliations r WHERE r.reservation_id=g.reservation_id)
UNION ALL
SELECT o.attempt_id,'superseded_revision',NULL FROM v2_shadow_occupancy o JOIN v2_shadow_generations g USING(reservation_id)
JOIN v2_shadow_capabilities c USING(enrollment_id,activation_seq)
JOIN v2_shadow_current_attempt_slots s ON s.reservation_id=o.reservation_id AND s.ordinal=o.ordinal
JOIN v2_shadow_attempt_sets r ON r.reservation_id=s.reservation_id AND r.ordinal=s.ordinal AND r.revision=s.revision
WHERE g.state='reserved' AND c.wave=2 AND c.repair_enabled=1 AND s.revision>o.attempt_set_revision AND r.kind='reconstruction'
 AND EXISTS(SELECT 1 FROM v2_shadow_repair_source_pins p WHERE p.pin_id=r.source_pin_id AND p.retained_until_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))
;

-- D1 permits at most five terms per compound SELECT. Keep the two
-- three-class groups separate, then combine their exact rows below.
-- lost_before_qualification is an audit snapshot, not a reason to retain
-- a superseded committed copy forever after a later confirmed loss.
CREATE VIEW v2_shadow_repair_retirement_candidates(attempt_id,class,incident_id) AS
SELECT o.attempt_id,'incident_superseded',i.incident_id FROM v2_shadow_occupancy o JOIN v2_shadow_generations g USING(reservation_id)
JOIN v2_shadow_loss_incidents i ON i.affected_reservation_id=g.reservation_id
JOIN v2_shadow_incident_resolutions r USING(incident_id)
JOIN v2_shadow_capabilities c ON c.enrollment_id=g.enrollment_id
WHERE g.state='committed' AND c.wave=2 AND c.repair_enabled=1 AND i.kind='committed_loss'
 AND EXISTS(SELECT 1 FROM v2_shadow_drill_qualification q WHERE q.reservation_id=r.replacement_reservation_id)
 AND EXISTS(SELECT 1 FROM v2_shadow_anchored_heads a WHERE a.reservation_id=r.replacement_reservation_id)
 AND NOT EXISTS(SELECT 1 FROM v2_shadow_loss_incidents x WHERE x.affected_reservation_id=g.reservation_id
   AND NOT EXISTS(SELECT 1 FROM v2_shadow_incident_resolutions y WHERE y.incident_id=x.incident_id))
UNION ALL
SELECT o.attempt_id,'early',NULL FROM v2_shadow_occupancy o JOIN v2_shadow_live_reservations g USING(reservation_id)
JOIN v2_shadow_capabilities c USING(enrollment_id,activation_seq)
JOIN v2_shadow_current_attempt_slots s ON s.reservation_id=o.reservation_id AND s.ordinal=o.ordinal AND s.revision=o.attempt_set_revision
JOIN v2_shadow_windows w USING(reservation_id)
WHERE c.wave=2 AND c.early_retirement_enabled=1 AND w.retained_until_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
 AND EXISTS(SELECT 1 FROM v2_shadow_precommit_verifications v WHERE v.reservation_id=o.reservation_id AND v.ordinal=o.ordinal AND v.revision=o.attempt_set_revision
    AND v.source_retained_until_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
    AND v.verified_at_ms+86400000>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))
UNION ALL
SELECT o.attempt_id,'dead_orphan',NULL FROM v2_shadow_occupancy o JOIN v2_shadow_attempts a USING(attempt_id)
WHERE a.state='dead' AND NOT EXISTS(SELECT 1 FROM v2_shadow_attempt_winners w WHERE w.attempt_id=a.attempt_id);

CREATE VIEW v2_shadow_retirement_class_candidates AS
SELECT attempt_id,class,incident_id FROM v2_shadow_basic_retirement_candidates
UNION ALL
SELECT attempt_id,class,incident_id FROM v2_shadow_repair_retirement_candidates;

CREATE VIEW v2_shadow_retirement_live AS
SELECT d.* FROM v2_shadow_retirement_decisions d JOIN v2_shadow_occupancy o USING(attempt_id)
JOIN v2_shadow_attempts x USING(attempt_id)
JOIN v2_shadow_generations g ON g.reservation_id=o.reservation_id
JOIN v2_shadow_policy_activations birth ON birth.enrollment_id=g.enrollment_id AND birth.activation_seq=g.activation_seq
JOIN v2_shadow_current_policies p ON p.enrollment_id=g.enrollment_id
JOIN v2_shadow_policy_activations current ON current.enrollment_id=p.enrollment_id AND current.activation_seq=p.activation_seq
JOIN v2_shadow_integrity_holds h ON h.enrollment_id=g.enrollment_id
JOIN v2_shadow_capabilities cap ON cap.enrollment_id=p.enrollment_id AND cap.activation_seq=p.activation_seq
JOIN v2_shadow_retirement_authority f ON f.singleton=1
JOIN v2_shadow_retirement_allowlist l ON l.enrollment_id=g.enrollment_id AND l.epoch=f.epoch AND l.nonce_sha256_hex=f.nonce_sha256_hex
JOIN control_hold_state ch ON ch.singleton=1
WHERE d.bucket=o.bucket AND d.physical_key=o.physical_key AND d.incarnation_id=o.incarnation_id
 AND (d.class='dead_orphan' OR d.encoded_bytes=o.reserved_bytes)
 AND o.released_at_ms IS NULL AND x.state IN ('verified','dead')
 AND f.state='armed' AND NOT EXISTS(SELECT 1 FROM v2_shadow_pending_fence_transitions) AND d.epoch=f.epoch AND d.nonce_sha256_hex=f.nonce_sha256_hex AND d.hold_revision=h.revision
 AND d.control_hold_epoch=ch.hold_epoch AND d.control_policy_epoch=ch.policy_epoch AND d.policy_revision=p.revision AND d.capability_revision=cap.revision AND l.capability_revision=cap.revision
 AND EXISTS(SELECT 1 FROM v2_shadow_retirement_class_candidates c WHERE c.attempt_id=d.attempt_id AND c.class=d.class AND c.incident_id IS d.incident_id)
 AND NOT EXISTS(SELECT 1 FROM v2_shadow_copy_references r WHERE r.attempt_id=d.attempt_id AND
   (r.released_at_ms IS NULL OR r.released_at_ms+660000>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)))
 AND NOT EXISTS(SELECT 1 FROM v2_shadow_open_holds r WHERE r.kind IN ('retirement','health') AND (r.enrollment_id IS NULL OR r.enrollment_id=g.enrollment_id))
 AND NOT EXISTS(SELECT 1 FROM credential_refresh_interlocks i WHERE i.account_id=birth.account_id AND i.phase NOT IN ('cleared','fenced_aborted'))
 AND NOT EXISTS(SELECT 1 FROM retention_holds rh JOIN v2_shadow_enrollments e ON e.enrollment_id=g.enrollment_id
   WHERE rh.released_at_ms IS NULL AND (rh.expires_at_ms IS NULL OR rh.expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))
     AND ((rh.scope_kind='dataset' AND rh.scope_id IN (e.dataset_id,e.source_dataset_id)) OR rh.scope_kind='global'))
 AND NOT EXISTS(SELECT 1 FROM v2_extended_holds rh WHERE rh.scope_kind='sink' AND rh.scope_id IN (birth.sink_id,current.sink_id)
   AND rh.released_at_ms IS NULL AND (rh.expires_at_ms IS NULL OR rh.expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)))
 AND (x.state!='dead' OR x.late_write_ends_at_ms+86400000<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))
 AND COALESCE(json_extract(birth.compiled_policy_json,'$.spec.retention.deletion_protection'),1)=0
 AND COALESCE(json_extract(current.compiled_policy_json,'$.spec.retention.deletion_protection'),1)=0
 AND NOT EXISTS(SELECT 1 FROM v2_shadow_policy_activations gov WHERE gov.enrollment_id=g.enrollment_id
   AND gov.activation_seq BETWEEN g.activation_seq AND p.activation_seq
   AND COALESCE(json_extract(gov.compiled_policy_json,'$.spec.retention.deletion_protection'),1)!=0)
 AND (d.token_grant_revision IS NULL OR EXISTS(SELECT 1 FROM v2_shadow_fresh_keyring k WHERE k.enrollment_id=g.enrollment_id))
 AND NOT EXISTS(SELECT 1 FROM v2_shadow_policy_activations gov WHERE gov.enrollment_id=g.enrollment_id
   AND gov.activation_seq BETWEEN g.activation_seq AND p.activation_seq
   AND d.decided_at_ms-COALESCE(x.terminal_at_ms,x.created_at_ms)<max(60000,COALESCE(json_extract(gov.compiled_policy_json,'$.spec.retention.safety_delay_ms'),60000)))
 AND (d.class!='recovery_proven' OR EXISTS(SELECT 1 FROM v2_shadow_drill_qualification q WHERE q.reservation_id=g.reservation_id AND q.qualified_at_ms+60000<=d.decided_at_ms))
 AND (d.class!='recovery_proven' OR NOT EXISTS(SELECT 1 FROM v2_shadow_scrub_schedule s WHERE s.reservation_id=g.reservation_id AND s.last_full_at_ms+60000>d.decided_at_ms))
 AND (d.class!='incident_superseded' OR EXISTS(SELECT 1 FROM v2_shadow_incident_resolutions r JOIN v2_shadow_drill_qualification q ON q.reservation_id=r.replacement_reservation_id
   WHERE r.incident_id=d.incident_id AND r.resolved_at_ms+60000<=d.decided_at_ms AND q.qualified_at_ms+60000<=d.decided_at_ms))
 AND (d.class!='early' OR EXISTS(SELECT 1 FROM v2_shadow_precommit_verifications v WHERE v.reservation_id=g.reservation_id AND v.ordinal=o.ordinal AND v.revision=o.attempt_set_revision
   AND v.verified_at_ms+60000<=d.decided_at_ms))
 AND CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)>=max(x.late_write_ends_at_ms+660000,
     COALESCE(x.terminal_at_ms,x.created_at_ms)+max(60000,COALESCE(json_extract(birth.compiled_policy_json,'$.spec.retention.safety_delay_ms'),60000),
                                                       COALESCE(json_extract(current.compiled_policy_json,'$.spec.retention.safety_delay_ms'),60000)))
 AND (x.state='verified' AND EXISTS(SELECT 1 FROM v2_shadow_r2_evidence e WHERE e.attempt_id=d.attempt_id AND e.r2_etag=d.r2_etag)
      OR x.state='dead' AND d.class='dead_orphan' AND EXISTS(SELECT 1 FROM v2_shadow_retirement_inspections i
    WHERE i.inspection_id=d.inspection_id AND i.attempt_id=d.attempt_id AND i.r2_etag IS d.r2_etag AND i.observed_bytes=d.encoded_bytes
      AND i.observed_at_ms+1800000>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)))
 AND (o.bucket!='carrack-v2-ciphertext-apac-tokyo' OR NOT EXISTS(
    SELECT 1 FROM v2_shadow_occupancy stage WHERE stage.reservation_id=o.reservation_id AND stage.bucket='carrack-v2-staging-apac-tokyo'
      AND stage.released_at_ms IS NULL AND (d.class IN ('recovery_proven','abandoned','incident_superseded') OR (stage.ordinal=o.ordinal AND stage.attempt_set_revision=o.attempt_set_revision))))
 AND (d.token_grant_revision IS NULL OR EXISTS(SELECT 1 FROM v2_shadow_retirement_lookups k
   JOIN v2_shadow_generations target ON target.reservation_id=k.reservation_id JOIN v2_shadow_fresh_sink s USING(enrollment_id,activation_seq)
   WHERE k.lookup_id=d.lookup_id AND s.grant_revision=d.token_grant_revision
     AND k.attempt_id=d.attempt_id AND k.grant_revision=s.grant_revision
     AND k.reservation_id= CASE WHEN d.class='incident_superseded' THEN (SELECT replacement_reservation_id FROM v2_shadow_incident_resolutions WHERE incident_id=d.incident_id)
                              ELSE g.reservation_id END
     AND k.verified_at_ms<=d.decided_at_ms AND k.verified_at_ms+1800000>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
     AND d.token_expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)+60000));

CREATE TRIGGER v2_shadow_retirement_decision_guard AFTER INSERT ON v2_shadow_retirement_decisions
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_retirement_live l WHERE l.decision_id=NEW.decision_id)
 OR EXISTS(SELECT 1 FROM v2_shadow_started_retirements s WHERE s.attempt_id=NEW.attempt_id)
 OR (NEW.token_grant_revision IS NOT NULL AND (NEW.token_expires_at_ms-NEW.decided_at_ms<3000000 OR NEW.token_observed_at_ms>NEW.decided_at_ms))
 OR ABS(NEW.decided_at_ms-CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))>15000
BEGIN SELECT RAISE(ABORT,'shadow retirement requires exact live typed eligibility, fences and full token reserve'); END;

CREATE TRIGGER v2_shadow_retirement_start_guard BEFORE INSERT ON v2_shadow_retirement_fence_log
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_retirement_live d JOIN v2_shadow_retirement_lock l ON l.singleton=1
 WHERE d.decision_id=NEW.decision_id AND l.lease_id=NEW.lease_id AND l.lease_expires_at_ms>NEW.started_at_ms
   AND NEW.started_at_ms>=d.decided_at_ms)
 OR EXISTS(SELECT 1 FROM v2_shadow_started_retirements s JOIN v2_shadow_retirement_decisions d ON d.attempt_id=s.attempt_id WHERE d.decision_id=NEW.decision_id)
 OR NEW.fence_seq!=1+COALESCE((SELECT fence_seq FROM v2_shadow_retirement_fence_log ORDER BY fence_seq DESC LIMIT 1),0)
 OR NEW.previous_chain_sha256_hex!=COALESCE((SELECT chain_sha256_hex FROM v2_shadow_retirement_fence_log ORDER BY fence_seq DESC LIMIT 1),printf('%064d',0))
 OR ABS(NEW.started_at_ms-CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))>5000
 OR (SELECT COUNT(*) FROM v2_shadow_retirement_fence_log WHERE lease_id=NEW.lease_id)>=4
BEGIN SELECT RAISE(ABORT,'shadow retirement start requires exact live decision, bounded lock and monotonic external fence'); END;
CREATE TRIGGER v2_shadow_fence_ack_guard BEFORE INSERT ON v2_shadow_fence_acknowledgements
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_retirement_fence_log l JOIN v2_shadow_retirement_live d USING(decision_id)
  JOIN v2_shadow_retirement_lock lock ON lock.singleton=1 AND lock.lease_id IS NOT NULL
  WHERE lock.lease_expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
   AND l.fence_seq=NEW.fence_seq AND l.chain_sha256_hex=NEW.chain_sha256_hex AND d.epoch=NEW.epoch AND d.nonce_sha256_hex=NEW.nonce_sha256_hex
   AND NEW.acknowledged_at_ms>=l.started_at_ms)
BEGIN SELECT RAISE(ABORT,'shadow external fence acknowledgement requires exact live start'); END;
CREATE TRIGGER v2_shadow_absence_guard BEFORE INSERT ON v2_shadow_absence_receipts
WHEN EXISTS(SELECT 1 FROM v2_shadow_fence_start_reconciliations r WHERE r.fence_seq=NEW.fence_seq)
 OR NOT EXISTS(SELECT 1 FROM v2_shadow_fence_acknowledgements f JOIN v2_shadow_retirement_fence_log l USING(fence_seq)
 JOIN v2_shadow_retirement_decisions d USING(decision_id) JOIN v2_shadow_attempts a ON a.attempt_id=d.attempt_id
 WHERE f.fence_seq=NEW.fence_seq AND d.attempt_id=NEW.attempt_id AND d.bucket=NEW.bucket AND d.physical_key=NEW.physical_key
  AND d.incarnation_id=NEW.incarnation_id AND NEW.confirmed_at_ms>=f.acknowledged_at_ms AND NEW.confirmed_at_ms>=a.late_write_ends_at_ms+660000
  AND (d.class!='dead_orphan' OR NEW.confirmed_at_ms>=a.late_write_ends_at_ms+86400000)
  AND ((NEW.bucket='carrack-v2-staging-apac-tokyo' AND NEW.multipart_empty_complete=1)
    OR (NEW.bucket='carrack-v2-ciphertext-apac-tokyo' AND (d.class='dead_orphan' OR NEW.completed_session_provenance=1))))
 OR ABS(NEW.confirmed_at_ms-CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))>30000
BEGIN SELECT RAISE(ABORT,'shadow occupancy release requires exact fenced absence plus session/late-write drain'); END;

-- A single account refresh interlock covers both lanes; do not begin a
-- refresh while an unresolved shadow irreversible start names that account.
CREATE TRIGGER v2_shadow_refresh_start_interlock BEFORE INSERT ON credential_refresh_interlocks
WHEN EXISTS(SELECT 1 FROM v2_shadow_started_retirements d JOIN v2_shadow_attempts x USING(attempt_id)
  JOIN v2_shadow_generations g USING(reservation_id) JOIN v2_shadow_policy_activations a USING(enrollment_id,activation_seq)
  WHERE a.account_id=NEW.account_id)
BEGIN SELECT RAISE(ABORT,'shared account refresh blocked by unresolved shadow retirement'); END;
CREATE TRIGGER v2_shadow_refresh_arm_interlock BEFORE UPDATE OF phase ON credential_refresh_interlocks
WHEN NEW.phase='interlock_armed' AND EXISTS(SELECT 1 FROM v2_shadow_started_retirements d JOIN v2_shadow_attempts x USING(attempt_id)
  JOIN v2_shadow_generations g USING(reservation_id) JOIN v2_shadow_policy_activations a USING(enrollment_id,activation_seq)
  WHERE a.account_id=NEW.account_id)
BEGIN SELECT RAISE(ABORT,'shared account refresh cannot arm during shadow retirement'); END;
CREATE TRIGGER v2_shadow_physical_fence_staging_copies_insert BEFORE INSERT ON staging_copies
WHEN EXISTS(SELECT 1 FROM v2_shadow_occupancy o JOIN storage_pools s ON s.bucket_name=o.bucket
 WHERE s.storage_pool_id=NEW.storage_pool_id AND o.physical_key=NEW.physical_key)
BEGIN SELECT RAISE(ABORT,'shadow physical key cannot enter another retirement lane'); END;
CREATE TRIGGER v2_shadow_physical_fence_staging_copies_update BEFORE UPDATE ON staging_copies
WHEN EXISTS(SELECT 1 FROM v2_shadow_occupancy o JOIN storage_pools s ON s.bucket_name=o.bucket
 WHERE s.storage_pool_id=NEW.storage_pool_id AND o.physical_key=NEW.physical_key)
BEGIN SELECT RAISE(ABORT,'shadow physical key cannot enter another retirement lane'); END;
CREATE TRIGGER v2_shadow_physical_fence_ingest_copy_deletions_insert BEFORE INSERT ON ingest_copy_deletions
WHEN EXISTS(SELECT 1 FROM v2_shadow_occupancy o JOIN storage_pools s ON s.bucket_name=o.bucket
 WHERE s.storage_pool_id=NEW.storage_pool_id AND o.physical_key=NEW.physical_key)
BEGIN SELECT RAISE(ABORT,'shadow physical key cannot enter another retirement lane'); END;
CREATE TRIGGER v2_shadow_physical_fence_ingest_copy_deletions_update BEFORE UPDATE ON ingest_copy_deletions
WHEN EXISTS(SELECT 1 FROM v2_shadow_occupancy o JOIN storage_pools s ON s.bucket_name=o.bucket
 WHERE s.storage_pool_id=NEW.storage_pool_id AND o.physical_key=NEW.physical_key)
BEGIN SELECT RAISE(ABORT,'shadow physical key cannot enter another retirement lane'); END;
CREATE TRIGGER v2_shadow_physical_fence_v2_gc_sweep_decisions_insert BEFORE INSERT ON v2_gc_sweep_decisions
WHEN EXISTS(SELECT 1 FROM v2_shadow_occupancy o WHERE o.bucket=NEW.bucket AND o.physical_key=NEW.physical_key)
BEGIN SELECT RAISE(ABORT,'shadow physical key cannot enter another retirement lane'); END;
CREATE TRIGGER v2_shadow_physical_fence_v2_gc_sweep_decisions_update BEFORE UPDATE ON v2_gc_sweep_decisions
WHEN EXISTS(SELECT 1 FROM v2_shadow_occupancy o WHERE o.bucket=NEW.bucket AND o.physical_key=NEW.physical_key)
BEGIN SELECT RAISE(ABORT,'shadow physical key cannot enter another retirement lane'); END;
CREATE TRIGGER v2_shadow_physical_fence_v2_temp_copy_retirements_insert BEFORE INSERT ON v2_temp_copy_retirements
WHEN EXISTS(SELECT 1 FROM v2_shadow_occupancy o WHERE o.bucket=NEW.bucket AND o.physical_key=NEW.physical_key)
BEGIN SELECT RAISE(ABORT,'shadow physical key cannot enter another retirement lane'); END;
CREATE TRIGGER v2_shadow_physical_fence_v2_temp_copy_retirements_update BEFORE UPDATE ON v2_temp_copy_retirements
WHEN EXISTS(SELECT 1 FROM v2_shadow_occupancy o WHERE o.bucket=NEW.bucket AND o.physical_key=NEW.physical_key)
BEGIN SELECT RAISE(ABORT,'shadow physical key cannot enter another retirement lane'); END;
CREATE TRIGGER v2_shadow_physical_legacy_fence BEFORE INSERT ON v2_shadow_occupancy
WHEN EXISTS(SELECT 1 FROM staging_copies c JOIN storage_pools s USING(storage_pool_id) WHERE s.bucket_name=NEW.bucket AND c.physical_key=NEW.physical_key)
 OR EXISTS(SELECT 1 FROM ingest_copy_deletions c JOIN storage_pools s USING(storage_pool_id) WHERE s.bucket_name=NEW.bucket AND c.physical_key=NEW.physical_key)
 OR EXISTS(SELECT 1 FROM v2_gc_sweep_decisions c WHERE c.bucket=NEW.bucket AND c.physical_key=NEW.physical_key)
 OR EXISTS(SELECT 1 FROM v2_temp_copy_retirements c WHERE c.bucket=NEW.bucket AND c.physical_key=NEW.physical_key)
BEGIN SELECT RAISE(ABORT,'legacy physical key fence excludes shadow occupancy'); END;

-- Durable authority and immutable history: also reject OR REPLACE on every
-- unique key (SQLite can otherwise skip DELETE triggers during replacement).
CREATE TRIGGER v2_shadow_marker_intents_no_replace BEFORE INSERT ON v2_shadow_marker_intents
WHEN EXISTS(SELECT 1 FROM v2_shadow_marker_intents p WHERE (p.reservation_id=NEW.reservation_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_marker_intents rejects replacement'); END;
CREATE TRIGGER v2_shadow_marker_intents_no_update BEFORE UPDATE ON v2_shadow_marker_intents
BEGIN SELECT RAISE(ABORT,'v2_shadow_marker_intents is immutable'); END;
CREATE TRIGGER v2_shadow_marker_intents_no_delete BEFORE DELETE ON v2_shadow_marker_intents
BEGIN SELECT RAISE(ABORT,'v2_shadow_marker_intents is durable'); END;
CREATE TRIGGER v2_shadow_marker_plans_no_replace BEFORE INSERT ON v2_shadow_marker_plans
WHEN EXISTS(SELECT 1 FROM v2_shadow_marker_plans p WHERE (p.reservation_id=NEW.reservation_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_marker_plans rejects replacement'); END;
CREATE TRIGGER v2_shadow_marker_plans_no_update BEFORE UPDATE ON v2_shadow_marker_plans
BEGIN SELECT RAISE(ABORT,'v2_shadow_marker_plans is immutable'); END;
CREATE TRIGGER v2_shadow_marker_plans_no_delete BEFORE DELETE ON v2_shadow_marker_plans
BEGIN SELECT RAISE(ABORT,'v2_shadow_marker_plans is durable'); END;
CREATE TRIGGER v2_shadow_marker_evidence_no_replace BEFORE INSERT ON v2_shadow_marker_evidence
WHEN EXISTS(SELECT 1 FROM v2_shadow_marker_evidence p WHERE (p.reservation_id=NEW.reservation_id)
 OR (p.account_id=NEW.account_id AND p.parent_id=NEW.parent_id AND p.object_name=NEW.object_name)
 OR (p.account_id=NEW.account_id AND p.provider_file_id=NEW.provider_file_id)
 OR (p.copy_attempt_id=NEW.copy_attempt_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_marker_evidence rejects replacement'); END;
CREATE TRIGGER v2_shadow_marker_evidence_no_update BEFORE UPDATE ON v2_shadow_marker_evidence
BEGIN SELECT RAISE(ABORT,'v2_shadow_marker_evidence is immutable'); END;
CREATE TRIGGER v2_shadow_marker_evidence_no_delete BEFORE DELETE ON v2_shadow_marker_evidence
BEGIN SELECT RAISE(ABORT,'v2_shadow_marker_evidence is durable'); END;
CREATE TRIGGER v2_shadow_marker_verifications_no_replace BEFORE INSERT ON v2_shadow_marker_verifications
WHEN EXISTS(SELECT 1 FROM v2_shadow_marker_verifications p WHERE (p.verification_id=NEW.verification_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_marker_verifications rejects replacement'); END;
CREATE TRIGGER v2_shadow_marker_verifications_no_update BEFORE UPDATE ON v2_shadow_marker_verifications
BEGIN SELECT RAISE(ABORT,'v2_shadow_marker_verifications is immutable'); END;
CREATE TRIGGER v2_shadow_marker_verifications_no_delete BEFORE DELETE ON v2_shadow_marker_verifications
BEGIN SELECT RAISE(ABORT,'v2_shadow_marker_verifications is durable'); END;
CREATE TRIGGER v2_shadow_head_anchors_no_replace BEFORE INSERT ON v2_shadow_head_anchors
WHEN EXISTS(SELECT 1 FROM v2_shadow_head_anchors p WHERE (p.enrollment_id=NEW.enrollment_id AND p.anchor_revision=NEW.anchor_revision)
 OR (p.anchor_sha256_hex=NEW.anchor_sha256_hex))
BEGIN SELECT RAISE(ABORT,'v2_shadow_head_anchors rejects replacement'); END;
CREATE TRIGGER v2_shadow_head_anchors_no_update BEFORE UPDATE ON v2_shadow_head_anchors
BEGIN SELECT RAISE(ABORT,'v2_shadow_head_anchors is immutable'); END;
CREATE TRIGGER v2_shadow_head_anchors_no_delete BEFORE DELETE ON v2_shadow_head_anchors
BEGIN SELECT RAISE(ABORT,'v2_shadow_head_anchors is durable'); END;
CREATE TRIGGER v2_shadow_anchor_receipts_no_replace BEFORE INSERT ON v2_shadow_anchor_receipts
WHEN EXISTS(SELECT 1 FROM v2_shadow_anchor_receipts p WHERE (p.enrollment_id=NEW.enrollment_id AND p.anchor_revision=NEW.anchor_revision AND p.custody_domain=NEW.custody_domain)
 OR (p.receipt_sha256_hex=NEW.receipt_sha256_hex))
BEGIN SELECT RAISE(ABORT,'v2_shadow_anchor_receipts rejects replacement'); END;
CREATE TRIGGER v2_shadow_anchor_receipts_no_update BEFORE UPDATE ON v2_shadow_anchor_receipts
BEGIN SELECT RAISE(ABORT,'v2_shadow_anchor_receipts is immutable'); END;
CREATE TRIGGER v2_shadow_anchor_receipts_no_delete BEFORE DELETE ON v2_shadow_anchor_receipts
BEGIN SELECT RAISE(ABORT,'v2_shadow_anchor_receipts is durable'); END;
CREATE TRIGGER v2_shadow_drill_batches_no_replace BEFORE INSERT ON v2_shadow_drill_batches
WHEN EXISTS(SELECT 1 FROM v2_shadow_drill_batches p WHERE (p.batch_id=NEW.batch_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_drill_batches rejects replacement'); END;
CREATE TRIGGER v2_shadow_drill_batches_no_update BEFORE UPDATE ON v2_shadow_drill_batches
BEGIN SELECT RAISE(ABORT,'v2_shadow_drill_batches is immutable'); END;
CREATE TRIGGER v2_shadow_drill_batches_no_delete BEFORE DELETE ON v2_shadow_drill_batches
BEGIN SELECT RAISE(ABORT,'v2_shadow_drill_batches is durable'); END;
CREATE TRIGGER v2_shadow_drill_targets_no_replace BEFORE INSERT ON v2_shadow_drill_targets
WHEN EXISTS(SELECT 1 FROM v2_shadow_drill_targets p WHERE (p.batch_id=NEW.batch_id AND p.reservation_id=NEW.reservation_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_drill_targets rejects replacement'); END;
CREATE TRIGGER v2_shadow_drill_targets_no_update BEFORE UPDATE ON v2_shadow_drill_targets
BEGIN SELECT RAISE(ABORT,'v2_shadow_drill_targets is immutable'); END;
CREATE TRIGGER v2_shadow_drill_targets_no_delete BEFORE DELETE ON v2_shadow_drill_targets
BEGIN SELECT RAISE(ABORT,'v2_shadow_drill_targets is durable'); END;
CREATE TRIGGER v2_shadow_drill_batch_seals_no_replace BEFORE INSERT ON v2_shadow_drill_batch_seals
WHEN EXISTS(SELECT 1 FROM v2_shadow_drill_batch_seals p WHERE (p.batch_id=NEW.batch_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_drill_batch_seals rejects replacement'); END;
CREATE TRIGGER v2_shadow_drill_batch_seals_no_update BEFORE UPDATE ON v2_shadow_drill_batch_seals
BEGIN SELECT RAISE(ABORT,'v2_shadow_drill_batch_seals is immutable'); END;
CREATE TRIGGER v2_shadow_drill_batch_seals_no_delete BEFORE DELETE ON v2_shadow_drill_batch_seals
BEGIN SELECT RAISE(ABORT,'v2_shadow_drill_batch_seals is durable'); END;
CREATE TRIGGER v2_shadow_drill_receipts_no_replace BEFORE INSERT ON v2_shadow_drill_receipts
WHEN EXISTS(SELECT 1 FROM v2_shadow_drill_receipts p WHERE (p.receipt_id=NEW.receipt_id)
 OR (p.signed_result_sha256_hex=NEW.signed_result_sha256_hex))
BEGIN SELECT RAISE(ABORT,'v2_shadow_drill_receipts rejects replacement'); END;
CREATE TRIGGER v2_shadow_drill_receipts_no_update BEFORE UPDATE ON v2_shadow_drill_receipts
BEGIN SELECT RAISE(ABORT,'v2_shadow_drill_receipts is immutable'); END;
CREATE TRIGGER v2_shadow_drill_receipts_no_delete BEFORE DELETE ON v2_shadow_drill_receipts
BEGIN SELECT RAISE(ABORT,'v2_shadow_drill_receipts is durable'); END;
CREATE TRIGGER v2_shadow_drill_generation_evidence_no_replace BEFORE INSERT ON v2_shadow_drill_generation_evidence
WHEN EXISTS(SELECT 1 FROM v2_shadow_drill_generation_evidence p WHERE (p.receipt_id=NEW.receipt_id AND p.reservation_id=NEW.reservation_id)
 OR (p.receipt_id=NEW.receipt_id AND p.generation_seq=NEW.generation_seq))
BEGIN SELECT RAISE(ABORT,'v2_shadow_drill_generation_evidence rejects replacement'); END;
CREATE TRIGGER v2_shadow_drill_generation_evidence_no_update BEFORE UPDATE ON v2_shadow_drill_generation_evidence
BEGIN SELECT RAISE(ABORT,'v2_shadow_drill_generation_evidence is immutable'); END;
CREATE TRIGGER v2_shadow_drill_generation_evidence_no_delete BEFORE DELETE ON v2_shadow_drill_generation_evidence
BEGIN SELECT RAISE(ABORT,'v2_shadow_drill_generation_evidence is durable'); END;
CREATE TRIGGER v2_shadow_drill_seals_no_replace BEFORE INSERT ON v2_shadow_drill_seals
WHEN EXISTS(SELECT 1 FROM v2_shadow_drill_seals p WHERE (p.receipt_id=NEW.receipt_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_drill_seals rejects replacement'); END;
CREATE TRIGGER v2_shadow_drill_seals_no_update BEFORE UPDATE ON v2_shadow_drill_seals
BEGIN SELECT RAISE(ABORT,'v2_shadow_drill_seals is immutable'); END;
CREATE TRIGGER v2_shadow_drill_seals_no_delete BEFORE DELETE ON v2_shadow_drill_seals
BEGIN SELECT RAISE(ABORT,'v2_shadow_drill_seals is durable'); END;
CREATE TRIGGER v2_shadow_drill_batch_completions_no_replace BEFORE INSERT ON v2_shadow_drill_batch_completions
WHEN EXISTS(SELECT 1 FROM v2_shadow_drill_batch_completions p WHERE (p.batch_id=NEW.batch_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_drill_batch_completions rejects replacement'); END;
CREATE TRIGGER v2_shadow_drill_batch_completions_no_update BEFORE UPDATE ON v2_shadow_drill_batch_completions
BEGIN SELECT RAISE(ABORT,'v2_shadow_drill_batch_completions is immutable'); END;
CREATE TRIGGER v2_shadow_drill_batch_completions_no_delete BEFORE DELETE ON v2_shadow_drill_batch_completions
BEGIN SELECT RAISE(ABORT,'v2_shadow_drill_batch_completions is durable'); END;
CREATE TRIGGER v2_shadow_scrub_intents_no_replace BEFORE INSERT ON v2_shadow_scrub_intents
WHEN EXISTS(SELECT 1 FROM v2_shadow_scrub_intents p WHERE (p.reservation_id=NEW.reservation_id AND p.ordinal=NEW.ordinal))
BEGIN SELECT RAISE(ABORT,'v2_shadow_scrub_intents rejects replacement'); END;
CREATE TRIGGER v2_shadow_scrub_intents_no_update BEFORE UPDATE ON v2_shadow_scrub_intents
BEGIN SELECT RAISE(ABORT,'v2_shadow_scrub_intents is immutable'); END;
CREATE TRIGGER v2_shadow_scrub_intents_no_delete BEFORE DELETE ON v2_shadow_scrub_intents
BEGIN SELECT RAISE(ABORT,'v2_shadow_scrub_intents is durable'); END;
CREATE TRIGGER v2_shadow_scrub_schedule_no_replace BEFORE INSERT ON v2_shadow_scrub_schedule
WHEN EXISTS(SELECT 1 FROM v2_shadow_scrub_schedule p WHERE (p.reservation_id=NEW.reservation_id AND p.ordinal=NEW.ordinal))
BEGIN SELECT RAISE(ABORT,'v2_shadow_scrub_schedule rejects replacement'); END;
CREATE TRIGGER v2_shadow_scrub_schedule_no_delete BEFORE DELETE ON v2_shadow_scrub_schedule
BEGIN SELECT RAISE(ABORT,'v2_shadow_scrub_schedule is durable'); END;
CREATE TRIGGER v2_shadow_scrub_executions_no_replace BEFORE INSERT ON v2_shadow_scrub_executions
WHEN EXISTS(SELECT 1 FROM v2_shadow_scrub_executions p WHERE (p.scrub_id=NEW.scrub_id)
 OR (p.grant_sha256_hex=NEW.grant_sha256_hex))
BEGIN SELECT RAISE(ABORT,'v2_shadow_scrub_executions rejects replacement'); END;
CREATE TRIGGER v2_shadow_scrub_executions_no_update BEFORE UPDATE ON v2_shadow_scrub_executions
BEGIN SELECT RAISE(ABORT,'v2_shadow_scrub_executions is immutable'); END;
CREATE TRIGGER v2_shadow_scrub_executions_no_delete BEFORE DELETE ON v2_shadow_scrub_executions
BEGIN SELECT RAISE(ABORT,'v2_shadow_scrub_executions is durable'); END;
CREATE TRIGGER v2_shadow_scrub_results_no_replace BEFORE INSERT ON v2_shadow_scrub_results
WHEN EXISTS(SELECT 1 FROM v2_shadow_scrub_results p WHERE (p.scrub_id=NEW.scrub_id)
 OR (p.receipt_sha256_hex=NEW.receipt_sha256_hex))
BEGIN SELECT RAISE(ABORT,'v2_shadow_scrub_results rejects replacement'); END;
CREATE TRIGGER v2_shadow_scrub_results_no_update BEFORE UPDATE ON v2_shadow_scrub_results
BEGIN SELECT RAISE(ABORT,'v2_shadow_scrub_results is immutable'); END;
CREATE TRIGGER v2_shadow_scrub_results_no_delete BEFORE DELETE ON v2_shadow_scrub_results
BEGIN SELECT RAISE(ABORT,'v2_shadow_scrub_results is durable'); END;
CREATE TRIGGER v2_shadow_copy_references_no_replace BEFORE INSERT ON v2_shadow_copy_references
WHEN EXISTS(SELECT 1 FROM v2_shadow_copy_references p WHERE (p.reference_id=NEW.reference_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_copy_references rejects replacement'); END;
CREATE TRIGGER v2_shadow_copy_references_no_delete BEFORE DELETE ON v2_shadow_copy_references
BEGIN SELECT RAISE(ABORT,'v2_shadow_copy_references is durable'); END;
CREATE TRIGGER v2_shadow_retirement_authority_no_replace BEFORE INSERT ON v2_shadow_retirement_authority
WHEN EXISTS(SELECT 1 FROM v2_shadow_retirement_authority p WHERE (p.singleton=NEW.singleton))
BEGIN SELECT RAISE(ABORT,'v2_shadow_retirement_authority rejects replacement'); END;
CREATE TRIGGER v2_shadow_retirement_authority_no_delete BEFORE DELETE ON v2_shadow_retirement_authority
BEGIN SELECT RAISE(ABORT,'v2_shadow_retirement_authority is durable'); END;
CREATE TRIGGER v2_shadow_retirement_allowlist_no_replace BEFORE INSERT ON v2_shadow_retirement_allowlist
WHEN EXISTS(SELECT 1 FROM v2_shadow_retirement_allowlist p WHERE (p.enrollment_id=NEW.enrollment_id AND p.epoch=NEW.epoch))
BEGIN SELECT RAISE(ABORT,'v2_shadow_retirement_allowlist rejects replacement'); END;
CREATE TRIGGER v2_shadow_retirement_allowlist_no_update BEFORE UPDATE ON v2_shadow_retirement_allowlist
BEGIN SELECT RAISE(ABORT,'v2_shadow_retirement_allowlist is immutable'); END;
CREATE TRIGGER v2_shadow_retirement_allowlist_no_delete BEFORE DELETE ON v2_shadow_retirement_allowlist
BEGIN SELECT RAISE(ABORT,'v2_shadow_retirement_allowlist is durable'); END;
CREATE TRIGGER v2_shadow_retirement_lock_no_replace BEFORE INSERT ON v2_shadow_retirement_lock
WHEN EXISTS(SELECT 1 FROM v2_shadow_retirement_lock p WHERE (p.singleton=NEW.singleton))
BEGIN SELECT RAISE(ABORT,'v2_shadow_retirement_lock rejects replacement'); END;
CREATE TRIGGER v2_shadow_retirement_lock_no_delete BEFORE DELETE ON v2_shadow_retirement_lock
BEGIN SELECT RAISE(ABORT,'v2_shadow_retirement_lock is durable'); END;
CREATE TRIGGER v2_shadow_retirement_lookups_no_replace BEFORE INSERT ON v2_shadow_retirement_lookups
WHEN EXISTS(SELECT 1 FROM v2_shadow_retirement_lookups p WHERE (p.lookup_id=NEW.lookup_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_retirement_lookups rejects replacement'); END;
CREATE TRIGGER v2_shadow_retirement_lookups_no_update BEFORE UPDATE ON v2_shadow_retirement_lookups
BEGIN SELECT RAISE(ABORT,'v2_shadow_retirement_lookups is immutable'); END;
CREATE TRIGGER v2_shadow_retirement_lookups_no_delete BEFORE DELETE ON v2_shadow_retirement_lookups
BEGIN SELECT RAISE(ABORT,'v2_shadow_retirement_lookups is durable'); END;
CREATE TRIGGER v2_shadow_retirement_decisions_no_replace BEFORE INSERT ON v2_shadow_retirement_decisions
WHEN EXISTS(SELECT 1 FROM v2_shadow_retirement_decisions p WHERE (p.decision_id=NEW.decision_id)
 OR (p.decision_sha256_hex=NEW.decision_sha256_hex))
BEGIN SELECT RAISE(ABORT,'v2_shadow_retirement_decisions rejects replacement'); END;
CREATE TRIGGER v2_shadow_retirement_decisions_no_update BEFORE UPDATE ON v2_shadow_retirement_decisions
BEGIN SELECT RAISE(ABORT,'v2_shadow_retirement_decisions is immutable'); END;
CREATE TRIGGER v2_shadow_retirement_decisions_no_delete BEFORE DELETE ON v2_shadow_retirement_decisions
BEGIN SELECT RAISE(ABORT,'v2_shadow_retirement_decisions is durable'); END;
CREATE TRIGGER v2_shadow_retirement_fence_log_no_replace BEFORE INSERT ON v2_shadow_retirement_fence_log
WHEN EXISTS(SELECT 1 FROM v2_shadow_retirement_fence_log p WHERE (p.fence_seq=NEW.fence_seq)
 OR (p.chain_sha256_hex=NEW.chain_sha256_hex)
 OR (p.decision_id=NEW.decision_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_retirement_fence_log rejects replacement'); END;
CREATE TRIGGER v2_shadow_retirement_fence_log_no_update BEFORE UPDATE ON v2_shadow_retirement_fence_log
BEGIN SELECT RAISE(ABORT,'v2_shadow_retirement_fence_log is immutable'); END;
CREATE TRIGGER v2_shadow_retirement_fence_log_no_delete BEFORE DELETE ON v2_shadow_retirement_fence_log
BEGIN SELECT RAISE(ABORT,'v2_shadow_retirement_fence_log is durable'); END;
CREATE TRIGGER v2_shadow_fence_acknowledgements_no_replace BEFORE INSERT ON v2_shadow_fence_acknowledgements
WHEN EXISTS(SELECT 1 FROM v2_shadow_fence_acknowledgements p WHERE (p.fence_seq=NEW.fence_seq))
BEGIN SELECT RAISE(ABORT,'v2_shadow_fence_acknowledgements rejects replacement'); END;
CREATE TRIGGER v2_shadow_fence_acknowledgements_no_update BEFORE UPDATE ON v2_shadow_fence_acknowledgements
BEGIN SELECT RAISE(ABORT,'v2_shadow_fence_acknowledgements is immutable'); END;
CREATE TRIGGER v2_shadow_fence_acknowledgements_no_delete BEFORE DELETE ON v2_shadow_fence_acknowledgements
BEGIN SELECT RAISE(ABORT,'v2_shadow_fence_acknowledgements is durable'); END;
CREATE TRIGGER v2_shadow_absence_receipts_no_replace BEFORE INSERT ON v2_shadow_absence_receipts
WHEN EXISTS(SELECT 1 FROM v2_shadow_absence_receipts p WHERE (p.attempt_id=NEW.attempt_id)
 OR (p.fence_seq=NEW.fence_seq))
BEGIN SELECT RAISE(ABORT,'v2_shadow_absence_receipts rejects replacement'); END;
CREATE TRIGGER v2_shadow_absence_receipts_no_update BEFORE UPDATE ON v2_shadow_absence_receipts
BEGIN SELECT RAISE(ABORT,'v2_shadow_absence_receipts is immutable'); END;
CREATE TRIGGER v2_shadow_absence_receipts_no_delete BEFORE DELETE ON v2_shadow_absence_receipts
BEGIN SELECT RAISE(ABORT,'v2_shadow_absence_receipts is durable'); END;

CREATE TRIGGER v2_shadow_incident_qualification_snapshot BEFORE INSERT ON v2_shadow_loss_incidents
WHEN NEW.kind='committed_loss' AND NEW.lost_before_qualification!=NOT EXISTS(
 SELECT 1 FROM v2_shadow_drill_mode_evidence a JOIN v2_shadow_drill_mode_evidence b USING(reservation_id,proof_id,batch_id)
 WHERE a.proof_id=NEW.affected_proof_id AND a.disposition='qualified' AND b.disposition='qualified'
   AND a.mode='api_clean_restore' AND b.mode='local_dir_restore' AND a.custody_domain!=b.custody_domain
   AND a.verified_at_ms<=NEW.confirmed_at_ms AND b.verified_at_ms<=NEW.confirmed_at_ms
   )
BEGIN SELECT RAISE(ABORT,'shadow loss incident must record exact qualification disposition at confirmation'); END;

CREATE TRIGGER v2_shadow_scrub_failed_hold AFTER INSERT ON v2_shadow_scrub_results
WHEN NEW.outcome!='verified'
BEGIN INSERT INTO v2_shadow_holds
 SELECT 'scrub:'||NEW.scrub_id,g.enrollment_id,'integrity',NEW.receipt_sha256_hex,NEW.recorded_at_ms,
    'shadow-scrub','Unverified exact scrub; hold discretionary work'
 FROM v2_shadow_scrub_executions x JOIN v2_shadow_generations g USING(reservation_id) WHERE x.scrub_id=NEW.scrub_id; END;

-- A fence transition is a durable intent before external CAS. Pending
-- transitions fence all decisions/locks; only exact acknowledgement can
-- advance D1 epoch. Prior history is never overwritten.
CREATE TABLE v2_shadow_fence_transitions (
    transition_id TEXT PRIMARY KEY NOT NULL,
    from_epoch INTEGER NOT NULL,
    from_nonce_sha256_hex TEXT NOT NULL,
    from_external_sha256_hex TEXT NOT NULL,
    to_epoch INTEGER NOT NULL UNIQUE CHECK(to_epoch=from_epoch+1),
    to_nonce_sha256_hex TEXT NOT NULL CHECK(length(to_nonce_sha256_hex)=64 AND to_nonce_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    to_state TEXT NOT NULL CHECK(to_state IN ('armed','disarmed')),
    to_external_sha256_hex TEXT NOT NULL CHECK(length(to_external_sha256_hex)=64 AND to_external_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    allowlist_sha256_hex TEXT NOT NULL CHECK(length(allowlist_sha256_hex)=64 AND allowlist_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    request_sha256_hex TEXT NOT NULL CHECK(length(request_sha256_hex)=64 AND request_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    actor TEXT NOT NULL,
    audit_reason TEXT NOT NULL CHECK(length(trim(audit_reason)) BETWEEN 8 AND 512),
    created_at_ms INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE v2_shadow_fence_transition_acks (
    transition_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_fence_transitions(transition_id),
    external_etag TEXT NOT NULL CHECK(length(external_etag)>0),
    external_sha256_hex TEXT NOT NULL,
    acknowledged_at_ms INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE v2_shadow_fence_transition_completions (
    transition_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_fence_transition_acks(transition_id),
    completed_at_ms INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE VIEW v2_shadow_pending_fence_transitions AS
SELECT t.* FROM v2_shadow_fence_transitions t WHERE NOT EXISTS(SELECT 1 FROM v2_shadow_fence_transition_completions c WHERE c.transition_id=t.transition_id);
CREATE TRIGGER v2_shadow_fence_transition_guard BEFORE INSERT ON v2_shadow_fence_transitions
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_retirement_authority a WHERE a.epoch=NEW.from_epoch AND a.nonce_sha256_hex=NEW.from_nonce_sha256_hex AND a.external_fence_sha256_hex=NEW.from_external_sha256_hex)
 OR EXISTS(SELECT 1 FROM v2_shadow_pending_fence_transitions)
 OR EXISTS(SELECT 1 FROM v2_shadow_started_retirements)
 OR EXISTS(SELECT 1 FROM v2_shadow_retirement_lock l WHERE l.lease_id IS NOT NULL OR l.free_since_ms+120000>NEW.created_at_ms)
 OR (NEW.to_state='armed' AND (NEW.to_nonce_sha256_hex=NEW.from_nonce_sha256_hex
     OR NOT EXISTS(SELECT 1 FROM v2_shadow_retirement_allowlist x WHERE x.epoch=NEW.to_epoch AND x.nonce_sha256_hex=NEW.to_nonce_sha256_hex)
     OR EXISTS(SELECT 1 FROM v2_shadow_retirement_allowlist x WHERE x.epoch=NEW.to_epoch AND x.nonce_sha256_hex!=NEW.to_nonce_sha256_hex)))
 OR (NEW.to_state='disarmed' AND EXISTS(SELECT 1 FROM v2_shadow_retirement_allowlist x WHERE x.epoch=NEW.to_epoch))
BEGIN SELECT RAISE(ABORT,'shadow fence intent requires exact epoch, empty starts and drained lock/allowlist'); END;
CREATE TRIGGER v2_shadow_fence_transition_ack_guard BEFORE INSERT ON v2_shadow_fence_transition_acks
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_pending_fence_transitions t WHERE t.transition_id=NEW.transition_id
 AND t.to_external_sha256_hex=NEW.external_sha256_hex AND NEW.acknowledged_at_ms>=t.created_at_ms)
BEGIN SELECT RAISE(ABORT,'shadow external fence transition acknowledgement does not match durable intent'); END;
CREATE TRIGGER v2_shadow_fence_transition_authority_guard BEFORE UPDATE ON v2_shadow_retirement_authority
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_pending_fence_transitions t JOIN v2_shadow_fence_transition_acks a USING(transition_id)
 WHERE t.from_epoch=OLD.epoch AND t.to_epoch=NEW.epoch AND t.to_nonce_sha256_hex=NEW.nonce_sha256_hex AND t.to_state=NEW.state
 AND t.to_external_sha256_hex=NEW.external_fence_sha256_hex AND NEW.updated_at_ms>=a.acknowledged_at_ms)
BEGIN SELECT RAISE(ABORT,'shadow fence epoch requires exact externally acknowledged transition'); END;
CREATE TRIGGER v2_shadow_fence_transition_complete AFTER UPDATE ON v2_shadow_retirement_authority
BEGIN INSERT INTO v2_shadow_fence_transition_completions SELECT transition_id,NEW.updated_at_ms
 FROM v2_shadow_pending_fence_transitions WHERE to_epoch=NEW.epoch; END;
CREATE TRIGGER v2_shadow_fence_transition_completion_guard BEFORE INSERT ON v2_shadow_fence_transition_completions
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_fence_transitions t JOIN v2_shadow_retirement_authority a ON a.epoch=t.to_epoch
 WHERE t.transition_id=NEW.transition_id AND a.nonce_sha256_hex=t.to_nonce_sha256_hex AND a.external_fence_sha256_hex=t.to_external_sha256_hex)
BEGIN SELECT RAISE(ABORT,'shadow fence completion requires committed external state'); END;
CREATE TRIGGER v2_shadow_fence_no_pending_lock BEFORE UPDATE ON v2_shadow_retirement_lock
WHEN NEW.lease_id IS NOT NULL AND EXISTS(SELECT 1 FROM v2_shadow_pending_fence_transitions)
BEGIN SELECT RAISE(ABORT,'pending shadow fence transition fences new lease'); END;
CREATE TRIGGER v2_shadow_allowlist_transition_frozen BEFORE INSERT ON v2_shadow_retirement_allowlist
WHEN EXISTS(SELECT 1 FROM v2_shadow_pending_fence_transitions)
BEGIN SELECT RAISE(ABORT,'pending shadow fence transition freezes exact allowlist'); END;
CREATE TRIGGER v2_shadow_fence_transitions_no_replace BEFORE INSERT ON v2_shadow_fence_transitions
WHEN EXISTS(SELECT 1 FROM v2_shadow_fence_transitions p WHERE p.transition_id=NEW.transition_id OR p.to_epoch=NEW.to_epoch)
BEGIN SELECT RAISE(ABORT,'v2_shadow_fence_transitions rejects replacement'); END;
CREATE TRIGGER v2_shadow_fence_transitions_no_update BEFORE UPDATE ON v2_shadow_fence_transitions
BEGIN SELECT RAISE(ABORT,'v2_shadow_fence_transitions is immutable'); END;
CREATE TRIGGER v2_shadow_fence_transitions_no_delete BEFORE DELETE ON v2_shadow_fence_transitions
BEGIN SELECT RAISE(ABORT,'v2_shadow_fence_transitions is durable'); END;
CREATE TRIGGER v2_shadow_fence_transition_acks_no_replace BEFORE INSERT ON v2_shadow_fence_transition_acks
WHEN EXISTS(SELECT 1 FROM v2_shadow_fence_transition_acks p WHERE p.transition_id=NEW.transition_id)
BEGIN SELECT RAISE(ABORT,'v2_shadow_fence_transition_acks rejects replacement'); END;
CREATE TRIGGER v2_shadow_fence_transition_acks_no_update BEFORE UPDATE ON v2_shadow_fence_transition_acks
BEGIN SELECT RAISE(ABORT,'v2_shadow_fence_transition_acks is immutable'); END;
CREATE TRIGGER v2_shadow_fence_transition_acks_no_delete BEFORE DELETE ON v2_shadow_fence_transition_acks
BEGIN SELECT RAISE(ABORT,'v2_shadow_fence_transition_acks is durable'); END;
CREATE TRIGGER v2_shadow_fence_transition_completions_no_replace BEFORE INSERT ON v2_shadow_fence_transition_completions
WHEN EXISTS(SELECT 1 FROM v2_shadow_fence_transition_completions p WHERE p.transition_id=NEW.transition_id)
BEGIN SELECT RAISE(ABORT,'v2_shadow_fence_transition_completions rejects replacement'); END;
CREATE TRIGGER v2_shadow_fence_transition_completions_no_update BEFORE UPDATE ON v2_shadow_fence_transition_completions
BEGIN SELECT RAISE(ABORT,'v2_shadow_fence_transition_completions is immutable'); END;
CREATE TRIGGER v2_shadow_fence_transition_completions_no_delete BEFORE DELETE ON v2_shadow_fence_transition_completions
BEGIN SELECT RAISE(ABORT,'v2_shadow_fence_transition_completions is durable'); END;

CREATE TABLE v2_shadow_fence_start_reconciliations (
    fence_seq INTEGER PRIMARY KEY REFERENCES v2_shadow_retirement_fence_log(fence_seq),
    attempt_id TEXT NOT NULL REFERENCES v2_shadow_occupancy(attempt_id),
    r2_etag TEXT CHECK(r2_etag IS NULL OR length(r2_etag)>0),
    encoded_bytes INTEGER NOT NULL CHECK(encoded_bytes>=0),
    present_evidence_sha256_hex TEXT NOT NULL CHECK(length(present_evidence_sha256_hex)=64 AND present_evidence_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    external_abandonment_sha256_hex TEXT NOT NULL CHECK(length(external_abandonment_sha256_hex)=64 AND external_abandonment_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    lease_id TEXT NOT NULL,
    reconciled_at_ms INTEGER NOT NULL,
    actor TEXT NOT NULL,
    audit_reason TEXT NOT NULL CHECK(length(trim(audit_reason)) BETWEEN 8 AND 512),
    CHECK((r2_etag IS NOT NULL AND encoded_bytes>0) OR (r2_etag IS NULL AND encoded_bytes=0))
) STRICT, WITHOUT ROWID;
CREATE TRIGGER v2_shadow_fence_start_reconciliation_guard BEFORE INSERT ON v2_shadow_fence_start_reconciliations
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_started_retirements d JOIN v2_shadow_retirement_fence_log l USING(fence_seq)
 JOIN v2_shadow_retirement_lock lock ON lock.singleton=1
 WHERE d.fence_seq=NEW.fence_seq AND d.attempt_id=NEW.attempt_id AND d.r2_etag IS NEW.r2_etag AND d.encoded_bytes=NEW.encoded_bytes
 AND (NEW.r2_etag IS NOT NULL OR (d.class='dead_orphan' AND NEW.encoded_bytes=0
   AND EXISTS(SELECT 1 FROM v2_shadow_retirement_inspections i WHERE i.inspection_id=d.inspection_id AND i.head_state='absent')
   AND NOT EXISTS(SELECT 1 FROM v2_shadow_fence_acknowledgements a WHERE a.fence_seq=NEW.fence_seq)))
 AND lock.lease_id=NEW.lease_id AND lock.lease_expires_at_ms>NEW.reconciled_at_ms
 AND NEW.lease_id!=l.lease_id AND NEW.reconciled_at_ms>=l.started_at_ms+90000
 AND (d.token_expires_at_ms IS NULL OR d.token_expires_at_ms<=NEW.reconciled_at_ms))
 OR ABS(NEW.reconciled_at_ms-CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))>5000
BEGIN SELECT RAISE(ABORT,'shadow started retirement abandonment requires expired start/token, new lease and exact retained or unacknowledged absent orphan evidence'); END;
CREATE TRIGGER v2_shadow_fence_start_reconciliations_no_replace BEFORE INSERT ON v2_shadow_fence_start_reconciliations
WHEN EXISTS(SELECT 1 FROM v2_shadow_fence_start_reconciliations WHERE fence_seq=NEW.fence_seq)
BEGIN SELECT RAISE(ABORT,'shadow started fence reconciliation rejects replacement'); END;
CREATE TRIGGER v2_shadow_fence_start_reconciliations_no_update BEFORE UPDATE ON v2_shadow_fence_start_reconciliations
BEGIN SELECT RAISE(ABORT,'shadow started fence reconciliation is immutable'); END;
CREATE TRIGGER v2_shadow_fence_start_reconciliations_no_delete BEFORE DELETE ON v2_shadow_fence_start_reconciliations
BEGIN SELECT RAISE(ABORT,'shadow started fence reconciliation is durable'); END;

-- Bounded per-attempt retirement inspection cursor (Class A mutable state,
-- O(active shadow copies)), avoiding unbounded audit/spend-ledger growth
-- and full-table MAX(created_at_ms) scans when rotating candidates.
CREATE TABLE v2_shadow_retirement_cursors (
    attempt_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_occupancy(attempt_id),
    last_inspected_at_ms INTEGER NOT NULL CHECK(last_inspected_at_ms>=0)
) STRICT, WITHOUT ROWID;
CREATE INDEX v2_shadow_retirement_cursors_time ON v2_shadow_retirement_cursors(last_inspected_at_ms);
CREATE TRIGGER v2_shadow_retirement_cursors_monotonic BEFORE UPDATE ON v2_shadow_retirement_cursors
WHEN NEW.attempt_id!=OLD.attempt_id OR NEW.last_inspected_at_ms<OLD.last_inspected_at_ms
BEGIN SELECT RAISE(ABORT,'v2_shadow_retirement_cursors advances monotonically'); END;
CREATE TRIGGER v2_shadow_retirement_cursors_no_replace BEFORE INSERT ON v2_shadow_retirement_cursors
WHEN EXISTS(SELECT 1 FROM v2_shadow_retirement_cursors WHERE attempt_id=NEW.attempt_id)
BEGIN SELECT RAISE(ABORT,'v2_shadow_retirement_cursors rejects replacement'); END;
CREATE TRIGGER v2_shadow_retirement_cursors_no_delete BEFORE DELETE ON v2_shadow_retirement_cursors
BEGIN SELECT RAISE(ABORT,'v2_shadow_retirement_cursors is durable'); END;

CREATE TABLE v2_shadow_retirement_inspections (
    inspection_id TEXT PRIMARY KEY NOT NULL,
    attempt_id TEXT NOT NULL REFERENCES v2_shadow_occupancy(attempt_id),
    bucket TEXT NOT NULL,
    physical_key TEXT NOT NULL,
    incarnation_id TEXT NOT NULL,
    head_state TEXT NOT NULL CHECK(head_state IN ('present','absent')),
    r2_etag TEXT CHECK(r2_etag IS NULL OR length(r2_etag)>0),
    observed_bytes INTEGER NOT NULL CHECK(observed_bytes>=0),
    observation_sha256_hex TEXT NOT NULL CHECK(length(observation_sha256_hex)=64 AND observation_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    observed_at_ms INTEGER NOT NULL,
    CHECK((head_state='present' AND r2_etag IS NOT NULL AND observed_bytes>0)
       OR (head_state='absent' AND r2_etag IS NULL AND observed_bytes=0))
) STRICT, WITHOUT ROWID;
CREATE TRIGGER v2_shadow_retirement_inspection_guard BEFORE INSERT ON v2_shadow_retirement_inspections
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_occupancy o JOIN v2_shadow_attempts a USING(attempt_id)
 WHERE o.attempt_id=NEW.attempt_id AND a.state='dead' AND o.released_at_ms IS NULL
  AND o.bucket=NEW.bucket AND o.physical_key=NEW.physical_key AND o.incarnation_id=NEW.incarnation_id
  AND NEW.observed_bytes<=o.reserved_bytes AND NEW.observed_at_ms>=a.late_write_ends_at_ms+86400000
  AND NOT EXISTS(SELECT 1 FROM v2_shadow_attempt_winners w WHERE w.attempt_id=a.attempt_id))
 OR ABS(NEW.observed_at_ms-CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))>30000
BEGIN SELECT RAISE(ABORT,'shadow orphan inspection requires exact never-winning dead copy and abandoned-session drain'); END;
CREATE TRIGGER v2_shadow_retirement_inspections_no_replace BEFORE INSERT ON v2_shadow_retirement_inspections
WHEN EXISTS(SELECT 1 FROM v2_shadow_retirement_inspections WHERE inspection_id=NEW.inspection_id)
BEGIN SELECT RAISE(ABORT,'shadow orphan inspection rejects replacement'); END;
CREATE TRIGGER v2_shadow_retirement_inspections_no_update BEFORE UPDATE ON v2_shadow_retirement_inspections
BEGIN SELECT RAISE(ABORT,'shadow orphan inspection is immutable'); END;
CREATE TRIGGER v2_shadow_retirement_inspections_no_delete BEFORE DELETE ON v2_shadow_retirement_inspections
BEGIN SELECT RAISE(ABORT,'shadow orphan inspection is durable'); END;

-- Refresh on the same Google account cannot bypass the canary fence just
-- by choosing a different enrolled sink on that account. Existing exact
-- canary guards still apply independently.
CREATE TRIGGER v2_shadow_refresh_shared_canary_account BEFORE INSERT ON credential_refresh_interlocks
WHEN NEW.sink_id!='gdrive-canary' AND EXISTS(SELECT 1 FROM v2_archive_sink_inventory s WHERE s.sink_id='gdrive-canary' AND s.account_id=NEW.account_id)
 AND (EXISTS(SELECT 1 FROM v2_temp_copy_retirements r WHERE r.state IN ('retire_committed','delete_started'))
   OR EXISTS(SELECT 1 FROM v2_temp_fence_transitions t WHERE t.completed_at_ms IS NULL))
BEGIN SELECT RAISE(ABORT,'shared Google account refresh waits for settled canary fence'); END;
