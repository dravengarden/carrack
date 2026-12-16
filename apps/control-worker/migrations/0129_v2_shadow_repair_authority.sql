-- Frozen repair lineage. Confirmed loss does not turn a missing Google
-- replica into a peer source; reconstruct from verified retained raw bytes.
CREATE TABLE v2_shadow_repair_source_pins (
    pin_id TEXT PRIMARY KEY NOT NULL,
    incident_id TEXT NOT NULL REFERENCES v2_shadow_loss_incidents(incident_id),
    affected_reservation_id TEXT NOT NULL REFERENCES v2_shadow_generations(reservation_id),
    ordinal TEXT,
    source_manifest_sha256_hex TEXT NOT NULL,
    source_pin_sha256_hex TEXT NOT NULL CHECK(length(source_pin_sha256_hex)=64 AND source_pin_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    plan_binding_digest_hex TEXT,
    logical_membership_root_sha256 TEXT NOT NULL,
    namespace_root_sha256 TEXT NOT NULL,
    verification_sha256_hex TEXT NOT NULL CHECK(length(verification_sha256_hex)=64 AND verification_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    verified_at_ms INTEGER NOT NULL,
    retained_until_ms INTEGER NOT NULL CHECK(retained_until_ms>verified_at_ms),
    CHECK((ordinal IS NULL)=(plan_binding_digest_hex IS NULL))
) STRICT, WITHOUT ROWID;

CREATE TRIGGER v2_shadow_repair_pin_guard BEFORE INSERT ON v2_shadow_repair_source_pins
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_loss_incidents i JOIN v2_shadow_generations g ON g.reservation_id=i.affected_reservation_id
 JOIN v2_shadow_windows w USING(reservation_id)
 WHERE i.incident_id=NEW.incident_id AND i.affected_reservation_id=NEW.affected_reservation_id
 AND g.logical_membership_root_sha256=NEW.logical_membership_root_sha256 AND g.namespace_root_sha256=NEW.namespace_root_sha256
 AND w.source_manifest_sha256_hex=NEW.source_manifest_sha256_hex
 AND NEW.verified_at_ms>=i.confirmed_at_ms
 AND NOT EXISTS(SELECT 1 FROM v2_shadow_incident_resolutions r WHERE r.incident_id=i.incident_id)
 AND ((i.kind='committed_loss' AND NEW.ordinal IS NULL)
   OR (i.kind='precommit_loss' AND NEW.ordinal=i.ordinal AND EXISTS(SELECT 1 FROM v2_shadow_object_plan p WHERE p.reservation_id=g.reservation_id
      AND p.ordinal=NEW.ordinal AND p.plan_binding_digest_hex=NEW.plan_binding_digest_hex))))
 OR ABS(NEW.verified_at_ms-CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))>60000
BEGIN SELECT RAISE(ABORT,'shadow repair source pin requires confirmed loss and exact frozen source roots/plan'); END;

CREATE TRIGGER v2_shadow_successor_source_guard BEFORE INSERT ON v2_shadow_generations
WHEN NEW.kind='successor_repair' AND NOT EXISTS(
 SELECT 1 FROM v2_shadow_repair_source_pins p JOIN v2_shadow_loss_incidents i USING(incident_id)
 WHERE i.incident_id=NEW.repair_incident_id AND i.enrollment_id=NEW.enrollment_id AND i.kind='committed_loss'
  AND p.ordinal IS NULL AND p.logical_membership_root_sha256=NEW.logical_membership_root_sha256 AND p.namespace_root_sha256=NEW.namespace_root_sha256
  AND p.retained_until_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))
BEGIN SELECT RAISE(ABORT,'successor slot requires independently verified retained original source'); END;

CREATE TABLE v2_shadow_repair_authorities (
    reservation_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_generations(reservation_id),
    incident_id TEXT NOT NULL REFERENCES v2_shadow_loss_incidents(incident_id),
    affected_reservation_id TEXT NOT NULL REFERENCES v2_shadow_generations(reservation_id),
    affected_proof_id TEXT NOT NULL REFERENCES v2_shadow_proofs(proof_id),
    original_window_reservation_id TEXT NOT NULL REFERENCES v2_shadow_windows(reservation_id),
    source_pin_id TEXT NOT NULL REFERENCES v2_shadow_repair_source_pins(pin_id),
    authority_sha256_hex TEXT NOT NULL CHECK(length(authority_sha256_hex)=64 AND authority_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    created_at_ms INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TRIGGER v2_shadow_repair_authority_guard BEFORE INSERT ON v2_shadow_repair_authorities
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_live_reservations g JOIN v2_shadow_loss_incidents i ON i.incident_id=g.repair_incident_id
 JOIN v2_shadow_repair_source_pins p ON p.pin_id=NEW.source_pin_id AND p.incident_id=i.incident_id
 JOIN v2_shadow_generations old ON old.reservation_id=i.affected_reservation_id
 WHERE g.reservation_id=NEW.reservation_id AND g.kind='successor_repair' AND i.incident_id=NEW.incident_id
  AND i.affected_reservation_id=NEW.affected_reservation_id AND i.affected_proof_id=NEW.affected_proof_id
  AND old.state='committed' AND p.logical_membership_root_sha256=g.logical_membership_root_sha256 AND p.namespace_root_sha256=g.namespace_root_sha256
  AND p.retained_until_ms>NEW.created_at_ms
  AND NEW.original_window_reservation_id= CASE WHEN old.kind='ordinary' THEN old.reservation_id
       ELSE (SELECT a.original_window_reservation_id FROM v2_shadow_repair_authorities a WHERE a.reservation_id=old.reservation_id) END )
BEGIN SELECT RAISE(ABORT,'shadow successor requires exact incident, original window, affected proof and retained source authority'); END;
CREATE TRIGGER v2_shadow_repair_window_guard BEFORE INSERT ON v2_shadow_windows
WHEN EXISTS(SELECT 1 FROM v2_shadow_generations g WHERE g.reservation_id=NEW.reservation_id AND g.kind='successor_repair')
 AND NOT EXISTS(SELECT 1 FROM v2_shadow_repair_authorities a JOIN v2_shadow_windows w ON w.reservation_id=a.original_window_reservation_id
 JOIN v2_shadow_repair_source_pins p ON p.pin_id=a.source_pin_id
 WHERE a.reservation_id=NEW.reservation_id AND w.source_manifest_sha256_hex=NEW.source_manifest_sha256_hex
   AND w.layout_spec_ref=NEW.layout_spec_ref AND w.encoder_revision=NEW.encoder_revision AND w.member_count=NEW.member_count
   AND p.source_pin_sha256_hex=NEW.source_pin_sha256_hex AND p.retained_until_ms=NEW.retained_until_ms)
BEGIN SELECT RAISE(ABORT,'shadow successor must retain original window membership and frozen encoder'); END;
CREATE TRIGGER v2_shadow_repair_data_plan_guard BEFORE INSERT ON v2_shadow_object_plan
WHEN NEW.role='data' AND EXISTS(SELECT 1 FROM v2_shadow_generations g WHERE g.reservation_id=NEW.reservation_id AND g.kind='successor_repair')
 AND NOT EXISTS(SELECT 1 FROM v2_shadow_repair_authorities a JOIN v2_shadow_object_plan p ON p.reservation_id=a.original_window_reservation_id AND p.ordinal=NEW.ordinal
 WHERE a.reservation_id=NEW.reservation_id AND p.role=NEW.role AND p.ordinal_index=NEW.ordinal_index AND p.wire_version=NEW.wire_version
   AND p.plaintext_bytes=NEW.plaintext_bytes AND p.plaintext_sha256_hex=NEW.plaintext_sha256_hex
   AND p.frozen_manifest_sha256_hex=NEW.frozen_manifest_sha256_hex AND p.first_member_ordinal=NEW.first_member_ordinal AND p.member_count=NEW.member_count)
BEGIN SELECT RAISE(ABORT,'shadow repair cannot change original data geometry or membership'); END;
CREATE TRIGGER v2_shadow_repair_plan_complete BEFORE INSERT ON v2_shadow_generation_signing_keys
WHEN EXISTS(SELECT 1 FROM v2_shadow_generations g WHERE g.reservation_id=NEW.reservation_id AND g.kind='successor_repair')
 AND NOT EXISTS(SELECT 1 FROM v2_shadow_repair_authorities a WHERE a.reservation_id=NEW.reservation_id AND
  (SELECT COUNT(*) FROM v2_shadow_object_plan WHERE reservation_id=a.original_window_reservation_id AND role='data')
   =(SELECT COUNT(*) FROM v2_shadow_object_plan WHERE reservation_id=NEW.reservation_id AND role='data'))
BEGIN SELECT RAISE(ABORT,'shadow repair requires all original data ordinals'); END;

CREATE TABLE v2_shadow_supersession_links (
    successor_reservation_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_repair_authorities(reservation_id),
    incident_id TEXT NOT NULL REFERENCES v2_shadow_loss_incidents(incident_id),
    affected_reservation_id TEXT NOT NULL REFERENCES v2_shadow_generations(reservation_id),
    affected_proof_id TEXT NOT NULL REFERENCES v2_shadow_proofs(proof_id),
    successor_proof_id TEXT NOT NULL UNIQUE REFERENCES v2_shadow_proofs(proof_id),
    signed_link_sha256_hex TEXT NOT NULL CHECK(length(signed_link_sha256_hex)=64 AND signed_link_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    signed_link_b64 TEXT NOT NULL CHECK(length(signed_link_b64) BETWEEN 4 AND 65536),
    created_at_ms INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE INDEX v2_shadow_supersession_affected ON v2_shadow_supersession_links(affected_reservation_id);
CREATE TRIGGER v2_shadow_supersession_guard BEFORE INSERT ON v2_shadow_supersession_links
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_repair_authorities a JOIN v2_shadow_live_reservations g USING(reservation_id)
 JOIN v2_shadow_proofs p USING(reservation_id)
 WHERE a.reservation_id=NEW.successor_reservation_id AND a.incident_id=NEW.incident_id
   AND a.affected_reservation_id=NEW.affected_reservation_id AND a.affected_proof_id=NEW.affected_proof_id
   AND p.proof_id=NEW.successor_proof_id AND NEW.created_at_ms>=p.verified_at_ms)
 OR EXISTS(SELECT 1 FROM v2_shadow_supersession_links l JOIN v2_shadow_generations g ON g.reservation_id=l.successor_reservation_id
   WHERE l.affected_reservation_id=NEW.affected_reservation_id AND g.state IN ('reserved','committed'))
BEGIN SELECT RAISE(ABORT,'shadow supersession must bind exact affected and replacement proof without forking'); END;

-- Initial revision is 1 (repair_seq remains zero). A new current slot
-- never modifies the previous attempt set, plan, winner, or charged bytes.
CREATE TABLE v2_shadow_attempt_sets (
    archive_id TEXT NOT NULL,
    reservation_id TEXT NOT NULL,
    generation_seq INTEGER NOT NULL,
    ordinal TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK(revision>0),
    plan_binding_digest_hex TEXT NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('initial','sink_only','reconstruction')),
    incident_id TEXT REFERENCES v2_shadow_loss_incidents(incident_id),
    source_pin_id TEXT REFERENCES v2_shadow_repair_source_pins(pin_id),
    retained_cipher_attempt_id TEXT REFERENCES v2_shadow_r2_evidence(attempt_id),
    created_at_ms INTEGER NOT NULL,
    PRIMARY KEY(reservation_id,ordinal,revision),
    UNIQUE(archive_id,reservation_id,generation_seq,ordinal,revision),
    FOREIGN KEY(archive_id,reservation_id,generation_seq) REFERENCES v2_shadow_generations(archive_id,reservation_id,generation_seq),
    FOREIGN KEY(reservation_id,ordinal) REFERENCES v2_shadow_object_plan(reservation_id,ordinal),
    CHECK((revision=1 AND kind='initial' AND incident_id IS NULL AND source_pin_id IS NULL AND retained_cipher_attempt_id IS NULL)
      OR (revision>1 AND kind='sink_only' AND incident_id IS NOT NULL AND source_pin_id IS NULL AND retained_cipher_attempt_id IS NOT NULL)
      OR (revision>1 AND kind='reconstruction' AND incident_id IS NOT NULL AND source_pin_id IS NOT NULL AND retained_cipher_attempt_id IS NULL))
) STRICT, WITHOUT ROWID;

CREATE TABLE v2_shadow_current_attempt_slots (
    reservation_id TEXT NOT NULL,
    ordinal TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK(revision>0),
    PRIMARY KEY(reservation_id,ordinal),
    FOREIGN KEY(reservation_id,ordinal,revision) REFERENCES v2_shadow_attempt_sets(reservation_id,ordinal,revision)
) STRICT, WITHOUT ROWID;

CREATE TABLE v2_shadow_attempt_winners (
    archive_id TEXT NOT NULL,
    reservation_id TEXT NOT NULL,
    generation_seq INTEGER NOT NULL,
    ordinal TEXT NOT NULL,
    revision INTEGER NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('staging','seal','sink_copy','marker_stage','marker_seal','marker_copy')),
    attempt_id TEXT NOT NULL UNIQUE REFERENCES v2_shadow_attempts(attempt_id),
    evidence_sha256_hex TEXT NOT NULL CHECK(length(evidence_sha256_hex)=64 AND evidence_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    PRIMARY KEY(archive_id,reservation_id,generation_seq,ordinal,revision,kind),
    FOREIGN KEY(archive_id,reservation_id,generation_seq) REFERENCES v2_shadow_generations(archive_id,reservation_id,generation_seq)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER v2_shadow_attempt_set_initial_guard BEFORE INSERT ON v2_shadow_attempt_sets
WHEN NEW.revision=1 AND NOT EXISTS(SELECT 1 FROM v2_shadow_live_reservations g JOIN v2_shadow_generation_signing_keys k USING(reservation_id)
 JOIN v2_shadow_object_plan p USING(reservation_id)
 WHERE g.reservation_id=NEW.reservation_id AND p.ordinal=NEW.ordinal AND p.plan_binding_digest_hex=NEW.plan_binding_digest_hex)
BEGIN SELECT RAISE(ABORT,'shadow initial attempt set requires signed complete plan'); END;

CREATE TRIGGER v2_shadow_attempt_set_repair_guard BEFORE INSERT ON v2_shadow_attempt_sets
WHEN NEW.revision>1 AND (
 NOT EXISTS(SELECT 1 FROM v2_shadow_generations g JOIN v2_shadow_current_policies p USING(enrollment_id,activation_seq)
   JOIN v2_shadow_capabilities c USING(enrollment_id,activation_seq)
   JOIN v2_shadow_current_attempt_slots s USING(reservation_id)
   JOIN v2_shadow_object_plan plan ON plan.reservation_id=g.reservation_id AND plan.ordinal=s.ordinal
   JOIN v2_shadow_loss_incidents i ON i.incident_id=NEW.incident_id
   WHERE g.reservation_id=NEW.reservation_id AND g.state='reserved' AND p.state IN ('active','paused') AND c.wave=2 AND c.repair_enabled=1
    AND s.ordinal=NEW.ordinal AND NEW.revision=s.revision+1 AND plan.plan_binding_digest_hex=NEW.plan_binding_digest_hex
    AND i.affected_reservation_id=g.reservation_id AND i.kind='precommit_loss' AND i.ordinal=s.ordinal
    AND NOT EXISTS(SELECT 1 FROM v2_shadow_incident_resolutions r WHERE r.incident_id=i.incident_id)
    AND NOT EXISTS(SELECT 1 FROM v2_shadow_abandonment_intents a WHERE a.reservation_id=g.reservation_id)
    AND NOT EXISTS(SELECT 1 FROM v2_shadow_loss_incidents loss WHERE loss.enrollment_id=g.enrollment_id AND loss.kind='committed_loss'
       AND g.kind='ordinary' AND NOT EXISTS(SELECT 1 FROM v2_shadow_incident_resolutions r WHERE r.incident_id=loss.incident_id)))
 OR EXISTS(SELECT 1 FROM v2_shadow_attempts a WHERE a.reservation_id=NEW.reservation_id AND a.ordinal=NEW.ordinal AND a.state='live')
 OR EXISTS(SELECT 1 FROM v2_shadow_attempt_grants g JOIN v2_shadow_attempts a USING(attempt_id)
   WHERE a.reservation_id=NEW.reservation_id AND a.ordinal=NEW.ordinal
   AND NOT EXISTS(SELECT 1 FROM v2_shadow_grant_reconciliations r WHERE r.grant_id=g.grant_id))
 OR EXISTS(SELECT 1 FROM v2_shadow_current_attempt_slots s WHERE s.reservation_id=NEW.reservation_id AND s.ordinal!=NEW.ordinal AND s.revision>1
   AND NOT EXISTS(SELECT 1 FROM v2_shadow_attempt_winners w WHERE w.reservation_id=s.reservation_id AND w.ordinal=s.ordinal AND w.revision=s.revision AND w.kind='sink_copy'))
 OR (NEW.kind='reconstruction' AND NOT EXISTS(SELECT 1 FROM v2_shadow_repair_source_pins p WHERE p.pin_id=NEW.source_pin_id
    AND p.incident_id=NEW.incident_id AND p.affected_reservation_id=NEW.reservation_id AND p.ordinal=NEW.ordinal
    AND p.plan_binding_digest_hex=NEW.plan_binding_digest_hex AND p.retained_until_ms>NEW.created_at_ms))
 OR (NEW.kind='sink_only' AND NOT EXISTS(SELECT 1 FROM v2_shadow_r2_evidence e JOIN v2_shadow_attempts a USING(attempt_id)
    JOIN v2_shadow_occupancy o USING(attempt_id) JOIN v2_shadow_attempt_winners w USING(attempt_id)
    WHERE e.attempt_id=NEW.retained_cipher_attempt_id AND a.reservation_id=NEW.reservation_id AND a.ordinal=NEW.ordinal
     AND a.kind='seal' AND a.state='verified' AND a.attempt_set_revision<NEW.revision AND a.plan_binding_digest_hex=NEW.plan_binding_digest_hex
     AND o.released_at_ms IS NULL AND NOT EXISTS(SELECT 1 FROM v2_shadow_retirement_fence_log l JOIN v2_shadow_retirement_decisions d USING(decision_id)
       WHERE d.attempt_id=e.attempt_id)))
)
BEGIN SELECT RAISE(ABORT,'shadow replacement revision requires exact confirmed loss, reconciled old set and retained verified source'); END;

CREATE TRIGGER v2_shadow_slot_birth BEFORE INSERT ON v2_shadow_current_attempt_slots
WHEN NEW.revision!=1
BEGIN SELECT RAISE(ABORT,'shadow current slot must begin at initial revision'); END;
CREATE TRIGGER v2_shadow_slot_cas BEFORE UPDATE ON v2_shadow_current_attempt_slots
WHEN NEW.reservation_id!=OLD.reservation_id OR NEW.ordinal!=OLD.ordinal OR NEW.revision!=OLD.revision+1
 OR NOT EXISTS(SELECT 1 FROM v2_shadow_attempt_sets s JOIN v2_shadow_generations g USING(reservation_id)
   WHERE s.reservation_id=NEW.reservation_id AND s.ordinal=NEW.ordinal AND s.revision=NEW.revision AND g.state='reserved')
BEGIN SELECT RAISE(ABORT,'shadow current slot revision requires exact reserved CAS'); END;

CREATE TRIGGER v2_shadow_attempt_set_advance AFTER INSERT ON v2_shadow_attempt_sets
BEGIN
 INSERT INTO v2_shadow_current_attempt_slots SELECT NEW.reservation_id,NEW.ordinal,1 WHERE NEW.revision=1;
 UPDATE v2_shadow_current_attempt_slots SET revision=NEW.revision WHERE NEW.revision>1 AND reservation_id=NEW.reservation_id AND ordinal=NEW.ordinal AND revision=NEW.revision-1;
 INSERT INTO v2_shadow_copy_references
 SELECT 'sink-only:'||NEW.reservation_id||':'||NEW.ordinal||':'||NEW.revision,NEW.retained_cipher_attempt_id,
    NEW.reservation_id,'retained_ciphertext',NEW.created_at_ms,NULL WHERE NEW.kind='sink_only';
END;
CREATE TRIGGER v2_shadow_signed_plan_slots AFTER INSERT ON v2_shadow_generation_signing_keys
BEGIN INSERT INTO v2_shadow_attempt_sets
 SELECT g.archive_id,g.reservation_id,g.generation_seq,p.ordinal,1,p.plan_binding_digest_hex,'initial',NULL,NULL,NULL,NEW.frozen_at_ms
 FROM v2_shadow_generations g JOIN v2_shadow_object_plan p USING(reservation_id) WHERE g.reservation_id=NEW.reservation_id; END;

CREATE TRIGGER v2_shadow_replacement_capacity_guard BEFORE INSERT ON v2_shadow_replacement_capacity
WHEN NEW.expected_capacity_revision!=(SELECT revision FROM v2_shadow_capacity_revision WHERE singleton=1)
 OR NOT EXISTS(SELECT 1 FROM v2_shadow_current_attempt_slots s JOIN v2_shadow_attempt_sets a USING(reservation_id,ordinal,revision)
   JOIN v2_shadow_object_plan p USING(reservation_id,ordinal) JOIN v2_shadow_generations g USING(reservation_id)
   JOIN v2_shadow_repair_source_pins pin ON pin.pin_id=a.source_pin_id
   WHERE s.reservation_id=NEW.reservation_id AND s.ordinal=NEW.ordinal AND s.revision=NEW.revision AND a.kind='reconstruction'
    AND g.state='reserved' AND NEW.planned_bytes=p.plaintext_bytes+p.ciphertext_bytes AND pin.retained_until_ms>NEW.allocated_at_ms
    AND NOT EXISTS(SELECT 1 FROM v2_shadow_abandonment_intents b WHERE b.reservation_id=g.reservation_id))
BEGIN SELECT RAISE(ABORT,'shadow replacement allocation must reserve full exact stage/seal footprint before work'); END;
CREATE TRIGGER v2_shadow_replacement_capacity_charge AFTER INSERT ON v2_shadow_replacement_capacity
BEGIN
 SELECT CASE WHEN EXISTS(SELECT 1 FROM v2_shadow_shared_capacity c WHERE c.protected_total_bytes>8589934592 OR c.successor_bytes>c.headroom_bytes OR
     c.successor_bytes>COALESCE((SELECT claim.slot_ceiling_bytes FROM v2_shadow_successor_capacity slot JOIN v2_shadow_successor_claims claim USING(reservation_id)),0))
  THEN RAISE(ABORT,'shadow replacement exceeds shared protected capacity') END;
 SELECT CASE WHEN EXISTS(SELECT 1 FROM v2_shadow_generations g JOIN v2_shadow_lineage_charges c USING(archive_id,generation_seq)
   JOIN v2_shadow_lineage_capacity b USING(archive_id,generation_seq) WHERE g.reservation_id=NEW.reservation_id AND c.kind='ordinary' AND c.bytes>b.ordinary_ceiling_bytes)
  THEN RAISE(ABORT,'shadow replacement exceeds ordinary lineage allowance') END;
 UPDATE v2_shadow_capacity_revision SET revision=revision+1 WHERE singleton=1;
END;

-- Only exact current ordinals may issue/accept work. An in-place repair
-- revision is eligible under its own confirmed-loss hold, not the ordinary
-- lane; abandonment and historical-loss preemption always fence it.
CREATE VIEW v2_shadow_live_attempt_slots AS
SELECT s.reservation_id,s.ordinal,s.revision,a.kind,a.plan_binding_digest_hex
FROM v2_shadow_current_attempt_slots s JOIN v2_shadow_attempt_sets a USING(reservation_id,ordinal,revision)
JOIN v2_shadow_generations g USING(reservation_id)
JOIN v2_shadow_current_policies p USING(enrollment_id,activation_seq)
JOIN v2_shadow_capabilities c USING(enrollment_id,activation_seq)
WHERE g.state='reserved' AND p.state IN ('active','paused')
 AND NOT EXISTS(SELECT 1 FROM v2_shadow_abandonment_intents b WHERE b.reservation_id=g.reservation_id)
 AND (EXISTS(SELECT 1 FROM v2_shadow_live_reservations l WHERE l.reservation_id=g.reservation_id)
  OR (s.revision>1 AND c.wave=2 AND c.repair_enabled=1
      AND NOT EXISTS(SELECT 1 FROM v2_shadow_loss_incidents i WHERE i.enrollment_id=g.enrollment_id AND i.kind='committed_loss'
          AND g.kind='ordinary' AND NOT EXISTS(SELECT 1 FROM v2_shadow_incident_resolutions r WHERE r.incident_id=i.incident_id))));

CREATE TRIGGER v2_shadow_attempt_current_plan BEFORE INSERT ON v2_shadow_attempts
WHEN NOT (
  (NEW.kind IN ('staging','seal','sink_copy') AND EXISTS(SELECT 1 FROM v2_shadow_live_attempt_slots s
    JOIN v2_shadow_object_plan p USING(reservation_id,ordinal)
    JOIN v2_shadow_generations g USING(reservation_id)
    JOIN v2_shadow_generation_escrow_bindings b USING(reservation_id)
    JOIN v2_shadow_fresh_keyring k USING(enrollment_id) JOIN v2_shadow_fresh_sink f USING(enrollment_id,activation_seq)
    JOIN v2_shadow_policy_activations a USING(enrollment_id,activation_seq)
    WHERE s.reservation_id=NEW.reservation_id AND s.ordinal=NEW.ordinal AND s.revision=NEW.attempt_set_revision
     AND s.plan_binding_digest_hex=NEW.plan_binding_digest_hex AND b.key_id_set_digest_hex=k.key_id_set_digest_hex
     AND ((NEW.kind='staging' AND s.kind!='sink_only' AND NEW.reserved_bytes=p.plaintext_bytes)
      OR (NEW.kind='seal' AND s.kind!='sink_only' AND NEW.reserved_bytes=p.ciphertext_bytes
        AND EXISTS(SELECT 1 FROM v2_shadow_attempt_winners w WHERE w.reservation_id=s.reservation_id AND w.ordinal=s.ordinal AND w.revision=s.revision AND w.kind='staging'))
      OR (NEW.kind='sink_copy' AND NEW.bucket=a.sink_id AND instr(NEW.physical_key,a.object_prefix)=1 AND instr(NEW.physical_key,NEW.attempt_id)>0
        AND (s.kind='sink_only' OR EXISTS(SELECT 1 FROM v2_shadow_attempt_winners w WHERE w.reservation_id=s.reservation_id AND w.ordinal=s.ordinal AND w.revision=s.revision AND w.kind='seal'))))))
  OR (NEW.kind IN ('marker_stage','marker_seal','marker_copy') AND NEW.ordinal='marker' AND NEW.attempt_set_revision=1 AND EXISTS(
    SELECT 1 FROM v2_shadow_marker_plans p JOIN v2_shadow_generations g USING(reservation_id)
    JOIN v2_shadow_policy_activations a USING(enrollment_id,activation_seq)
    JOIN v2_shadow_fresh_keyring k USING(enrollment_id) JOIN v2_shadow_fresh_sink f USING(enrollment_id,activation_seq)
    WHERE g.reservation_id=NEW.reservation_id AND g.state='committed' AND p.marker_sha256_hex=NEW.plan_binding_digest_hex
     AND NOT EXISTS(SELECT 1 FROM v2_shadow_marker_evidence m WHERE m.reservation_id=g.reservation_id)
     AND ((NEW.kind='marker_stage' AND NEW.reserved_bytes=p.plaintext_bytes)
       OR (NEW.kind='marker_seal' AND NEW.reserved_bytes=p.ciphertext_bytes AND EXISTS(SELECT 1 FROM v2_shadow_attempt_winners w WHERE w.reservation_id=g.reservation_id AND w.ordinal='marker' AND w.kind='marker_stage'))
       OR (NEW.kind='marker_copy' AND NEW.bucket=a.sink_id
          AND NEW.physical_key=a.object_prefix||'gen-'||g.generation_seq||'-'||g.reserved_checkpoint_sha256||'-att-'||NEW.attempt_id||'.committed.enc'
          AND EXISTS(SELECT 1 FROM v2_shadow_attempt_winners w WHERE w.reservation_id=g.reservation_id AND w.ordinal='marker' AND w.kind='marker_seal')))))
) OR EXISTS(SELECT 1 FROM v2_shadow_attempt_winners w WHERE w.reservation_id=NEW.reservation_id AND w.ordinal=NEW.ordinal AND w.revision=NEW.attempt_set_revision AND w.kind=NEW.kind)
 OR EXISTS(SELECT 1 FROM v2_shadow_attempts a WHERE a.reservation_id=NEW.reservation_id AND a.ordinal=NEW.ordinal AND a.attempt_set_revision=NEW.attempt_set_revision AND a.kind=NEW.kind AND a.state IN ('live','verified'))
BEGIN SELECT RAISE(ABORT,'shadow attempt requires exact current slot/marker plan, healthy scope and unique winner lane'); END;

CREATE VIEW v2_shadow_live_attempt_authority AS
SELECT a.* FROM v2_shadow_attempts a JOIN v2_shadow_generations g USING(reservation_id)
JOIN v2_shadow_fresh_keyring k USING(enrollment_id) JOIN v2_shadow_fresh_sink f USING(enrollment_id,activation_seq)
WHERE ((a.kind IN ('staging','seal','sink_copy') AND EXISTS(SELECT 1 FROM v2_shadow_live_attempt_slots s WHERE s.reservation_id=a.reservation_id AND s.ordinal=a.ordinal AND s.revision=a.attempt_set_revision))
 OR (a.kind IN ('marker_stage','marker_seal','marker_copy') AND g.state='committed' AND EXISTS(SELECT 1 FROM v2_shadow_marker_plans p WHERE p.reservation_id=g.reservation_id AND p.marker_sha256_hex=a.plan_binding_digest_hex)
    AND NOT EXISTS(SELECT 1 FROM v2_shadow_marker_evidence e WHERE e.reservation_id=g.reservation_id)));
CREATE TRIGGER v2_shadow_grant_current_slot BEFORE INSERT ON v2_shadow_attempt_grants
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_live_attempt_authority a WHERE a.attempt_id=NEW.attempt_id
 AND ((a.kind='staging' AND NEW.grant_kind='stage') OR (a.kind!='staging' AND a.kind=NEW.grant_kind))
 AND (a.reserved_bytes=0 OR EXISTS(SELECT 1 FROM v2_shadow_occupancy o WHERE o.attempt_id=a.attempt_id AND o.released_at_ms IS NULL)))
BEGIN SELECT RAISE(ABORT,'shadow grant fenced by current reservation/revision/occupancy'); END;
CREATE TRIGGER v2_shadow_attempt_verified_current BEFORE UPDATE ON v2_shadow_attempts
WHEN NEW.state='verified' AND (NOT EXISTS(SELECT 1 FROM v2_shadow_live_attempt_authority a WHERE a.attempt_id=OLD.attempt_id)
 OR NEW.terminal_at_ms>OLD.deadline_ms OR CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)>OLD.deadline_ms)
BEGIN SELECT RAISE(ABORT,'stale shadow attempt result is reconciliation evidence only'); END;
CREATE TRIGGER v2_shadow_r2_current_evidence BEFORE INSERT ON v2_shadow_r2_evidence
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_live_attempt_authority a WHERE a.attempt_id=NEW.attempt_id)
 OR EXISTS(SELECT 1 FROM v2_shadow_attempts a JOIN v2_shadow_object_plan p USING(reservation_id,ordinal)
   WHERE a.attempt_id=NEW.attempt_id AND a.kind='staging' AND p.plaintext_sha256_hex!=NEW.sha256_hex)
 OR EXISTS(SELECT 1 FROM v2_shadow_attempts a JOIN v2_shadow_marker_plans p USING(reservation_id)
   WHERE a.attempt_id=NEW.attempt_id AND a.kind='marker_stage' AND p.marker_sha256_hex!=NEW.sha256_hex)
BEGIN SELECT RAISE(ABORT,'shadow R2 evidence fenced by current plan/revision'); END;

CREATE TABLE v2_shadow_sink_evidence (
    attempt_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_attempts(attempt_id),
    reservation_id TEXT NOT NULL,
    ordinal TEXT NOT NULL,
    revision INTEGER NOT NULL,
    source_cipher_attempt_id TEXT NOT NULL REFERENCES v2_shadow_r2_evidence(attempt_id),
    sink_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    endpoint_generation TEXT NOT NULL,
    grant_revision INTEGER NOT NULL CHECK(grant_revision>0),
    provider_file_id TEXT NOT NULL CHECK(length(provider_file_id)>0),
    head_revision_id TEXT NOT NULL CHECK(length(head_revision_id)>0),
    parent_id TEXT NOT NULL,
    object_name TEXT NOT NULL,
    encoded_bytes INTEGER NOT NULL CHECK(encoded_bytes BETWEEN 1 AND 1073741824),
    cipher_sha256_hex TEXT NOT NULL CHECK(length(cipher_sha256_hex)=64 AND cipher_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    verification_mode TEXT NOT NULL CHECK(verification_mode IN ('full_readback','checksum_plus_envelope')),
    receipt_sha256_hex TEXT NOT NULL UNIQUE CHECK(length(receipt_sha256_hex)=64 AND receipt_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    verified_at_ms INTEGER NOT NULL,
    UNIQUE(reservation_id,ordinal,revision),
    UNIQUE(account_id,provider_file_id),
    UNIQUE(account_id,parent_id,object_name),
    FOREIGN KEY(reservation_id,ordinal,revision) REFERENCES v2_shadow_attempt_sets(reservation_id,ordinal,revision)
) STRICT, WITHOUT ROWID;
CREATE TRIGGER v2_shadow_sink_evidence_guard BEFORE INSERT ON v2_shadow_sink_evidence
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_attempts x JOIN v2_shadow_live_attempt_authority l USING(attempt_id)
 JOIN v2_shadow_generations g ON g.reservation_id=x.reservation_id
 JOIN v2_shadow_policy_activations a USING(enrollment_id,activation_seq)
 JOIN v2_shadow_fresh_sink f USING(enrollment_id,activation_seq)
 JOIN v2_shadow_attempt_sets s ON s.reservation_id=x.reservation_id AND s.ordinal=x.ordinal AND s.revision=x.attempt_set_revision
 JOIN v2_shadow_r2_evidence r ON r.attempt_id=NEW.source_cipher_attempt_id
 JOIN v2_shadow_occupancy o ON o.attempt_id=r.attempt_id
 JOIN v2_shadow_attempt_winners w ON w.attempt_id=r.attempt_id
 WHERE x.attempt_id=NEW.attempt_id AND x.kind='sink_copy' AND x.state='verified'
  AND x.reservation_id=NEW.reservation_id AND x.ordinal=NEW.ordinal AND x.attempt_set_revision=NEW.revision
  AND a.sink_id=NEW.sink_id AND a.account_id=NEW.account_id AND a.endpoint_generation=NEW.endpoint_generation
  AND f.grant_revision=NEW.grant_revision AND a.root_folder_id=NEW.parent_id AND x.physical_key=NEW.object_name
  AND r.encoded_bytes=NEW.encoded_bytes AND r.sha256_hex=NEW.cipher_sha256_hex AND o.released_at_ms IS NULL
  AND w.reservation_id=x.reservation_id AND w.ordinal=x.ordinal AND w.kind='seal'
  AND ((s.kind='sink_only' AND s.retained_cipher_attempt_id=r.attempt_id) OR (s.kind!='sink_only' AND w.revision=s.revision))
  AND NEW.verified_at_ms>=x.created_at_ms AND NEW.verified_at_ms<=x.deadline_ms)
 OR EXISTS(SELECT 1 FROM v2_shadow_marker_evidence e WHERE e.account_id=NEW.account_id AND (e.provider_file_id=NEW.provider_file_id OR (e.parent_id=NEW.parent_id AND e.object_name=NEW.object_name)))
BEGIN SELECT RAISE(ABORT,'shadow final Google evidence requires exact current verified sink attempt and retained ciphertext winner'); END;

CREATE TRIGGER v2_shadow_marker_cipher_evidence BEFORE INSERT ON v2_shadow_marker_evidence
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_attempt_winners w JOIN v2_shadow_r2_evidence e USING(attempt_id)
 JOIN v2_shadow_occupancy o USING(attempt_id)
 WHERE w.reservation_id=NEW.reservation_id AND w.ordinal='marker' AND w.kind='marker_seal'
 AND e.encoded_bytes=NEW.encoded_bytes AND e.sha256_hex=NEW.cipher_sha256_hex AND o.released_at_ms IS NULL)
 OR EXISTS(SELECT 1 FROM v2_shadow_sink_evidence e WHERE e.account_id=NEW.account_id AND (e.provider_file_id=NEW.provider_file_id OR (e.parent_id=NEW.parent_id AND e.object_name=NEW.object_name)))
BEGIN SELECT RAISE(ABORT,'shadow marker evidence must bind exact retained ciphertext winner and unique remote identity'); END;

CREATE TRIGGER v2_shadow_winner_guard BEFORE INSERT ON v2_shadow_attempt_winners
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_attempts a WHERE a.attempt_id=NEW.attempt_id AND a.state='verified'
 AND a.archive_id=NEW.archive_id AND a.reservation_id=NEW.reservation_id AND a.generation_seq=NEW.generation_seq
 AND a.ordinal=NEW.ordinal AND a.attempt_set_revision=NEW.revision AND a.kind=NEW.kind
 AND ((a.reserved_bytes>0 AND EXISTS(SELECT 1 FROM v2_shadow_live_attempt_authority l JOIN v2_shadow_r2_evidence e USING(attempt_id)
      WHERE l.attempt_id=a.attempt_id AND e.receipt_sha256_hex=NEW.evidence_sha256_hex))
   OR (a.kind='sink_copy' AND EXISTS(SELECT 1 FROM v2_shadow_sink_evidence e WHERE e.attempt_id=a.attempt_id AND e.receipt_sha256_hex=NEW.evidence_sha256_hex))
   OR (a.kind='marker_copy' AND EXISTS(SELECT 1 FROM v2_shadow_marker_evidence e WHERE e.copy_attempt_id=a.attempt_id AND e.receipt_sha256_hex=NEW.evidence_sha256_hex))))
BEGIN SELECT RAISE(ABORT,'shadow winner must bind exact immutable accepted evidence'); END;
CREATE TRIGGER v2_shadow_r2_winner AFTER UPDATE OF state ON v2_shadow_attempts
WHEN NEW.state='verified' AND NEW.reserved_bytes>0
BEGIN INSERT INTO v2_shadow_attempt_winners
 SELECT NEW.archive_id,NEW.reservation_id,NEW.generation_seq,NEW.ordinal,NEW.attempt_set_revision,NEW.kind,NEW.attempt_id,e.receipt_sha256_hex
 FROM v2_shadow_r2_evidence e WHERE e.attempt_id=NEW.attempt_id; END;
CREATE TRIGGER v2_shadow_sink_winner AFTER INSERT ON v2_shadow_sink_evidence
BEGIN INSERT INTO v2_shadow_attempt_winners
 SELECT a.archive_id,NEW.reservation_id,a.generation_seq,NEW.ordinal,NEW.revision,a.kind,NEW.attempt_id,NEW.receipt_sha256_hex
 FROM v2_shadow_attempts a WHERE a.attempt_id=NEW.attempt_id; END;
CREATE TRIGGER v2_shadow_marker_winner AFTER INSERT ON v2_shadow_marker_evidence
BEGIN INSERT INTO v2_shadow_attempt_winners
 SELECT a.archive_id,NEW.reservation_id,a.generation_seq,'marker',1,'marker_copy',a.attempt_id,NEW.receipt_sha256_hex
 FROM v2_shadow_attempts a WHERE a.attempt_id=NEW.copy_attempt_id; END;

-- Replacement evidence can close its exact incident before becoming valid
-- current proof authority. Never count the lost ordinal, including a newly
-- verified replacement, until that incident is resolved.
CREATE VIEW v2_shadow_current_sink_candidates AS
SELECT e.* FROM v2_shadow_sink_evidence e JOIN v2_shadow_current_attempt_slots s USING(reservation_id,ordinal,revision)
JOIN v2_shadow_attempt_winners w USING(attempt_id)
WHERE w.kind='sink_copy';
CREATE VIEW v2_shadow_current_sink_winners AS
SELECT e.* FROM v2_shadow_current_sink_candidates e
WHERE NOT EXISTS(SELECT 1 FROM v2_shadow_open_precommit_losses i WHERE i.reservation_id=e.reservation_id AND i.ordinal=e.ordinal);
CREATE TRIGGER v2_shadow_proof_current_winners BEFORE INSERT ON v2_shadow_proofs
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_generations g WHERE g.reservation_id=NEW.reservation_id
 AND g.planned_object_count=(SELECT COUNT(*) FROM v2_shadow_current_sink_winners w WHERE w.reservation_id=g.reservation_id)
 AND NOT EXISTS(SELECT 1 FROM v2_shadow_current_sink_winners w WHERE w.reservation_id=g.reservation_id AND w.verified_at_ms>NEW.verified_at_ms))
BEGIN SELECT RAISE(ABORT,'shadow proof requires every exact current final Google winner'); END;

CREATE TRIGGER v2_shadow_commit_current_authority BEFORE UPDATE OF state ON v2_shadow_generations
WHEN NEW.state='committed' AND (
 NOT EXISTS(SELECT 1 FROM v2_shadow_generation_escrow_bindings b JOIN v2_shadow_fresh_keyring k ON k.enrollment_id=OLD.enrollment_id
   JOIN v2_shadow_fresh_sink s ON s.enrollment_id=OLD.enrollment_id AND s.activation_seq=OLD.activation_seq
   WHERE b.reservation_id=OLD.reservation_id AND b.key_id_set_digest_hex=k.key_id_set_digest_hex AND b.grant_revision=s.grant_revision)
 OR NEW.planned_object_count!=(SELECT COUNT(*) FROM v2_shadow_current_sink_winners WHERE reservation_id=NEW.reservation_id)
 OR EXISTS(SELECT 1 FROM v2_shadow_open_precommit_losses i WHERE i.reservation_id=NEW.reservation_id)
 OR EXISTS(SELECT 1 FROM v2_shadow_attempts a WHERE a.reservation_id=NEW.reservation_id AND a.state='live')
 OR (NEW.kind='successor_repair' AND NOT EXISTS(SELECT 1 FROM v2_shadow_supersession_links l JOIN v2_shadow_repair_authorities a ON a.reservation_id=l.successor_reservation_id
     JOIN v2_shadow_repair_source_pins p ON p.pin_id=a.source_pin_id
     WHERE l.successor_reservation_id=NEW.reservation_id AND l.incident_id=NEW.repair_incident_id AND p.retained_until_ms>NEW.terminal_at_ms
       AND NOT EXISTS(SELECT 1 FROM v2_shadow_incident_resolutions r WHERE r.incident_id=l.incident_id)))
)
BEGIN SELECT RAISE(ABORT,'shadow commit requires live escrow, complete current attempt sets and exact repair link'); END;

-- Now that final evidence exists, create exact scrub rows atomically with
-- commit and marker publication. Schedules never accept caller-selected
-- revision/file identities.
CREATE TRIGGER v2_shadow_scrub_schedule_birth BEFORE INSERT ON v2_shadow_scrub_schedule
WHEN NEW.revision!=0 OR NEW.last_lookup_at_ms IS NOT NULL OR NEW.last_full_at_ms IS NOT NULL
 OR NOT EXISTS(SELECT 1 FROM v2_shadow_generations g WHERE g.reservation_id=NEW.reservation_id AND g.state='committed'
    AND ((NEW.ordinal!='marker' AND EXISTS(SELECT 1 FROM v2_shadow_current_sink_winners e WHERE e.reservation_id=g.reservation_id AND e.ordinal=NEW.ordinal
       AND e.attempt_id=NEW.copy_attempt_id AND e.sink_id=NEW.sink_id AND e.endpoint_generation=NEW.endpoint_generation
       AND e.provider_file_id=NEW.provider_file_id AND e.head_revision_id=NEW.head_revision_id AND e.encoded_bytes=NEW.encoded_bytes AND e.cipher_sha256_hex=NEW.cipher_sha256_hex
       AND NEW.next_lookup_at_ms=g.terminal_at_ms+604800000 AND NEW.next_full_at_ms=g.terminal_at_ms+2592000000))
      OR (NEW.ordinal='marker' AND EXISTS(SELECT 1 FROM v2_shadow_marker_evidence e WHERE e.reservation_id=g.reservation_id AND e.copy_attempt_id=NEW.copy_attempt_id
       AND e.sink_id=NEW.sink_id AND e.endpoint_generation=NEW.endpoint_generation AND e.provider_file_id=NEW.provider_file_id AND e.head_revision_id=NEW.head_revision_id
       AND e.encoded_bytes=NEW.encoded_bytes AND e.cipher_sha256_hex=NEW.cipher_sha256_hex
       AND NEW.next_lookup_at_ms=e.verified_at_ms+604800000 AND NEW.next_full_at_ms=e.verified_at_ms+2592000000))))
BEGIN SELECT RAISE(ABORT,'shadow scrub schedule requires exact committed final revision'); END;
-- Attach to intent insertion (which already belongs to the commit TX).
CREATE TRIGGER v2_shadow_scrub_schedule_from_intent AFTER INSERT ON v2_shadow_scrub_intents
WHEN NEW.ordinal!='marker'
BEGIN INSERT INTO v2_shadow_scrub_schedule
 SELECT e.reservation_id,e.ordinal,e.attempt_id,e.sink_id,e.endpoint_generation,e.provider_file_id,e.head_revision_id,e.encoded_bytes,e.cipher_sha256_hex,
   NEW.created_at_ms+604800000,NEW.created_at_ms+2592000000,NULL,NULL,0
 FROM v2_shadow_current_sink_winners e WHERE e.reservation_id=NEW.reservation_id AND e.ordinal=NEW.ordinal; END;
CREATE TRIGGER v2_shadow_scrub_schedule_from_marker AFTER INSERT ON v2_shadow_marker_evidence
BEGIN INSERT INTO v2_shadow_scrub_schedule VALUES(NEW.reservation_id,'marker',NEW.copy_attempt_id,NEW.sink_id,NEW.endpoint_generation,
 NEW.provider_file_id,NEW.head_revision_id,NEW.encoded_bytes,NEW.cipher_sha256_hex,NEW.verified_at_ms+604800000,NEW.verified_at_ms+2592000000,NULL,NULL,0); END;

-- Exact read-only verification grant, separate from generation proof and
-- ordinary periodic scrub. Its result cannot outlive its current ordinal
-- revision, pinned remote file/version, source custody or finite grant TTL.
CREATE TABLE v2_shadow_precommit_executions (
    verification_id TEXT PRIMARY KEY NOT NULL,
    reservation_id TEXT NOT NULL,
    ordinal TEXT NOT NULL,
    revision INTEGER NOT NULL,
    sink_attempt_id TEXT NOT NULL REFERENCES v2_shadow_sink_evidence(attempt_id),
    provider_file_id TEXT NOT NULL,
    head_revision_id TEXT NOT NULL,
    grant_revision INTEGER NOT NULL CHECK(grant_revision>0),
    grant_sha256_hex TEXT NOT NULL UNIQUE CHECK(length(grant_sha256_hex)=64 AND grant_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    source_pin_sha256_hex TEXT NOT NULL REFERENCES v2_shadow_ordinal_source_pins(pin_sha256_hex),
    issued_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL CHECK(expires_at_ms>issued_at_ms AND expires_at_ms-issued_at_ms<=600000),
    FOREIGN KEY(reservation_id,ordinal,revision) REFERENCES v2_shadow_attempt_sets(reservation_id,ordinal,revision)
) STRICT, WITHOUT ROWID;
CREATE TRIGGER v2_shadow_precommit_execution_guard BEFORE INSERT ON v2_shadow_precommit_executions
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_current_sink_winners e JOIN v2_shadow_live_attempt_slots s USING(reservation_id,ordinal,revision)
 JOIN v2_shadow_generations g USING(reservation_id) JOIN v2_shadow_fresh_sink f USING(enrollment_id,activation_seq)
 JOIN v2_shadow_ordinal_source_pins p ON p.pin_sha256_hex=NEW.source_pin_sha256_hex AND p.reservation_id=e.reservation_id AND p.ordinal=e.ordinal
 WHERE e.reservation_id=NEW.reservation_id AND e.ordinal=NEW.ordinal AND e.revision=NEW.revision AND e.attempt_id=NEW.sink_attempt_id
 AND e.provider_file_id=NEW.provider_file_id AND e.head_revision_id=NEW.head_revision_id AND f.grant_revision=NEW.grant_revision
 AND p.verified_at_ms<=NEW.issued_at_ms AND p.retained_until_ms>NEW.expires_at_ms)
 OR ABS(NEW.issued_at_ms-CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))>60000
BEGIN SELECT RAISE(ABORT,'shadow precommit grant requires exact current verified sink ordinal and retained source pin'); END;
CREATE TRIGGER v2_shadow_precommit_executions_no_replace BEFORE INSERT ON v2_shadow_precommit_executions
WHEN EXISTS(SELECT 1 FROM v2_shadow_precommit_executions WHERE verification_id=NEW.verification_id OR grant_sha256_hex=NEW.grant_sha256_hex)
BEGIN SELECT RAISE(ABORT,'shadow precommit execution rejects replacement'); END;
CREATE TRIGGER v2_shadow_precommit_executions_no_update BEFORE UPDATE ON v2_shadow_precommit_executions
BEGIN SELECT RAISE(ABORT,'shadow precommit execution is immutable'); END;
CREATE TRIGGER v2_shadow_precommit_executions_no_delete BEFORE DELETE ON v2_shadow_precommit_executions
BEGIN SELECT RAISE(ABORT,'shadow precommit execution is durable'); END;

CREATE TABLE v2_shadow_precommit_verifications (
    verification_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_precommit_executions(verification_id),
    reservation_id TEXT NOT NULL,
    ordinal TEXT NOT NULL,
    revision INTEGER NOT NULL,
    sink_attempt_id TEXT NOT NULL REFERENCES v2_shadow_sink_evidence(attempt_id),
    provider_file_id TEXT NOT NULL,
    head_revision_id TEXT NOT NULL,
    grant_revision INTEGER NOT NULL CHECK(grant_revision>0),
    source_pin_sha256_hex TEXT NOT NULL CHECK(length(source_pin_sha256_hex)=64 AND source_pin_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    source_retained_until_ms INTEGER NOT NULL,
    receipt_sha256_hex TEXT NOT NULL UNIQUE CHECK(length(receipt_sha256_hex)=64 AND receipt_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    verified_at_ms INTEGER NOT NULL,
    FOREIGN KEY(reservation_id,ordinal,revision) REFERENCES v2_shadow_attempt_sets(reservation_id,ordinal,revision),
    CHECK(source_retained_until_ms>verified_at_ms)
) STRICT, WITHOUT ROWID;
CREATE TRIGGER v2_shadow_precommit_verification_guard BEFORE INSERT ON v2_shadow_precommit_verifications
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_precommit_executions x WHERE x.verification_id=NEW.verification_id
 AND x.reservation_id=NEW.reservation_id AND x.ordinal=NEW.ordinal AND x.revision=NEW.revision AND x.sink_attempt_id=NEW.sink_attempt_id
 AND x.provider_file_id=NEW.provider_file_id AND x.head_revision_id=NEW.head_revision_id AND x.grant_revision=NEW.grant_revision
 AND x.source_pin_sha256_hex=NEW.source_pin_sha256_hex AND NEW.verified_at_ms BETWEEN x.issued_at_ms AND x.expires_at_ms
 AND CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)<=x.expires_at_ms)
 OR NOT EXISTS(SELECT 1 FROM v2_shadow_current_sink_winners e JOIN v2_shadow_live_attempt_slots s USING(reservation_id,ordinal,revision)
 JOIN v2_shadow_generations g USING(reservation_id) JOIN v2_shadow_fresh_sink f USING(enrollment_id,activation_seq)
 JOIN v2_shadow_windows w USING(reservation_id)
 WHERE e.attempt_id=NEW.sink_attempt_id AND e.reservation_id=NEW.reservation_id AND e.ordinal=NEW.ordinal AND e.revision=NEW.revision
 AND e.provider_file_id=NEW.provider_file_id AND e.head_revision_id=NEW.head_revision_id AND f.grant_revision=NEW.grant_revision
 AND w.retained_until_ms>=NEW.source_retained_until_ms AND NEW.verified_at_ms>=e.verified_at_ms)
 OR ABS(NEW.verified_at_ms-CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))>60000
BEGIN SELECT RAISE(ABORT,'shadow precommit full verification must bind current exact ordinal and retained source'); END;

CREATE TRIGGER v2_shadow_incident_resolution_guard BEFORE INSERT ON v2_shadow_incident_resolutions
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_loss_incidents i JOIN v2_shadow_generations g ON g.reservation_id=NEW.replacement_reservation_id
 WHERE i.incident_id=NEW.incident_id AND i.enrollment_id=g.enrollment_id AND NEW.resolved_at_ms>=i.confirmed_at_ms
  AND ((i.kind='committed_loss' AND g.state='committed' AND g.kind='successor_repair' AND EXISTS(
       SELECT 1 FROM v2_shadow_supersession_links l WHERE l.successor_reservation_id=g.reservation_id AND l.incident_id=i.incident_id
        AND l.affected_reservation_id=i.affected_reservation_id AND l.affected_proof_id=i.affected_proof_id)
       AND EXISTS(SELECT 1 FROM v2_shadow_anchored_heads a WHERE a.reservation_id=g.reservation_id)
       AND EXISTS(SELECT 1 FROM v2_shadow_drill_qualification q WHERE q.reservation_id=g.reservation_id))
    OR (i.kind='precommit_loss' AND g.reservation_id=i.affected_reservation_id AND
       ((g.state='reserved' AND EXISTS(SELECT 1 FROM v2_shadow_current_attempt_slots s JOIN v2_shadow_attempt_sets a USING(reservation_id,ordinal,revision)
          JOIN v2_shadow_current_sink_candidates e USING(reservation_id,ordinal,revision)
          WHERE s.reservation_id=g.reservation_id AND s.ordinal=i.ordinal AND a.incident_id=i.incident_id AND s.revision>1))
         OR (g.state='abandoned' AND EXISTS(SELECT 1 FROM v2_shadow_abandonment_reconciliations ar WHERE ar.reservation_id=g.reservation_id)
             AND ((g.terminal_reason='missing_source' AND EXISTS(SELECT 1 FROM v2_shadow_open_holds h WHERE h.enrollment_id=g.enrollment_id AND h.kind='source'))
               OR g.terminal_reason IN ('reconciled_failure','repair_preemption','operator_abandonment')))))))
 OR ABS(NEW.resolved_at_ms-CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))>60000
BEGIN SELECT RAISE(ABORT,'shadow loss resolution requires exact qualified successor or reconciled precommit replacement'); END;

CREATE TABLE v2_shadow_wave2_acceptances (
    enrollment_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_enrollments(enrollment_id),
    successor_reservation_id TEXT NOT NULL REFERENCES v2_shadow_generations(reservation_id),
    precommit_reservation_id TEXT NOT NULL REFERENCES v2_shadow_generations(reservation_id),
    acceptance_sha256_hex TEXT NOT NULL CHECK(length(acceptance_sha256_hex)=64 AND acceptance_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    accepted_at_ms INTEGER NOT NULL,
    actor TEXT NOT NULL,
    audit_reason TEXT NOT NULL CHECK(length(trim(audit_reason)) BETWEEN 8 AND 512)
) STRICT, WITHOUT ROWID;
CREATE TRIGGER v2_shadow_wave2_acceptance_guard BEFORE INSERT ON v2_shadow_wave2_acceptances
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_generations g JOIN v2_shadow_incident_resolutions r ON r.replacement_reservation_id=g.reservation_id
 JOIN v2_shadow_loss_incidents i USING(incident_id)
 WHERE g.reservation_id=NEW.successor_reservation_id AND g.enrollment_id=NEW.enrollment_id AND g.state='committed' AND i.kind='committed_loss')
 OR NOT EXISTS(SELECT 1 FROM v2_shadow_generations g JOIN v2_shadow_incident_resolutions r ON r.replacement_reservation_id=g.reservation_id
 JOIN v2_shadow_loss_incidents i USING(incident_id)
 WHERE g.reservation_id=NEW.precommit_reservation_id AND g.enrollment_id=NEW.enrollment_id AND g.state='committed' AND i.kind='precommit_loss'
  AND EXISTS(SELECT 1 FROM v2_shadow_drill_qualification q WHERE q.reservation_id=g.reservation_id))
BEGIN SELECT RAISE(ABORT,'shadow early mode needs both accepted repair paths'); END;
CREATE TRIGGER v2_shadow_early_capability_insert BEFORE INSERT ON v2_shadow_capabilities
WHEN NEW.early_retirement_enabled=1 AND NOT EXISTS(SELECT 1 FROM v2_shadow_wave2_acceptances a WHERE a.enrollment_id=NEW.enrollment_id)
BEGIN SELECT RAISE(ABORT,'shadow early mode is disabled until both repair paths accepted'); END;
CREATE TRIGGER v2_shadow_early_capability_update BEFORE UPDATE ON v2_shadow_capabilities
WHEN NEW.early_retirement_enabled=1 AND NOT EXISTS(SELECT 1 FROM v2_shadow_wave2_acceptances a WHERE a.enrollment_id=NEW.enrollment_id)
BEGIN SELECT RAISE(ABORT,'shadow early mode is disabled until both repair paths accepted'); END;

CREATE TRIGGER v2_shadow_retained_ref_release_guard BEFORE UPDATE OF released_at_ms ON v2_shadow_copy_references
WHEN OLD.kind='retained_ciphertext' AND NEW.released_at_ms IS NOT NULL
 AND EXISTS(SELECT 1 FROM v2_shadow_current_attempt_slots s JOIN v2_shadow_attempt_sets a USING(reservation_id,ordinal,revision)
   JOIN v2_shadow_generations g USING(reservation_id)
   WHERE s.reservation_id=OLD.holder_reservation_id AND a.retained_cipher_attempt_id=OLD.attempt_id
    AND g.state='reserved' AND NOT EXISTS(SELECT 1 FROM v2_shadow_current_sink_winners w
        WHERE w.reservation_id=s.reservation_id AND w.ordinal=s.ordinal AND w.revision=s.revision))
BEGIN SELECT RAISE(ABORT,'retained ciphertext remains pinned while current sink-only retry requires it'); END;

CREATE TRIGGER v2_shadow_incident_not_superseded BEFORE INSERT ON v2_shadow_loss_incidents
WHEN NEW.kind='committed_loss' AND EXISTS(SELECT 1 FROM v2_shadow_supersession_links l
 JOIN v2_shadow_generations g ON g.reservation_id=l.successor_reservation_id
 WHERE l.affected_reservation_id=NEW.affected_reservation_id AND g.state='committed')
BEGIN SELECT RAISE(ABORT,'confirmed loss must identify current replacement proof, not superseded history'); END;

-- Durable authority and immutable history: also reject OR REPLACE on every
-- unique key (SQLite can otherwise skip DELETE triggers during replacement).
CREATE TRIGGER v2_shadow_repair_source_pins_no_replace BEFORE INSERT ON v2_shadow_repair_source_pins
WHEN EXISTS(SELECT 1 FROM v2_shadow_repair_source_pins p WHERE (p.pin_id=NEW.pin_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_repair_source_pins rejects replacement'); END;
CREATE TRIGGER v2_shadow_repair_source_pins_no_update BEFORE UPDATE ON v2_shadow_repair_source_pins
BEGIN SELECT RAISE(ABORT,'v2_shadow_repair_source_pins is immutable'); END;
CREATE TRIGGER v2_shadow_repair_source_pins_no_delete BEFORE DELETE ON v2_shadow_repair_source_pins
BEGIN SELECT RAISE(ABORT,'v2_shadow_repair_source_pins is durable'); END;
CREATE TRIGGER v2_shadow_repair_authorities_no_replace BEFORE INSERT ON v2_shadow_repair_authorities
WHEN EXISTS(SELECT 1 FROM v2_shadow_repair_authorities p WHERE (p.reservation_id=NEW.reservation_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_repair_authorities rejects replacement'); END;
CREATE TRIGGER v2_shadow_repair_authorities_no_update BEFORE UPDATE ON v2_shadow_repair_authorities
BEGIN SELECT RAISE(ABORT,'v2_shadow_repair_authorities is immutable'); END;
CREATE TRIGGER v2_shadow_repair_authorities_no_delete BEFORE DELETE ON v2_shadow_repair_authorities
BEGIN SELECT RAISE(ABORT,'v2_shadow_repair_authorities is durable'); END;
CREATE TRIGGER v2_shadow_supersession_links_no_replace BEFORE INSERT ON v2_shadow_supersession_links
WHEN EXISTS(SELECT 1 FROM v2_shadow_supersession_links p WHERE (p.successor_reservation_id=NEW.successor_reservation_id)
 OR (p.successor_proof_id=NEW.successor_proof_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_supersession_links rejects replacement'); END;
CREATE TRIGGER v2_shadow_supersession_links_no_update BEFORE UPDATE ON v2_shadow_supersession_links
BEGIN SELECT RAISE(ABORT,'v2_shadow_supersession_links is immutable'); END;
CREATE TRIGGER v2_shadow_supersession_links_no_delete BEFORE DELETE ON v2_shadow_supersession_links
BEGIN SELECT RAISE(ABORT,'v2_shadow_supersession_links is durable'); END;
CREATE TRIGGER v2_shadow_attempt_sets_no_replace BEFORE INSERT ON v2_shadow_attempt_sets
WHEN EXISTS(SELECT 1 FROM v2_shadow_attempt_sets p WHERE (p.reservation_id=NEW.reservation_id AND p.ordinal=NEW.ordinal AND p.revision=NEW.revision)
 OR (p.archive_id=NEW.archive_id AND p.reservation_id=NEW.reservation_id AND p.generation_seq=NEW.generation_seq AND p.ordinal=NEW.ordinal AND p.revision=NEW.revision))
BEGIN SELECT RAISE(ABORT,'v2_shadow_attempt_sets rejects replacement'); END;
CREATE TRIGGER v2_shadow_attempt_sets_no_update BEFORE UPDATE ON v2_shadow_attempt_sets
BEGIN SELECT RAISE(ABORT,'v2_shadow_attempt_sets is immutable'); END;
CREATE TRIGGER v2_shadow_attempt_sets_no_delete BEFORE DELETE ON v2_shadow_attempt_sets
BEGIN SELECT RAISE(ABORT,'v2_shadow_attempt_sets is durable'); END;
CREATE TRIGGER v2_shadow_current_attempt_slots_no_replace BEFORE INSERT ON v2_shadow_current_attempt_slots
WHEN EXISTS(SELECT 1 FROM v2_shadow_current_attempt_slots p WHERE (p.reservation_id=NEW.reservation_id AND p.ordinal=NEW.ordinal))
BEGIN SELECT RAISE(ABORT,'v2_shadow_current_attempt_slots rejects replacement'); END;
CREATE TRIGGER v2_shadow_current_attempt_slots_no_delete BEFORE DELETE ON v2_shadow_current_attempt_slots
BEGIN SELECT RAISE(ABORT,'v2_shadow_current_attempt_slots is durable'); END;
CREATE TRIGGER v2_shadow_attempt_winners_no_replace BEFORE INSERT ON v2_shadow_attempt_winners
WHEN EXISTS(SELECT 1 FROM v2_shadow_attempt_winners p WHERE (p.archive_id=NEW.archive_id AND p.reservation_id=NEW.reservation_id AND p.generation_seq=NEW.generation_seq AND p.ordinal=NEW.ordinal AND p.revision=NEW.revision AND p.kind=NEW.kind)
 OR (p.attempt_id=NEW.attempt_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_attempt_winners rejects replacement'); END;
CREATE TRIGGER v2_shadow_attempt_winners_no_update BEFORE UPDATE ON v2_shadow_attempt_winners
BEGIN SELECT RAISE(ABORT,'v2_shadow_attempt_winners is immutable'); END;
CREATE TRIGGER v2_shadow_attempt_winners_no_delete BEFORE DELETE ON v2_shadow_attempt_winners
BEGIN SELECT RAISE(ABORT,'v2_shadow_attempt_winners is durable'); END;
CREATE TRIGGER v2_shadow_sink_evidence_no_replace BEFORE INSERT ON v2_shadow_sink_evidence
WHEN EXISTS(SELECT 1 FROM v2_shadow_sink_evidence p WHERE (p.attempt_id=NEW.attempt_id)
 OR (p.account_id=NEW.account_id AND p.parent_id=NEW.parent_id AND p.object_name=NEW.object_name)
 OR (p.account_id=NEW.account_id AND p.provider_file_id=NEW.provider_file_id)
 OR (p.reservation_id=NEW.reservation_id AND p.ordinal=NEW.ordinal AND p.revision=NEW.revision)
 OR (p.receipt_sha256_hex=NEW.receipt_sha256_hex))
BEGIN SELECT RAISE(ABORT,'v2_shadow_sink_evidence rejects replacement'); END;
CREATE TRIGGER v2_shadow_sink_evidence_no_update BEFORE UPDATE ON v2_shadow_sink_evidence
BEGIN SELECT RAISE(ABORT,'v2_shadow_sink_evidence is immutable'); END;
CREATE TRIGGER v2_shadow_sink_evidence_no_delete BEFORE DELETE ON v2_shadow_sink_evidence
BEGIN SELECT RAISE(ABORT,'v2_shadow_sink_evidence is durable'); END;
CREATE TRIGGER v2_shadow_precommit_verifications_no_replace BEFORE INSERT ON v2_shadow_precommit_verifications
WHEN EXISTS(SELECT 1 FROM v2_shadow_precommit_verifications p WHERE (p.verification_id=NEW.verification_id)
 OR (p.receipt_sha256_hex=NEW.receipt_sha256_hex))
BEGIN SELECT RAISE(ABORT,'v2_shadow_precommit_verifications rejects replacement'); END;
CREATE TRIGGER v2_shadow_precommit_verifications_no_update BEFORE UPDATE ON v2_shadow_precommit_verifications
BEGIN SELECT RAISE(ABORT,'v2_shadow_precommit_verifications is immutable'); END;
CREATE TRIGGER v2_shadow_precommit_verifications_no_delete BEFORE DELETE ON v2_shadow_precommit_verifications
BEGIN SELECT RAISE(ABORT,'v2_shadow_precommit_verifications is durable'); END;
CREATE TRIGGER v2_shadow_wave2_acceptances_no_replace BEFORE INSERT ON v2_shadow_wave2_acceptances
WHEN EXISTS(SELECT 1 FROM v2_shadow_wave2_acceptances p WHERE (p.enrollment_id=NEW.enrollment_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_wave2_acceptances rejects replacement'); END;
CREATE TRIGGER v2_shadow_wave2_acceptances_no_update BEFORE UPDATE ON v2_shadow_wave2_acceptances
BEGIN SELECT RAISE(ABORT,'v2_shadow_wave2_acceptances is immutable'); END;
CREATE TRIGGER v2_shadow_wave2_acceptances_no_delete BEFORE DELETE ON v2_shadow_wave2_acceptances
BEGIN SELECT RAISE(ABORT,'v2_shadow_wave2_acceptances is durable'); END;

CREATE TRIGGER v2_shadow_discretionary_attempt_guard BEFORE INSERT ON v2_shadow_attempts
WHEN NEW.kind IN ('staging','seal','sink_copy') AND NOT EXISTS(
 SELECT 1 FROM v2_shadow_generations g JOIN v2_shadow_discretionary_health h USING(enrollment_id)
 JOIN v2_shadow_budget_open b USING(enrollment_id) WHERE g.reservation_id=NEW.reservation_id)
BEGIN SELECT RAISE(ABORT,'shadow discretionary attempt admission held by current health or budget'); END;
CREATE TRIGGER v2_shadow_discretionary_grant_guard BEFORE INSERT ON v2_shadow_attempt_grants
WHEN NEW.grant_kind IN ('stage','seal','sink_copy') AND NOT EXISTS(
 SELECT 1 FROM v2_shadow_generations g JOIN v2_shadow_discretionary_health h USING(enrollment_id)
 JOIN v2_shadow_budget_open b USING(enrollment_id) WHERE g.reservation_id=NEW.reservation_id)
BEGIN SELECT RAISE(ABORT,'shadow discretionary grant admission held by current health or budget'); END;

-- Exact immutable reconstruction locator for each ordinal. A source window
-- digest alone cannot authorize early retirement of an individual object.
CREATE TABLE v2_shadow_ordinal_source_pins (
    pin_sha256_hex TEXT PRIMARY KEY NOT NULL CHECK(length(pin_sha256_hex)=64 AND pin_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    reservation_id TEXT NOT NULL,
    ordinal TEXT NOT NULL,
    plan_binding_digest_hex TEXT NOT NULL,
    plaintext_sha256_hex TEXT NOT NULL,
    plaintext_bytes INTEGER NOT NULL CHECK(plaintext_bytes>0),
    immutable_locator_digest_hex TEXT NOT NULL CHECK(length(immutable_locator_digest_hex)=64 AND immutable_locator_digest_hex NOT GLOB '*[^0-9a-f]*'),
    verification_sha256_hex TEXT NOT NULL CHECK(length(verification_sha256_hex)=64 AND verification_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    verified_at_ms INTEGER NOT NULL,
    retained_until_ms INTEGER NOT NULL CHECK(retained_until_ms>verified_at_ms),
    FOREIGN KEY(reservation_id,ordinal) REFERENCES v2_shadow_object_plan(reservation_id,ordinal)
) STRICT, WITHOUT ROWID;
CREATE TRIGGER v2_shadow_ordinal_pin_guard BEFORE INSERT ON v2_shadow_ordinal_source_pins
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_object_plan p JOIN v2_shadow_generations g USING(reservation_id)
 JOIN v2_shadow_windows w USING(reservation_id)
 WHERE p.reservation_id=NEW.reservation_id AND p.ordinal=NEW.ordinal AND g.state IN ('reserved','committed')
  AND p.plan_binding_digest_hex=NEW.plan_binding_digest_hex AND p.plaintext_sha256_hex=NEW.plaintext_sha256_hex
  AND p.plaintext_bytes=NEW.plaintext_bytes AND w.retained_until_ms>=NEW.retained_until_ms)
 OR ABS(NEW.verified_at_ms-CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))>60000
BEGIN SELECT RAISE(ABORT,'shadow source pin requires exact retained immutable plan ordinal'); END;
CREATE TRIGGER v2_shadow_precommit_source_pin_guard BEFORE INSERT ON v2_shadow_precommit_verifications
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_ordinal_source_pins p JOIN v2_shadow_object_plan o USING(reservation_id,ordinal)
 WHERE p.pin_sha256_hex=NEW.source_pin_sha256_hex AND p.reservation_id=NEW.reservation_id AND p.ordinal=NEW.ordinal
 AND p.plan_binding_digest_hex=o.plan_binding_digest_hex AND p.retained_until_ms>=NEW.source_retained_until_ms
 AND p.verified_at_ms<=NEW.verified_at_ms)
BEGIN SELECT RAISE(ABORT,'shadow precommit verification requires exact immutable ordinal source pin'); END;
CREATE TRIGGER v2_shadow_ordinal_source_pins_no_replace BEFORE INSERT ON v2_shadow_ordinal_source_pins
WHEN EXISTS(SELECT 1 FROM v2_shadow_ordinal_source_pins WHERE pin_sha256_hex=NEW.pin_sha256_hex)
BEGIN SELECT RAISE(ABORT,'shadow ordinal source pin rejects replacement'); END;
CREATE TRIGGER v2_shadow_ordinal_source_pins_no_update BEFORE UPDATE ON v2_shadow_ordinal_source_pins
BEGIN SELECT RAISE(ABORT,'shadow ordinal source pin is immutable'); END;
CREATE TRIGGER v2_shadow_ordinal_source_pins_no_delete BEFORE DELETE ON v2_shadow_ordinal_source_pins
BEGIN SELECT RAISE(ABORT,'shadow ordinal source pin is durable'); END;

-- A superseded preallocation may release its *unused* portion once the
-- exact old attempt set is fenced and drained; physical residues stay charged.
CREATE TRIGGER v2_shadow_replacement_release_guard BEFORE INSERT ON v2_shadow_replacement_releases
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_current_attempt_slots s WHERE s.reservation_id=NEW.reservation_id AND s.ordinal=NEW.ordinal AND s.revision>NEW.revision)
 OR EXISTS(SELECT 1 FROM v2_shadow_attempts a WHERE a.reservation_id=NEW.reservation_id AND a.ordinal=NEW.ordinal AND a.attempt_set_revision=NEW.revision AND a.state='live')
BEGIN SELECT RAISE(ABORT,'shadow unused replacement capacity release requires fenced drained old revision'); END;
CREATE TRIGGER v2_shadow_replacement_release_advance AFTER INSERT ON v2_shadow_replacement_releases
BEGIN UPDATE v2_shadow_capacity_revision SET revision=revision+1 WHERE singleton=1; END;

-- Physical Google files are not interchangeable between the old canary
-- and independent shadow scope, even if a caller supplies a second name.
CREATE TRIGGER v2_shadow_sink_no_legacy_file BEFORE INSERT ON v2_shadow_sink_evidence
WHEN EXISTS(SELECT 1 FROM v2_sink_publication_evidence e WHERE e.account_id=NEW.account_id AND e.provider_file_id=NEW.provider_file_id)
BEGIN SELECT RAISE(ABORT,'Google file identity already belongs to legacy evidence'); END;
CREATE TRIGGER v2_shadow_marker_no_legacy_file BEFORE INSERT ON v2_shadow_marker_evidence
WHEN EXISTS(SELECT 1 FROM v2_sink_publication_evidence e WHERE e.account_id=NEW.account_id AND e.provider_file_id=NEW.provider_file_id)
BEGIN SELECT RAISE(ABORT,'Google marker file identity already belongs to legacy evidence'); END;
CREATE TRIGGER v2_shadow_legacy_sink_no_shadow_file BEFORE INSERT ON v2_sink_publication_evidence
WHEN EXISTS(SELECT 1 FROM v2_shadow_sink_evidence e WHERE e.account_id=NEW.account_id AND e.provider_file_id=NEW.provider_file_id)
 OR EXISTS(SELECT 1 FROM v2_shadow_marker_evidence e WHERE e.account_id=NEW.account_id AND e.provider_file_id=NEW.provider_file_id)
BEGIN SELECT RAISE(ABORT,'Google file identity already belongs to shadow evidence'); END;
