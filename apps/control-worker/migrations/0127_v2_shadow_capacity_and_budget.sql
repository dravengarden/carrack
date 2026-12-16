-- Shared exact R2 occupancy and protected successor margin. Ordinary and
-- successor reservations never overwrite a previous charge. All amounts are
-- integers within D1's exact range; a release requires physical absence.
CREATE TABLE v2_shadow_capacity_revision (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    revision INTEGER NOT NULL CHECK(revision BETWEEN 0 AND 9007199254740991)
) STRICT, WITHOUT ROWID;
INSERT INTO v2_shadow_capacity_revision VALUES(1,0);

CREATE TABLE v2_shadow_successor_claims (
    reservation_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_generations(reservation_id),
    incident_id TEXT NOT NULL REFERENCES v2_shadow_loss_incidents(incident_id),
    planned_bytes INTEGER NOT NULL CHECK(planned_bytes BETWEEN 1 AND 5368709120),
    slot_ceiling_bytes INTEGER NOT NULL CHECK(slot_ceiling_bytes BETWEEN planned_bytes AND 5368709120),
    claimed_at_ms INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE v2_shadow_successor_capacity (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    revision INTEGER NOT NULL CHECK(revision>=0),
    reservation_id TEXT REFERENCES v2_shadow_successor_claims(reservation_id)
) STRICT, WITHOUT ROWID;
INSERT INTO v2_shadow_successor_capacity VALUES(1,0,NULL);

CREATE TABLE v2_shadow_replacement_capacity (
    reservation_id TEXT NOT NULL REFERENCES v2_shadow_generations(reservation_id),
    ordinal TEXT NOT NULL,
    revision INTEGER NOT NULL CHECK(revision>1),
    planned_bytes INTEGER NOT NULL CHECK(planned_bytes BETWEEN 1 AND 2147483648),
    expected_capacity_revision INTEGER NOT NULL,
    allocated_at_ms INTEGER NOT NULL,
    PRIMARY KEY(reservation_id,ordinal,revision),
    FOREIGN KEY(reservation_id,ordinal) REFERENCES v2_shadow_object_plan(reservation_id,ordinal)
) STRICT, WITHOUT ROWID;

CREATE TABLE v2_shadow_replacement_releases (
    reservation_id TEXT NOT NULL,
    ordinal TEXT NOT NULL,
    revision INTEGER NOT NULL,
    evidence_sha256_hex TEXT NOT NULL CHECK(length(evidence_sha256_hex)=64 AND evidence_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    released_at_ms INTEGER NOT NULL,
    PRIMARY KEY(reservation_id,ordinal,revision),
    FOREIGN KEY(reservation_id,ordinal,revision) REFERENCES v2_shadow_replacement_capacity(reservation_id,ordinal,revision)
) STRICT, WITHOUT ROWID;

-- Separate shadow D/R and marker attempts avoid the legacy generation FK
-- and canary winner scope. Ordinary attempts retain repair_seq=0; replacement
-- revisions use the reservation/revision key, never peer repair kinds.
CREATE TABLE v2_shadow_attempts (
    attempt_id TEXT PRIMARY KEY NOT NULL CHECK(length(attempt_id) BETWEEN 1 AND 128),
    archive_id TEXT NOT NULL,
    reservation_id TEXT NOT NULL,
    generation_seq INTEGER NOT NULL,
    ordinal TEXT NOT NULL,
    attempt_set_revision INTEGER NOT NULL CHECK(attempt_set_revision>0),
    repair_seq INTEGER NOT NULL DEFAULT 0 CHECK(repair_seq=0),
    kind TEXT NOT NULL CHECK(kind IN ('staging','seal','sink_copy','marker_stage','marker_seal','marker_copy')),
    plan_binding_digest_hex TEXT NOT NULL CHECK(length(plan_binding_digest_hex)=64 AND plan_binding_digest_hex NOT GLOB '*[^0-9a-f]*'),
    bucket TEXT NOT NULL,
    physical_key TEXT NOT NULL CHECK(length(physical_key) BETWEEN 1 AND 512),
    incarnation_id TEXT NOT NULL,
    reserved_bytes INTEGER NOT NULL CHECK(reserved_bytes BETWEEN 0 AND 1073741824),
    expected_capacity_revision INTEGER NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('live','verified','dead')),
    created_at_ms INTEGER NOT NULL,
    deadline_ms INTEGER NOT NULL CHECK(deadline_ms>created_at_ms),
    late_write_ends_at_ms INTEGER NOT NULL CHECK(late_write_ends_at_ms>=deadline_ms),
    terminal_at_ms INTEGER,
    UNIQUE(bucket,physical_key),
    FOREIGN KEY(archive_id,reservation_id,generation_seq) REFERENCES v2_shadow_generations(archive_id,reservation_id,generation_seq),
    CHECK((kind IN ('staging','marker_stage') AND bucket='carrack-v2-staging-apac-tokyo' AND reserved_bytes>0)
      OR (kind IN ('seal','marker_seal') AND bucket='carrack-v2-ciphertext-apac-tokyo' AND reserved_bytes>0)
      OR (kind IN ('sink_copy','marker_copy') AND reserved_bytes=0 AND bucket NOT IN ('carrack-v2-staging-apac-tokyo','carrack-v2-ciphertext-apac-tokyo'))),
    CHECK((state='live')=(terminal_at_ms IS NULL))
) STRICT, WITHOUT ROWID;
CREATE INDEX v2_shadow_attempts_reservation ON v2_shadow_attempts(reservation_id,ordinal,attempt_set_revision,state);

CREATE TABLE v2_shadow_occupancy (
    attempt_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_attempts(attempt_id),
    archive_id TEXT NOT NULL,
    reservation_id TEXT NOT NULL,
    generation_seq INTEGER NOT NULL,
    ordinal TEXT NOT NULL,
    attempt_set_revision INTEGER NOT NULL,
    bucket TEXT NOT NULL CHECK(bucket IN ('carrack-v2-staging-apac-tokyo','carrack-v2-ciphertext-apac-tokyo')),
    physical_key TEXT NOT NULL,
    incarnation_id TEXT NOT NULL,
    reserved_bytes INTEGER NOT NULL CHECK(reserved_bytes BETWEEN 1 AND 1073741824),
    reserved_at_ms INTEGER NOT NULL,
    released_at_ms INTEGER,
    absence_evidence_sha256_hex TEXT CHECK(absence_evidence_sha256_hex IS NULL OR (length(absence_evidence_sha256_hex)=64 AND absence_evidence_sha256_hex NOT GLOB '*[^0-9a-f]*')),
    UNIQUE(bucket,physical_key),
    FOREIGN KEY(archive_id,reservation_id,generation_seq) REFERENCES v2_shadow_generations(archive_id,reservation_id,generation_seq),
    CHECK((released_at_ms IS NULL AND absence_evidence_sha256_hex IS NULL)
       OR (released_at_ms>=reserved_at_ms AND absence_evidence_sha256_hex IS NOT NULL))
) STRICT, WITHOUT ROWID;
CREATE INDEX v2_shadow_occupancy_active ON v2_shadow_occupancy(archive_id,generation_seq,reservation_id) WHERE released_at_ms IS NULL;

-- Convert each initial ordinal's planned stage/seal bytes into a physical
-- charge only once. A verified D/R allocation stays converted after exact
-- early retirement; a dead attempt's confirmed absence returns its unused
-- plan allowance. Retries add physical charges, not credit against other
-- unallocated ordinals. The marker has a separate fixed allowance
-- (2 MiB plaintext + maximum CARRENC1 ciphertext) through publication.
CREATE VIEW v2_shadow_initial_allocated AS
SELECT reservation_id,
    sum( CASE WHEN ordinal!='marker' THEN bytes ELSE 0 END ) AS non_marker_bytes,
    sum( CASE WHEN ordinal='marker' THEN bytes ELSE 0 END ) AS marker_bytes
FROM (
    SELECT o.reservation_id,o.ordinal,o.bucket,max(o.reserved_bytes) AS bytes
    FROM v2_shadow_occupancy o JOIN v2_shadow_attempts a USING(attempt_id)
    WHERE o.attempt_set_revision=1 AND (o.released_at_ms IS NULL OR (o.ordinal!='marker' AND a.state='verified'))
    GROUP BY o.reservation_id,o.ordinal,o.bucket
) GROUP BY reservation_id;

CREATE VIEW v2_shadow_initial_unallocated AS
SELECT g.reservation_id,g.kind,
    CASE WHEN g.state='reserved' THEN
      max(0,g.planned_r2_footprint_bytes-4194416-COALESCE(a.non_marker_bytes,0)) ELSE 0 END AS non_marker_bytes,
    CASE WHEN g.state IN ('reserved','committed')
      AND NOT EXISTS(SELECT 1 FROM v2_shadow_marker_evidence m WHERE m.reservation_id=g.reservation_id)
      THEN max(0,4194416-COALESCE(a.marker_bytes,0)) ELSE 0 END AS marker_bytes
FROM v2_shadow_generations g LEFT JOIN v2_shadow_initial_allocated a USING(reservation_id);

CREATE VIEW v2_shadow_ordinary_unallocated AS
SELECT reservation_id,non_marker_bytes,marker_bytes,non_marker_bytes+marker_bytes AS bytes
FROM v2_shadow_initial_unallocated WHERE kind='ordinary';

CREATE VIEW v2_shadow_successor_unallocated AS
SELECT reservation_id,non_marker_bytes,marker_bytes,non_marker_bytes+marker_bytes AS bytes
FROM v2_shadow_initial_unallocated JOIN v2_shadow_successor_capacity s USING(reservation_id)
WHERE kind='successor_repair';

CREATE VIEW v2_shadow_replacement_unallocated AS
SELECT r.reservation_id,r.ordinal,r.revision,
    CASE WHEN g.state!='reserved' OR EXISTS(SELECT 1 FROM v2_shadow_replacement_releases x WHERE x.reservation_id=r.reservation_id AND x.ordinal=r.ordinal AND x.revision=r.revision)
      THEN 0 ELSE
      max(0,r.planned_bytes-COALESCE((SELECT SUM(o.reserved_bytes) FROM v2_shadow_occupancy o
           WHERE o.reservation_id=r.reservation_id AND o.ordinal=r.ordinal AND o.attempt_set_revision=r.revision),0)) END AS bytes
FROM v2_shadow_replacement_capacity r JOIN v2_shadow_generations g USING(reservation_id);

CREATE VIEW v2_shadow_shared_capacity AS
WITH totals AS (
 SELECT
  COALESCE((SELECT SUM(reserved_bytes) FROM v2_occupancy WHERE released_at_ms IS NULL),0)
   +COALESCE((SELECT SUM(reserved_bytes) FROM v2_shadow_occupancy WHERE released_at_ms IS NULL),0)
   +COALESCE((SELECT SUM(bytes) FROM v2_shadow_ordinary_unallocated),0)
   +COALESCE((SELECT SUM(bytes) FROM v2_shadow_successor_unallocated),0)
   +COALESCE((SELECT SUM(bytes) FROM v2_shadow_replacement_unallocated),0) AS charged_bytes,
  COALESCE((SELECT 2*planned_stored_bytes+1073741824 FROM v2_shadow_generations
      WHERE kind='ordinary' AND state IN ('reserved','committed') ORDER BY planned_stored_bytes DESC LIMIT 1),0) AS headroom_bytes,
  COALESCE((SELECT SUM(o.reserved_bytes) FROM v2_shadow_occupancy o JOIN v2_shadow_successor_capacity s USING(reservation_id) WHERE o.released_at_ms IS NULL),0)
   +COALESCE((SELECT SUM(bytes) FROM v2_shadow_successor_unallocated),0)
   +COALESCE((SELECT SUM(r.bytes) FROM v2_shadow_replacement_unallocated r JOIN v2_shadow_successor_capacity s USING(reservation_id)),0) AS successor_bytes
)
SELECT totals.*, charged_bytes+max(0,headroom_bytes-successor_bytes) AS protected_total_bytes,
       (SELECT revision FROM v2_shadow_capacity_revision WHERE singleton=1) AS revision
FROM totals;

-- Legacy pre-0125 attempts in the dedicated buckets without exact occupancy
-- cannot be guessed into a byte total. Hold new shadow admission rather
-- than assuming absence. Existing unrelated V1 work is not changed.
CREATE VIEW v2_shadow_unknown_legacy_occupancy AS
SELECT a.attempt_id FROM v2_write_attempts a
WHERE a.bucket IN ('carrack-v2-staging-apac-tokyo','carrack-v2-ciphertext-apac-tokyo')
  AND NOT EXISTS(SELECT 1 FROM v2_occupancy o WHERE o.attempt_id=a.attempt_id)
  AND NOT EXISTS(SELECT 1 FROM v2_gc_sweep_decisions d WHERE d.attempt_id=a.attempt_id
      AND d.bucket=a.bucket AND d.physical_key=a.physical_key AND d.incarnation_id=a.incarnation_id
      AND d.state='sweep_confirmed_absent' AND d.confirmed_at_ms>=a.late_write_window_ends_at_ms+86400000)
  AND NOT EXISTS(SELECT 1 FROM v2_temp_copy_retirements r WHERE r.attempt_id=a.attempt_id
      AND r.bucket=a.bucket AND r.physical_key=a.physical_key AND r.incarnation_id=a.incarnation_id
      AND r.state='absent_confirmed' AND r.absent_confirmed_at_ms>=a.late_write_window_ends_at_ms+86400000);

CREATE VIEW v2_shadow_lineage_capacity AS
SELECT g.archive_id,g.generation_seq,
  COALESCE(MAX( CASE WHEN g.kind='ordinary' THEN min(8589934592,
    2*g.planned_stored_bytes+1073741824+ CASE WHEN EXISTS(SELECT 1 FROM v2_shadow_replacement_capacity r WHERE r.reservation_id=g.reservation_id)
       THEN 2*g.max_ordinal_bytes ELSE 0 END ) ELSE 0 END ),0) AS ordinary_ceiling_bytes
FROM v2_shadow_generations g GROUP BY g.archive_id,g.generation_seq;

CREATE VIEW v2_shadow_lineage_charges AS
SELECT g.archive_id,g.generation_seq,g.kind,
  COALESCE(SUM(o.bytes),0) AS bytes
FROM v2_shadow_generations g LEFT JOIN (
 SELECT reservation_id,reserved_bytes AS bytes FROM v2_shadow_occupancy WHERE released_at_ms IS NULL
 UNION ALL SELECT reservation_id,bytes FROM v2_shadow_ordinary_unallocated
 UNION ALL SELECT reservation_id,bytes FROM v2_shadow_replacement_unallocated
 UNION ALL SELECT reservation_id,bytes FROM v2_shadow_successor_unallocated
) o USING(reservation_id)
GROUP BY g.archive_id,g.generation_seq,g.kind;

CREATE TRIGGER v2_shadow_capacity_revision_cas BEFORE UPDATE ON v2_shadow_capacity_revision
WHEN NEW.singleton!=OLD.singleton OR NEW.revision!=OLD.revision+1
BEGIN SELECT RAISE(ABORT,'shared capacity ledger revision must advance'); END;

CREATE TRIGGER v2_shadow_reservation_capacity BEFORE INSERT ON v2_shadow_generations
WHEN EXISTS(SELECT 1 FROM v2_shadow_unknown_legacy_occupancy)
 OR NOT EXISTS(SELECT 1 FROM v2_shadow_shared_capacity c
   WHERE c.revision=NEW.expected_capacity_revision AND
     ((NEW.kind='ordinary' AND c.charged_bytes+NEW.planned_r2_footprint_bytes+
          max(0,max(c.headroom_bytes,2*NEW.planned_stored_bytes+1073741824)-c.successor_bytes)<=8589934592)
       OR (NEW.kind='successor_repair' AND NEW.planned_r2_footprint_bytes<=c.headroom_bytes
          AND c.protected_total_bytes<=8589934592
          AND NOT EXISTS(SELECT 1 FROM v2_shadow_successor_capacity WHERE reservation_id IS NOT NULL))))
 OR (NEW.kind='ordinary' AND NEW.planned_r2_footprint_bytes+
       COALESCE((SELECT bytes FROM v2_shadow_lineage_charges WHERE archive_id=NEW.archive_id AND generation_seq=NEW.generation_seq AND kind='ordinary'),0)
     >max(2*NEW.planned_stored_bytes+1073741824,
        COALESCE((SELECT ordinary_ceiling_bytes FROM v2_shadow_lineage_capacity WHERE archive_id=NEW.archive_id AND generation_seq=NEW.generation_seq),0)))
BEGIN SELECT RAISE(ABORT,'shadow reservation exceeds shared/protected or same-sequence capacity'); END;

CREATE TRIGGER v2_shadow_reservation_capacity_advance AFTER INSERT ON v2_shadow_generations
BEGIN
    INSERT INTO v2_shadow_successor_claims
      SELECT NEW.reservation_id,NEW.repair_incident_id,NEW.planned_r2_footprint_bytes,2*original.planned_stored_bytes+1073741824,NEW.reserved_at_ms
      FROM v2_shadow_loss_incidents i JOIN v2_shadow_generations affected ON affected.reservation_id=i.affected_reservation_id
      JOIN v2_shadow_generations original ON original.reservation_id=COALESCE(
        (SELECT original_window_reservation_id FROM v2_shadow_repair_authorities WHERE reservation_id=affected.reservation_id),affected.reservation_id)
      WHERE NEW.kind='successor_repair' AND i.incident_id=NEW.repair_incident_id;
    UPDATE v2_shadow_successor_capacity SET reservation_id=NEW.reservation_id,revision=revision+1 WHERE NEW.kind='successor_repair' AND reservation_id IS NULL;
    UPDATE v2_shadow_capacity_revision SET revision=revision+1 WHERE singleton=1;
END;
CREATE TRIGGER v2_shadow_terminal_capacity_advance AFTER UPDATE OF state ON v2_shadow_generations
BEGIN UPDATE v2_shadow_capacity_revision SET revision=revision+1 WHERE singleton=1; END;

CREATE TRIGGER v2_shadow_successor_claim_guard BEFORE INSERT ON v2_shadow_successor_claims
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_generations g WHERE g.reservation_id=NEW.reservation_id
  AND g.kind='successor_repair' AND g.state='reserved' AND g.repair_incident_id=NEW.incident_id
  AND g.planned_r2_footprint_bytes=NEW.planned_bytes
  AND NEW.slot_ceiling_bytes=(SELECT 2*original.planned_stored_bytes+1073741824
    FROM v2_shadow_loss_incidents i JOIN v2_shadow_generations affected ON affected.reservation_id=i.affected_reservation_id
    JOIN v2_shadow_generations original ON original.reservation_id=COALESCE(
      (SELECT original_window_reservation_id FROM v2_shadow_repair_authorities WHERE reservation_id=affected.reservation_id),affected.reservation_id)
    WHERE i.incident_id=NEW.incident_id))
BEGIN SELECT RAISE(ABORT,'protected slot requires exact successor reservation'); END;
CREATE TRIGGER v2_shadow_successor_slot_cas BEFORE UPDATE ON v2_shadow_successor_capacity
WHEN NEW.singleton!=OLD.singleton OR NEW.revision!=OLD.revision+1 OR NOT (
  (OLD.reservation_id IS NULL AND NEW.reservation_id IS NOT NULL AND EXISTS(
     SELECT 1 FROM v2_shadow_successor_claims c JOIN v2_shadow_generations g USING(reservation_id)
     JOIN v2_shadow_shared_capacity b
     WHERE c.reservation_id=NEW.reservation_id AND g.state='reserved' AND c.planned_bytes<=b.headroom_bytes
       AND b.charged_bytes+b.headroom_bytes<=8589934592))
  OR (OLD.reservation_id IS NOT NULL AND NEW.reservation_id IS NULL AND EXISTS(
     SELECT 1 FROM v2_shadow_generations g WHERE g.reservation_id=OLD.reservation_id
       AND (g.state='abandoned' OR (g.state='committed' AND EXISTS(SELECT 1 FROM v2_shadow_marker_evidence m WHERE m.reservation_id=g.reservation_id)))
       AND NOT EXISTS(SELECT 1 FROM v2_shadow_occupancy o WHERE o.reservation_id=g.reservation_id AND o.released_at_ms IS NULL)
       AND NOT EXISTS(SELECT 1 FROM v2_shadow_attempts a WHERE a.reservation_id=g.reservation_id AND a.state='live')))
)
BEGIN SELECT RAISE(ABORT,'protected successor slot CAS requires one eligible claim or terminal exact drain'); END;
CREATE TRIGGER v2_shadow_successor_slot_advance AFTER UPDATE ON v2_shadow_successor_capacity
BEGIN UPDATE v2_shadow_capacity_revision SET revision=revision+1 WHERE singleton=1; END;

-- Every legacy canary reservation preserves unused successor headroom. This
-- is additive to the original 0125 per-generation/cap guard.
CREATE TRIGGER v2_shadow_shared_legacy_capacity BEFORE INSERT ON v2_occupancy
WHEN NEW.reserved_bytes+(SELECT protected_total_bytes FROM v2_shadow_shared_capacity)>8589934592
BEGIN SELECT RAISE(ABORT,'legacy reservation exceeds shared protected shadow capacity'); END;
CREATE TRIGGER v2_shadow_legacy_capacity_insert AFTER INSERT ON v2_occupancy
BEGIN UPDATE v2_shadow_capacity_revision SET revision=revision+1 WHERE singleton=1; END;
CREATE TRIGGER v2_shadow_legacy_capacity_release AFTER UPDATE OF released_at_ms ON v2_occupancy
BEGIN UPDATE v2_shadow_capacity_revision SET revision=revision+1 WHERE singleton=1; END;
CREATE TRIGGER v2_shadow_legacy_untracked_guard BEFORE INSERT ON v2_write_attempts
WHEN NEW.dataset_id!='canary-v2-google-001' AND NEW.bucket IN ('carrack-v2-staging-apac-tokyo','carrack-v2-ciphertext-apac-tokyo')
 AND (SELECT headroom_bytes FROM v2_shadow_shared_capacity)>0
BEGIN SELECT RAISE(ABORT,'untracked legacy reservation cannot consume protected shadow capacity'); END;

CREATE TRIGGER v2_shadow_attempt_birth BEFORE INSERT ON v2_shadow_attempts
WHEN NEW.state!='live' OR NEW.expected_capacity_revision!=(SELECT revision FROM v2_shadow_capacity_revision WHERE singleton=1)
 OR EXISTS(SELECT 1 FROM v2_write_attempts a WHERE a.bucket=NEW.bucket AND a.physical_key=NEW.physical_key)
 OR (NEW.reserved_bytes>0 AND (instr(NEW.physical_key,'/attempts/'||NEW.attempt_id||'/')=0
   OR NOT EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE e.archive_id=NEW.archive_id AND
     instr(NEW.physical_key,'v2/datasets/'||e.physical_root_slug||'/'||
       CASE WHEN NEW.bucket='carrack-v2-staging-apac-tokyo' THEN 'ingest/' ELSE 'packs/' END )=1)))
 OR (NEW.reserved_bytes>0 AND EXISTS(SELECT 1 FROM artifact_copies c JOIN storage_pools p USING(storage_pool_id)
     WHERE p.bucket_name=NEW.bucket AND c.object_key=NEW.physical_key))
BEGIN SELECT RAISE(ABORT,'shadow attempt requires live unique incarnation and exact capacity revision'); END;
CREATE TRIGGER v2_shadow_legacy_physical_owner BEFORE INSERT ON v2_write_attempts
WHEN EXISTS(SELECT 1 FROM v2_shadow_attempts a WHERE a.bucket=NEW.bucket AND a.physical_key=NEW.physical_key)
BEGIN SELECT RAISE(ABORT,'physical key already owned by shadow attempt'); END;

CREATE TRIGGER v2_shadow_attempt_charge AFTER INSERT ON v2_shadow_attempts
WHEN NEW.reserved_bytes>0
BEGIN
    INSERT INTO v2_shadow_occupancy VALUES(NEW.attempt_id,NEW.archive_id,NEW.reservation_id,NEW.generation_seq,NEW.ordinal,
       NEW.attempt_set_revision,NEW.bucket,NEW.physical_key,NEW.incarnation_id,NEW.reserved_bytes,NEW.created_at_ms,NULL,NULL);
END;

CREATE TRIGGER v2_shadow_occupancy_exact BEFORE INSERT ON v2_shadow_occupancy
WHEN NEW.released_at_ms IS NOT NULL OR NOT EXISTS(
    SELECT 1 FROM v2_shadow_attempts a WHERE a.attempt_id=NEW.attempt_id AND a.state='live'
      AND a.archive_id=NEW.archive_id AND a.reservation_id=NEW.reservation_id AND a.generation_seq=NEW.generation_seq
      AND a.ordinal=NEW.ordinal AND a.attempt_set_revision=NEW.attempt_set_revision AND a.bucket=NEW.bucket
      AND a.physical_key=NEW.physical_key AND a.incarnation_id=NEW.incarnation_id
      AND a.reserved_bytes=NEW.reserved_bytes AND a.created_at_ms=NEW.reserved_at_ms)
 OR (NEW.attempt_set_revision>1 AND NOT EXISTS(SELECT 1 FROM v2_shadow_replacement_unallocated r WHERE r.reservation_id=NEW.reservation_id
       AND r.ordinal=NEW.ordinal AND r.revision=NEW.attempt_set_revision AND r.bytes>=NEW.reserved_bytes))
 OR (NEW.attempt_set_revision=1 AND EXISTS(SELECT 1 FROM v2_shadow_generations g WHERE g.reservation_id=NEW.reservation_id AND g.kind='successor_repair')
     AND NOT EXISTS(SELECT 1 FROM v2_shadow_successor_capacity s WHERE s.reservation_id=NEW.reservation_id))
BEGIN SELECT RAISE(ABORT,'shadow occupancy requires exact attempt and preallocated replacement/successor footprint'); END;

-- AFTER INSERT sees the conversion from unallocated bytes to physical bytes
-- and the combined same-sequence residues, without double charging. Initial
-- successor retries may use spare slot capacity, but not the unallocated
-- marker or remaining D/R plans that are included in successor_bytes.
CREATE TRIGGER v2_shadow_occupancy_capacity AFTER INSERT ON v2_shadow_occupancy
BEGIN
    SELECT CASE WHEN EXISTS(SELECT 1 FROM v2_shadow_shared_capacity c WHERE c.protected_total_bytes>8589934592 OR c.successor_bytes>c.headroom_bytes OR
         c.successor_bytes>COALESCE((SELECT claim.slot_ceiling_bytes FROM v2_shadow_successor_capacity slot JOIN v2_shadow_successor_claims claim USING(reservation_id)),0))
      THEN RAISE(ABORT,'shadow shared capacity/protected slot exceeded') END;
    SELECT CASE WHEN EXISTS(SELECT 1 FROM v2_shadow_lineage_charges c JOIN v2_shadow_lineage_capacity b USING(archive_id,generation_seq)
        WHERE c.archive_id=NEW.archive_id AND c.generation_seq=NEW.generation_seq AND c.kind='ordinary' AND c.bytes>b.ordinary_ceiling_bytes)
      THEN RAISE(ABORT,'shadow ordinary lineage capacity exceeded') END;
    UPDATE v2_shadow_capacity_revision SET revision=revision+1 WHERE singleton=1;
END;
CREATE TRIGGER v2_shadow_occupancy_release_only BEFORE UPDATE ON v2_shadow_occupancy
WHEN NEW.attempt_id!=OLD.attempt_id OR NEW.archive_id!=OLD.archive_id OR NEW.reservation_id!=OLD.reservation_id
 OR NEW.generation_seq!=OLD.generation_seq OR NEW.ordinal!=OLD.ordinal OR NEW.attempt_set_revision!=OLD.attempt_set_revision
 OR NEW.bucket!=OLD.bucket OR NEW.physical_key!=OLD.physical_key OR NEW.incarnation_id!=OLD.incarnation_id
 OR NEW.reserved_bytes!=OLD.reserved_bytes OR NEW.reserved_at_ms!=OLD.reserved_at_ms OR OLD.released_at_ms IS NOT NULL OR NEW.released_at_ms IS NULL
 OR NOT EXISTS(SELECT 1 FROM v2_shadow_absence_receipts r WHERE r.attempt_id=OLD.attempt_id
    AND r.absence_evidence_sha256_hex=NEW.absence_evidence_sha256_hex AND NEW.released_at_ms>=r.confirmed_at_ms)
BEGIN SELECT RAISE(ABORT,'shadow occupancy releases only on exact confirmed absence'); END;
CREATE TRIGGER v2_shadow_occupancy_release_advance AFTER UPDATE ON v2_shadow_occupancy
BEGIN UPDATE v2_shadow_capacity_revision SET revision=revision+1 WHERE singleton=1; END;

CREATE TABLE v2_shadow_r2_evidence (
    attempt_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_occupancy(attempt_id),
    bucket TEXT NOT NULL,
    physical_key TEXT NOT NULL,
    incarnation_id TEXT NOT NULL,
    r2_etag TEXT NOT NULL CHECK(length(r2_etag) BETWEEN 1 AND 256 AND instr(r2_etag,'"')=0),
    encoded_bytes INTEGER NOT NULL CHECK(encoded_bytes BETWEEN 1 AND 1073741824),
    sha256_hex TEXT NOT NULL CHECK(length(sha256_hex)=64 AND sha256_hex NOT GLOB '*[^0-9a-f]*'),
    receipt_sha256_hex TEXT NOT NULL CHECK(length(receipt_sha256_hex)=64 AND receipt_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    verified_at_ms INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TRIGGER v2_shadow_r2_evidence_exact BEFORE INSERT ON v2_shadow_r2_evidence
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_occupancy o JOIN v2_shadow_attempts a USING(attempt_id)
 WHERE o.attempt_id=NEW.attempt_id AND a.state='live' AND o.released_at_ms IS NULL AND o.bucket=NEW.bucket
 AND o.physical_key=NEW.physical_key AND o.incarnation_id=NEW.incarnation_id AND o.reserved_bytes=NEW.encoded_bytes
 AND NEW.verified_at_ms BETWEEN a.created_at_ms AND a.deadline_ms)
BEGIN SELECT RAISE(ABORT,'shadow R2 evidence must bind exact reserved incarnation'); END;

CREATE TABLE v2_shadow_attempt_grants (
    grant_id TEXT PRIMARY KEY NOT NULL,
    attempt_id TEXT NOT NULL REFERENCES v2_shadow_attempts(attempt_id),
    reservation_id TEXT NOT NULL REFERENCES v2_shadow_generations(reservation_id),
    attempt_set_revision INTEGER NOT NULL,
    grant_revision INTEGER NOT NULL CHECK(grant_revision>0),
    grant_kind TEXT NOT NULL CHECK(grant_kind IN ('stage','seal','sink_copy','marker_stage','marker_seal','marker_copy','lookup','full_scrub','precommit')),
    binding_sha256_hex TEXT NOT NULL CHECK(length(binding_sha256_hex)=64 AND binding_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    issued_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL CHECK(expires_at_ms>issued_at_ms AND expires_at_ms-issued_at_ms<=600000),
    UNIQUE(attempt_id,grant_revision)
) STRICT, WITHOUT ROWID;
CREATE TABLE v2_shadow_grant_reconciliations (
    grant_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_attempt_grants(grant_id),
    reconciled_at_ms INTEGER NOT NULL,
    evidence_sha256_hex TEXT NOT NULL CHECK(length(evidence_sha256_hex)=64 AND evidence_sha256_hex NOT GLOB '*[^0-9a-f]*')
) STRICT, WITHOUT ROWID;
CREATE TABLE v2_shadow_attempt_reconciliations (
    attempt_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_attempts(attempt_id),
    reconciled_at_ms INTEGER NOT NULL,
    outcome TEXT NOT NULL CHECK(outcome IN ('verified','dead_known','dead_uncertain')),
    evidence_sha256_hex TEXT NOT NULL CHECK(length(evidence_sha256_hex)=64 AND evidence_sha256_hex NOT GLOB '*[^0-9a-f]*')
) STRICT, WITHOUT ROWID;

CREATE TRIGGER v2_shadow_grant_identity BEFORE INSERT ON v2_shadow_attempt_grants
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_attempts a WHERE a.attempt_id=NEW.attempt_id
  AND a.reservation_id=NEW.reservation_id AND a.attempt_set_revision=NEW.attempt_set_revision
  AND NEW.issued_at_ms>=a.created_at_ms AND NEW.expires_at_ms<=a.deadline_ms AND a.state='live')
 OR NEW.grant_revision!=1+COALESCE((SELECT grant_revision FROM v2_shadow_attempt_grants WHERE attempt_id=NEW.attempt_id ORDER BY grant_revision DESC LIMIT 1),0)
 OR EXISTS(SELECT 1 FROM v2_shadow_attempt_grants g WHERE g.attempt_id=NEW.attempt_id
   AND NOT EXISTS(SELECT 1 FROM v2_shadow_grant_reconciliations r WHERE r.grant_id=g.grant_id))
BEGIN SELECT RAISE(ABORT,'shadow grant requires exact attempt/revision and prior grant reconciliation'); END;
CREATE TRIGGER v2_shadow_grant_reconcile_guard BEFORE INSERT ON v2_shadow_grant_reconciliations
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_attempt_grants g WHERE g.grant_id=NEW.grant_id AND NEW.reconciled_at_ms>=g.issued_at_ms)
BEGIN SELECT RAISE(ABORT,'shadow grant reconciliation must follow issue'); END;
CREATE TRIGGER v2_shadow_attempt_reconcile_guard BEFORE INSERT ON v2_shadow_attempt_reconciliations
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_attempts a WHERE a.attempt_id=NEW.attempt_id AND a.state='live' AND NEW.reconciled_at_ms>=a.created_at_ms)
 OR EXISTS(SELECT 1 FROM v2_shadow_attempt_grants g WHERE g.attempt_id=NEW.attempt_id AND NOT EXISTS(SELECT 1 FROM v2_shadow_grant_reconciliations r WHERE r.grant_id=g.grant_id))
 OR (NEW.outcome='verified' AND NOT EXISTS(SELECT 1 FROM v2_shadow_attempt_grants g JOIN v2_shadow_grant_reconciliations r USING(grant_id)
     WHERE g.attempt_id=NEW.attempt_id))
BEGIN SELECT RAISE(ABORT,'shadow attempt reconciliation requires every issued grant reconciled'); END;
CREATE TRIGGER v2_shadow_attempt_fsm BEFORE UPDATE ON v2_shadow_attempts
WHEN OLD.state!='live' OR NEW.state NOT IN ('verified','dead')
 OR NEW.attempt_id!=OLD.attempt_id OR NEW.archive_id!=OLD.archive_id OR NEW.reservation_id!=OLD.reservation_id OR NEW.generation_seq!=OLD.generation_seq
 OR NEW.ordinal!=OLD.ordinal OR NEW.attempt_set_revision!=OLD.attempt_set_revision OR NEW.repair_seq!=OLD.repair_seq OR NEW.kind!=OLD.kind
 OR NEW.plan_binding_digest_hex!=OLD.plan_binding_digest_hex OR NEW.bucket!=OLD.bucket OR NEW.physical_key!=OLD.physical_key OR NEW.incarnation_id!=OLD.incarnation_id
 OR NEW.reserved_bytes!=OLD.reserved_bytes OR NEW.expected_capacity_revision!=OLD.expected_capacity_revision OR NEW.created_at_ms!=OLD.created_at_ms
 OR NEW.deadline_ms!=OLD.deadline_ms OR NEW.late_write_ends_at_ms!=OLD.late_write_ends_at_ms
 OR NOT EXISTS(SELECT 1 FROM v2_shadow_attempt_reconciliations r WHERE r.attempt_id=OLD.attempt_id AND r.reconciled_at_ms<=NEW.terminal_at_ms
    AND ((NEW.state='verified' AND r.outcome='verified') OR (NEW.state='dead' AND r.outcome IN ('dead_known','dead_uncertain'))))
 OR (NEW.state='verified' AND OLD.reserved_bytes>0 AND NOT EXISTS(SELECT 1 FROM v2_shadow_r2_evidence e WHERE e.attempt_id=OLD.attempt_id))
BEGIN SELECT RAISE(ABORT,'shadow attempt permits only exact reconciled terminal disposition'); END;

CREATE TRIGGER v2_shadow_abandonment_attempt_drain BEFORE INSERT ON v2_shadow_abandonment_reconciliations
WHEN EXISTS(SELECT 1 FROM v2_shadow_attempts a WHERE a.reservation_id=NEW.reservation_id AND
  (a.state='live' OR NOT EXISTS(SELECT 1 FROM v2_shadow_attempt_reconciliations r WHERE r.attempt_id=a.attempt_id)))
 OR EXISTS(SELECT 1 FROM v2_shadow_attempt_grants g WHERE g.reservation_id=NEW.reservation_id
  AND NOT EXISTS(SELECT 1 FROM v2_shadow_grant_reconciliations r WHERE r.grant_id=g.grant_id))
BEGIN SELECT RAISE(ABORT,'shadow abandonment requires every attempt and grant reconciled'); END;

-- Attested metadata only. Historical key rows are never selected or changed.
CREATE TABLE v2_shadow_keyring_audits (
    audit_id TEXT PRIMARY KEY NOT NULL,
    enrollment_id TEXT NOT NULL REFERENCES v2_shadow_enrollments(enrollment_id),
    key_backup_receipt_id TEXT NOT NULL REFERENCES recovery_verification_receipts(receipt_id),
    key_id_set_digest_hex TEXT NOT NULL CHECK(length(key_id_set_digest_hex)=64 AND key_id_set_digest_hex NOT GLOB '*[^0-9a-f]*'),
    key_ids_json TEXT NOT NULL CHECK(json_valid(key_ids_json) AND json_type(key_ids_json)='array' AND json_array_length(key_ids_json)>0),
    export_sha256_hex TEXT NOT NULL CHECK(length(export_sha256_hex)=64 AND export_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    issuer_pubkey_hex TEXT NOT NULL,
    anchor_sha256_hex TEXT NOT NULL CHECK(length(anchor_sha256_hex)=64 AND anchor_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    status TEXT NOT NULL CHECK(status IN ('clean','held')),
    observed_at_ms INTEGER NOT NULL,
    recorded_at_ms INTEGER NOT NULL CHECK(recorded_at_ms>=observed_at_ms),
    actor TEXT NOT NULL,
    audit_reason TEXT NOT NULL CHECK(length(trim(audit_reason)) BETWEEN 8 AND 512)
) STRICT, WITHOUT ROWID;
CREATE INDEX v2_shadow_keyring_latest ON v2_shadow_keyring_audits(enrollment_id,recorded_at_ms DESC,audit_id DESC);
CREATE TRIGGER v2_shadow_keyring_audit_guard BEFORE INSERT ON v2_shadow_keyring_audits
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_enrollments e JOIN recovery_verification_receipts r ON r.receipt_id=NEW.key_backup_receipt_id
  WHERE e.enrollment_id=NEW.enrollment_id AND r.archive_id=e.archive_id AND r.receipt_kind='key_backup_verified_receipt'
    AND r.key_id_set_digest_hex=NEW.key_id_set_digest_hex AND r.key_ids_json=NEW.key_ids_json AND r.export_bundle_sha256=NEW.export_sha256_hex
    AND e.custody_domain_a IN (SELECT lower(trim(value)) FROM json_each(r.offline_failure_domains_json))
    AND e.custody_domain_b IN (SELECT lower(trim(value)) FROM json_each(r.offline_failure_domains_json)))
 OR NOT EXISTS(SELECT 1 FROM crypto_keyring_cutover_state c WHERE c.singleton=1 AND c.mode='crypto_attested_only' AND c.attestation_issuer_pubkey_hex=NEW.issuer_pubkey_hex)
 OR (NEW.status='clean' AND EXISTS(SELECT 1 FROM crypto_attested_archive_keys k JOIN v2_shadow_enrollments e ON e.archive_id=k.archive_id
   WHERE e.enrollment_id=NEW.enrollment_id AND (k.issuer_pubkey_hex!=NEW.issuer_pubkey_hex OR k.key_id NOT IN(SELECT value FROM json_each(NEW.key_ids_json)))))
 OR (NEW.status='clean' AND EXISTS(SELECT 1 FROM json_each(NEW.key_ids_json) id WHERE NOT EXISTS(
    SELECT 1 FROM crypto_attested_archive_keys k JOIN v2_shadow_enrollments e ON e.archive_id=k.archive_id
    WHERE e.enrollment_id=NEW.enrollment_id AND k.key_id=id.value AND k.issuer_pubkey_hex=NEW.issuer_pubkey_hex)))
 OR ABS(NEW.recorded_at_ms-CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))>60000
BEGIN SELECT RAISE(ABORT,'shadow keyring audit requires exact attested two-domain historical escrow'); END;

CREATE VIEW v2_shadow_fresh_keyring AS
SELECT a.* FROM v2_shadow_keyring_audits a JOIN v2_shadow_enrollments e USING(enrollment_id)
JOIN crypto_keyring_cutover_state c ON c.singleton=1
WHERE a.audit_id=(SELECT audit_id FROM v2_shadow_keyring_audits b WHERE b.enrollment_id=a.enrollment_id ORDER BY recorded_at_ms DESC,audit_id DESC LIMIT 1)
 AND a.status='clean' AND c.mode='crypto_attested_only' AND c.attestation_issuer_pubkey_hex=a.issuer_pubkey_hex
 AND a.observed_at_ms<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
 AND a.observed_at_ms+129600000>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
 AND NOT EXISTS(SELECT 1 FROM crypto_attested_archive_keys k WHERE k.archive_id=e.archive_id
    AND (k.issuer_pubkey_hex!=a.issuer_pubkey_hex OR k.key_id NOT IN (SELECT value FROM json_each(a.key_ids_json))));

CREATE VIEW v2_shadow_fresh_sink AS
SELECT a.enrollment_id,a.activation_seq,c.grant_revision
FROM v2_shadow_policy_activations a JOIN v2_archive_sink_inventory s ON s.sink_id=a.sink_id
JOIN credential_health c ON c.grant_id=a.grant_id AND c.sink_id=a.sink_id AND c.account_id=a.account_id AND c.endpoint_generation=a.endpoint_generation
WHERE s.account_id=a.account_id AND s.endpoint_generation=a.endpoint_generation AND s.capability_revision=a.capability_revision
 AND s.physical_destination_key=a.physical_destination_key AND s.status='active' AND s.circuit_state='healthy'
 AND s.authority_class='authoritative_backup' AND s.transport_class='cloud_api' AND s.carrenc1_supported=1
 AND json_extract(s.tags_json,'$.cf_provider_kind')='google_drive' AND json_extract(s.tags_json,'$.cf_drive_id')=a.drive_id
 AND json_extract(s.tags_json,'$.cf_root_folder_id')=a.root_folder_id AND json_extract(s.tags_json,'$.cf_object_prefix')=a.object_prefix
 AND json_extract(s.tags_json,'$.cf_upload_grant_id')=a.grant_id AND json_extract(s.tags_json,'$.cf_policy_allows_lookup_verify')='true'
 AND EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE e.enrollment_id=a.enrollment_id
   AND instr(','||replace(json_extract(s.tags_json,'$.cf_lookup_verify_datasets'),' ','')||',',','||e.dataset_id||',')>0)
 AND s.observed_at_ms<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
 AND s.observed_at_ms+min(s.observation_ttl_ms,86400000)>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
 AND c.auth_state='healthy'
 AND c.last_probe_ok_at_ms<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
 AND c.last_probe_ok_at_ms+min(c.probe_max_age_ms,86400000)>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
 AND c.observer_seen_at_ms<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
 AND c.observer_seen_at_ms+min(c.probe_max_age_ms,86400000)>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
 AND (c.refresh_expires_at_ms IS NULL OR c.refresh_expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))
 AND NOT EXISTS(SELECT 1 FROM credential_refresh_interlocks x WHERE x.account_id=a.account_id
   AND x.phase NOT IN ('cleared','fenced_aborted'));

CREATE TABLE v2_shadow_generation_escrow_bindings (
    reservation_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_generations(reservation_id),
    audit_id TEXT NOT NULL REFERENCES v2_shadow_keyring_audits(audit_id),
    key_backup_receipt_id TEXT NOT NULL REFERENCES recovery_verification_receipts(receipt_id),
    key_id_set_digest_hex TEXT NOT NULL,
    grant_revision INTEGER NOT NULL CHECK(grant_revision>0)
) STRICT, WITHOUT ROWID;
CREATE TRIGGER v2_shadow_escrow_binding_guard BEFORE INSERT ON v2_shadow_generation_escrow_bindings
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_live_reservations g JOIN v2_shadow_fresh_keyring k USING(enrollment_id)
 JOIN v2_shadow_fresh_sink s USING(enrollment_id,activation_seq)
 WHERE g.reservation_id=NEW.reservation_id AND k.audit_id=NEW.audit_id AND k.key_backup_receipt_id=NEW.key_backup_receipt_id
 AND k.key_id_set_digest_hex=NEW.key_id_set_digest_hex AND s.grant_revision=NEW.grant_revision)
BEGIN SELECT RAISE(ABORT,'shadow escrow requires exact fresh attested keyring and credential revision'); END;

CREATE TABLE v2_shadow_holds (
    hold_id TEXT PRIMARY KEY NOT NULL,
    enrollment_id TEXT REFERENCES v2_shadow_enrollments(enrollment_id),
    kind TEXT NOT NULL CHECK(kind IN ('budget','unknown_headroom','health','pressure','source','integrity','retirement')),
    scope_digest_hex TEXT NOT NULL CHECK(length(scope_digest_hex)=64 AND scope_digest_hex NOT GLOB '*[^0-9a-f]*'),
    opened_at_ms INTEGER NOT NULL,
    actor TEXT NOT NULL,
    audit_reason TEXT NOT NULL CHECK(length(trim(audit_reason)) BETWEEN 8 AND 512)
) STRICT, WITHOUT ROWID;
CREATE TABLE v2_shadow_hold_releases (
    hold_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_holds(hold_id),
    evidence_sha256_hex TEXT NOT NULL CHECK(length(evidence_sha256_hex)=64 AND evidence_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    released_at_ms INTEGER NOT NULL,
    actor TEXT NOT NULL,
    audit_reason TEXT NOT NULL CHECK(length(trim(audit_reason)) BETWEEN 8 AND 512)
) STRICT, WITHOUT ROWID;
CREATE VIEW v2_shadow_open_holds AS SELECT h.* FROM v2_shadow_holds h WHERE NOT EXISTS(SELECT 1 FROM v2_shadow_hold_releases r WHERE r.hold_id=h.hold_id);

CREATE TABLE v2_shadow_campaigns (
    campaign_id TEXT PRIMARY KEY NOT NULL,
    start_at_ms INTEGER NOT NULL,
    end_at_ms INTEGER NOT NULL CHECK(end_at_ms>start_at_ms AND end_at_ms-start_at_ms<=2592000000),
    soft_ceiling_nano_usd INTEGER NOT NULL CHECK(soft_ceiling_nano_usd=1000000000),
    admission_stop_nano_usd INTEGER NOT NULL CHECK(admission_stop_nano_usd=800000000),
    baseline_sha256_hex TEXT NOT NULL CHECK(length(baseline_sha256_hex)=64 AND baseline_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    actor TEXT NOT NULL,
    audit_reason TEXT NOT NULL CHECK(length(trim(audit_reason)) BETWEEN 8 AND 512)
) STRICT, WITHOUT ROWID;
CREATE TABLE v2_shadow_campaign_enrollments (
    enrollment_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_enrollments(enrollment_id),
    campaign_id TEXT NOT NULL REFERENCES v2_shadow_campaigns(campaign_id),
    subcap_nano_usd INTEGER NOT NULL CHECK(subcap_nano_usd BETWEEN 1 AND 800000000),
    approval_sha256_hex TEXT NOT NULL CHECK(length(approval_sha256_hex)=64 AND approval_sha256_hex NOT GLOB '*[^0-9a-f]*')
) STRICT, WITHOUT ROWID;
CREATE TRIGGER v2_shadow_campaign_one BEFORE INSERT ON v2_shadow_campaigns
WHEN EXISTS(SELECT 1 FROM v2_shadow_campaigns)
BEGIN SELECT RAISE(ABORT,'one shadow rollout campaign; no budget reset'); END;
CREATE TRIGGER v2_shadow_subcap_guard BEFORE INSERT ON v2_shadow_campaign_enrollments
WHEN NEW.subcap_nano_usd+COALESCE((SELECT SUM(subcap_nano_usd) FROM v2_shadow_campaign_enrollments),0)>800000000
BEGIN SELECT RAISE(ABORT,'shadow approved subcaps exceed admission stop'); END;

CREATE TABLE v2_shadow_headroom_observations (
    observation_id TEXT PRIMARY KEY NOT NULL,
    campaign_id TEXT NOT NULL REFERENCES v2_shadow_campaigns(campaign_id),
    sample_sha256_hex TEXT NOT NULL CHECK(length(sample_sha256_hex)=64 AND sample_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    status TEXT NOT NULL CHECK(status IN ('known','unknown')),
    observed_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL CHECK(expires_at_ms>observed_at_ms AND expires_at_ms-observed_at_ms<=86400000)
) STRICT, WITHOUT ROWID;
CREATE INDEX v2_shadow_headroom_latest ON v2_shadow_headroom_observations(campaign_id,observed_at_ms DESC,observation_id DESC);

CREATE TABLE v2_shadow_spend_ledger (
    entry_id TEXT PRIMARY KEY NOT NULL,
    enrollment_id TEXT NOT NULL REFERENCES v2_shadow_campaign_enrollments(enrollment_id),
    reservation_id TEXT,
    operation_id TEXT NOT NULL UNIQUE,
    utc_day TEXT NOT NULL CHECK(length(utc_day)=10),
    entry_kind TEXT NOT NULL CHECK(entry_kind IN ('generation_estimate','operation_estimate','daily_actual')),
    meters_json TEXT NOT NULL CHECK(json_valid(meters_json) AND json_type(meters_json)='object'),
    tariff_id TEXT NOT NULL,
    cost_nano_usd INTEGER NOT NULL CHECK(cost_nano_usd BETWEEN 0 AND 9007199254740991),
    baseline_sha256_hex TEXT NOT NULL,
    sample_sha256_hex TEXT,
    observed_at_ms INTEGER NOT NULL,
    legacy_ledger_count INTEGER,
    shadow_ledger_count INTEGER,
    projected_exposure_nano_usd INTEGER,
    projected_enrollment_nano_usd INTEGER,
    CHECK(entry_kind!='generation_estimate' OR reservation_id IS NOT NULL),
    CHECK(entry_kind!='daily_actual' OR sample_sha256_hex IS NOT NULL),
    CHECK((legacy_ledger_count IS NULL AND shadow_ledger_count IS NULL AND projected_exposure_nano_usd IS NULL AND projected_enrollment_nano_usd IS NULL)
      OR (legacy_ledger_count>=0 AND shadow_ledger_count>=0 AND projected_exposure_nano_usd>=0 AND projected_enrollment_nano_usd>=0))
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX v2_shadow_spend_generation_once ON v2_shadow_spend_ledger(reservation_id) WHERE entry_kind='generation_estimate';
CREATE UNIQUE INDEX v2_shadow_spend_sample_once ON v2_shadow_spend_ledger(enrollment_id,utc_day,sample_sha256_hex) WHERE entry_kind='daily_actual';
CREATE INDEX v2_shadow_spend_by_day ON v2_shadow_spend_ledger(enrollment_id,utc_day,entry_kind);
CREATE VIEW v2_shadow_spend_daily AS
SELECT enrollment_id,utc_day,
    max(sum( CASE WHEN entry_kind='operation_estimate' THEN cost_nano_usd ELSE 0 END ),
        COALESCE(max( CASE WHEN entry_kind='daily_actual' THEN cost_nano_usd END ),0)) AS cost_nano_usd
FROM v2_shadow_spend_ledger GROUP BY enrollment_id,utc_day;
CREATE VIEW v2_shadow_spend_outstanding AS
SELECT g.enrollment_id,g.reservation_id,max(0,g.cost_nano_usd-COALESCE((SELECT SUM(o.cost_nano_usd)
  FROM v2_shadow_spend_ledger o WHERE o.entry_kind='operation_estimate' AND o.reservation_id=g.reservation_id),0)) AS amount
FROM v2_shadow_spend_ledger g WHERE g.entry_kind='generation_estimate';

CREATE VIEW v2_shadow_discretionary_health AS
SELECT e.enrollment_id FROM v2_shadow_campaign_enrollments e JOIN v2_shadow_campaigns c USING(campaign_id)
 JOIN v2_shadow_current_policies p USING(enrollment_id) JOIN v2_shadow_fresh_keyring k USING(enrollment_id)
 JOIN v2_shadow_fresh_sink s USING(enrollment_id,activation_seq)
WHERE p.state IN ('active','paused') AND CAST(round(unixepoch('now','subsec')*1000) AS INTEGER) BETWEEN c.start_at_ms AND c.end_at_ms
 AND NOT EXISTS(SELECT 1 FROM v2_rollout_budget_stop)
 AND NOT EXISTS(SELECT 1 FROM v2_shadow_open_holds h WHERE h.enrollment_id IS NULL OR h.enrollment_id=e.enrollment_id)
 AND EXISTS(SELECT 1 FROM v2_shadow_headroom_observations h WHERE h.campaign_id=c.campaign_id
    AND h.observation_id=(SELECT observation_id FROM v2_shadow_headroom_observations x WHERE x.campaign_id=c.campaign_id ORDER BY observed_at_ms DESC,observation_id DESC LIMIT 1)
    AND h.status='known' AND h.observed_at_ms<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
    AND h.expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER));

CREATE TRIGGER v2_shadow_spend_guard BEFORE INSERT ON v2_shadow_spend_ledger
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_campaign_enrollments e JOIN v2_shadow_campaigns c USING(campaign_id)
   WHERE e.enrollment_id=NEW.enrollment_id AND c.baseline_sha256_hex=NEW.baseline_sha256_hex)
 OR (NEW.entry_kind='generation_estimate' AND (NEW.shadow_ledger_count IS NULL OR NEW.legacy_ledger_count IS NULL
   OR NOT EXISTS(SELECT 1 FROM v2_shadow_current_policies p WHERE p.enrollment_id=NEW.enrollment_id AND p.state='active')))
 OR (NEW.shadow_ledger_count IS NOT NULL AND (
   NEW.shadow_ledger_count!=(SELECT COUNT(*) FROM v2_shadow_spend_ledger) OR NEW.legacy_ledger_count!=(SELECT COUNT(*) FROM v2_spend_ledger)
   OR NEW.projected_exposure_nano_usd>=800000000 OR NEW.projected_enrollment_nano_usd>(SELECT subcap_nano_usd FROM v2_shadow_campaign_enrollments WHERE enrollment_id=NEW.enrollment_id)
   OR NEW.projected_exposure_nano_usd<NEW.cost_nano_usd OR NEW.projected_enrollment_nano_usd<NEW.cost_nano_usd
   OR NOT EXISTS(SELECT 1 FROM v2_shadow_discretionary_health WHERE enrollment_id=NEW.enrollment_id)))
BEGIN SELECT RAISE(ABORT,'shadow spend requires pinned baseline and exact combined ledger/subcap CAS'); END;
CREATE TRIGGER v2_shadow_reservation_health_budget BEFORE INSERT ON v2_shadow_generations
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_discretionary_health WHERE enrollment_id=NEW.enrollment_id)
 OR NOT EXISTS(SELECT 1 FROM v2_shadow_spend_ledger b WHERE b.enrollment_id=NEW.enrollment_id AND b.reservation_id=NEW.reservation_id
   AND b.entry_kind='generation_estimate' AND b.projected_exposure_nano_usd<800000000)
BEGIN SELECT RAISE(ABORT,'shadow reservation requires fresh health, escrow, known headroom and admitted campaign estimate'); END;

CREATE TRIGGER v2_shadow_proof_live_health BEFORE INSERT ON v2_shadow_proofs
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_generations g JOIN v2_shadow_generation_escrow_bindings b USING(reservation_id)
 JOIN v2_shadow_fresh_keyring k USING(enrollment_id) JOIN v2_shadow_fresh_sink s USING(enrollment_id,activation_seq)
 WHERE g.reservation_id=NEW.reservation_id AND k.key_id_set_digest_hex=b.key_id_set_digest_hex AND s.grant_revision=b.grant_revision)
BEGIN SELECT RAISE(ABORT,'shadow proof requires live exact escrow and sink health'); END;

CREATE TRIGGER v2_shadow_hold_release_guard BEFORE INSERT ON v2_shadow_hold_releases
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_holds h WHERE h.hold_id=NEW.hold_id AND NEW.released_at_ms>=h.opened_at_ms)
BEGIN SELECT RAISE(ABORT,'shadow hold release requires exact held scope and later reconciliation'); END;

-- A conservative integer lower bound on aggregate exposure; the checked
-- tariff planner prices all meters and may produce a larger projection.
-- Actuals replace attributable daily estimates only up to their maximum;
-- operation estimates consume outstanding generation projection once.
CREATE VIEW v2_shadow_legacy_exposure AS
SELECT COALESCE((SELECT SUM(cost) FROM (
 SELECT max(sum( CASE WHEN entry_kind='operation_estimate' THEN cost_nano_usd ELSE 0 END ),
   COALESCE(max( CASE WHEN entry_kind='daily_actual' THEN cost_nano_usd END ),0)) AS cost
 FROM v2_spend_ledger GROUP BY utc_day)),0)
 +COALESCE((SELECT SUM(amount) FROM v2_spend_outstanding),0) AS cost_nano_usd;
CREATE VIEW v2_shadow_enrollment_exposure AS
SELECT e.enrollment_id,COALESCE((SELECT SUM(cost_nano_usd) FROM v2_shadow_spend_daily d WHERE d.enrollment_id=e.enrollment_id),0)
 +COALESCE((SELECT SUM(amount) FROM v2_shadow_spend_outstanding o WHERE o.enrollment_id=e.enrollment_id),0) AS cost_nano_usd
FROM v2_shadow_campaign_enrollments e;
CREATE TRIGGER v2_shadow_budget_lower_bound BEFORE INSERT ON v2_shadow_spend_ledger
WHEN NEW.entry_kind='generation_estimate' AND (
 NEW.projected_exposure_nano_usd<NEW.cost_nano_usd+(SELECT cost_nano_usd FROM v2_shadow_legacy_exposure)
   +COALESCE((SELECT SUM(cost_nano_usd) FROM v2_shadow_enrollment_exposure),0)
 OR NEW.projected_enrollment_nano_usd<NEW.cost_nano_usd+(SELECT cost_nano_usd FROM v2_shadow_enrollment_exposure WHERE enrollment_id=NEW.enrollment_id)
 OR (SELECT COUNT(*) FROM json_each(NEW.meters_json))!=17 OR (SELECT COUNT(DISTINCT key) FROM json_each(NEW.meters_json))!=17
 OR EXISTS(SELECT 1 FROM json_each(NEW.meters_json) m WHERE m.type!='integer' OR m.value<0 OR m.key NOT IN (
 'r2_class_a_ops','r2_class_b_ops','r2_standard_daily_peak_byte_days','worker_cpu_ms','worker_requests','do_requests','do_duration_gb_ms',
 'd1_rows_read','d1_rows_written','d1_storage_byte_months','do_rows_read','do_rows_written','do_storage_byte_months',
 'log_ingested_bytes','log_retained_byte_days','queue_ops','r2_egress_bytes')))
BEGIN SELECT RAISE(ABORT,'shadow generation projection must include all 17 meters and retained legacy/shadow exposure'); END;
CREATE TRIGGER v2_shadow_legacy_budget_guard BEFORE INSERT ON v2_spend_ledger
WHEN NEW.admission_ledger_count IS NOT NULL AND NEW.projected_exposure_nano_usd+
 COALESCE((SELECT SUM(cost_nano_usd) FROM v2_shadow_enrollment_exposure),0)>=800000000
BEGIN SELECT RAISE(ABORT,'legacy discretionary admission cannot bypass shared shadow budget'); END;

-- Durable authority and immutable history: also reject OR REPLACE on every
-- unique key (SQLite can otherwise skip DELETE triggers during replacement).
CREATE TRIGGER v2_shadow_capacity_revision_no_replace BEFORE INSERT ON v2_shadow_capacity_revision
WHEN EXISTS(SELECT 1 FROM v2_shadow_capacity_revision p WHERE (p.singleton=NEW.singleton))
BEGIN SELECT RAISE(ABORT,'v2_shadow_capacity_revision rejects replacement'); END;
CREATE TRIGGER v2_shadow_capacity_revision_no_delete BEFORE DELETE ON v2_shadow_capacity_revision
BEGIN SELECT RAISE(ABORT,'v2_shadow_capacity_revision is durable'); END;
CREATE TRIGGER v2_shadow_successor_claims_no_replace BEFORE INSERT ON v2_shadow_successor_claims
WHEN EXISTS(SELECT 1 FROM v2_shadow_successor_claims p WHERE (p.reservation_id=NEW.reservation_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_successor_claims rejects replacement'); END;
CREATE TRIGGER v2_shadow_successor_claims_no_update BEFORE UPDATE ON v2_shadow_successor_claims
BEGIN SELECT RAISE(ABORT,'v2_shadow_successor_claims is immutable'); END;
CREATE TRIGGER v2_shadow_successor_claims_no_delete BEFORE DELETE ON v2_shadow_successor_claims
BEGIN SELECT RAISE(ABORT,'v2_shadow_successor_claims is durable'); END;
CREATE TRIGGER v2_shadow_successor_capacity_no_replace BEFORE INSERT ON v2_shadow_successor_capacity
WHEN EXISTS(SELECT 1 FROM v2_shadow_successor_capacity p WHERE (p.singleton=NEW.singleton))
BEGIN SELECT RAISE(ABORT,'v2_shadow_successor_capacity rejects replacement'); END;
CREATE TRIGGER v2_shadow_successor_capacity_no_delete BEFORE DELETE ON v2_shadow_successor_capacity
BEGIN SELECT RAISE(ABORT,'v2_shadow_successor_capacity is durable'); END;
CREATE TRIGGER v2_shadow_replacement_capacity_no_replace BEFORE INSERT ON v2_shadow_replacement_capacity
WHEN EXISTS(SELECT 1 FROM v2_shadow_replacement_capacity p WHERE (p.reservation_id=NEW.reservation_id AND p.ordinal=NEW.ordinal AND p.revision=NEW.revision))
BEGIN SELECT RAISE(ABORT,'v2_shadow_replacement_capacity rejects replacement'); END;
CREATE TRIGGER v2_shadow_replacement_capacity_no_update BEFORE UPDATE ON v2_shadow_replacement_capacity
BEGIN SELECT RAISE(ABORT,'v2_shadow_replacement_capacity is immutable'); END;
CREATE TRIGGER v2_shadow_replacement_capacity_no_delete BEFORE DELETE ON v2_shadow_replacement_capacity
BEGIN SELECT RAISE(ABORT,'v2_shadow_replacement_capacity is durable'); END;
CREATE TRIGGER v2_shadow_attempts_no_replace BEFORE INSERT ON v2_shadow_attempts
WHEN EXISTS(SELECT 1 FROM v2_shadow_attempts p WHERE (p.attempt_id=NEW.attempt_id)
 OR (p.bucket=NEW.bucket AND p.physical_key=NEW.physical_key))
BEGIN SELECT RAISE(ABORT,'v2_shadow_attempts rejects replacement'); END;
CREATE TRIGGER v2_shadow_attempts_no_delete BEFORE DELETE ON v2_shadow_attempts
BEGIN SELECT RAISE(ABORT,'v2_shadow_attempts is durable'); END;
CREATE TRIGGER v2_shadow_occupancy_no_replace BEFORE INSERT ON v2_shadow_occupancy
WHEN EXISTS(SELECT 1 FROM v2_shadow_occupancy p WHERE (p.attempt_id=NEW.attempt_id)
 OR (p.bucket=NEW.bucket AND p.physical_key=NEW.physical_key))
BEGIN SELECT RAISE(ABORT,'v2_shadow_occupancy rejects replacement'); END;
CREATE TRIGGER v2_shadow_occupancy_no_delete BEFORE DELETE ON v2_shadow_occupancy
BEGIN SELECT RAISE(ABORT,'v2_shadow_occupancy is durable'); END;
CREATE TRIGGER v2_shadow_r2_evidence_no_replace BEFORE INSERT ON v2_shadow_r2_evidence
WHEN EXISTS(SELECT 1 FROM v2_shadow_r2_evidence p WHERE (p.attempt_id=NEW.attempt_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_r2_evidence rejects replacement'); END;
CREATE TRIGGER v2_shadow_r2_evidence_no_update BEFORE UPDATE ON v2_shadow_r2_evidence
BEGIN SELECT RAISE(ABORT,'v2_shadow_r2_evidence is immutable'); END;
CREATE TRIGGER v2_shadow_r2_evidence_no_delete BEFORE DELETE ON v2_shadow_r2_evidence
BEGIN SELECT RAISE(ABORT,'v2_shadow_r2_evidence is durable'); END;
CREATE TRIGGER v2_shadow_attempt_grants_no_replace BEFORE INSERT ON v2_shadow_attempt_grants
WHEN EXISTS(SELECT 1 FROM v2_shadow_attempt_grants p WHERE (p.grant_id=NEW.grant_id)
 OR (p.attempt_id=NEW.attempt_id AND p.grant_revision=NEW.grant_revision))
BEGIN SELECT RAISE(ABORT,'v2_shadow_attempt_grants rejects replacement'); END;
CREATE TRIGGER v2_shadow_attempt_grants_no_update BEFORE UPDATE ON v2_shadow_attempt_grants
BEGIN SELECT RAISE(ABORT,'v2_shadow_attempt_grants is immutable'); END;
CREATE TRIGGER v2_shadow_attempt_grants_no_delete BEFORE DELETE ON v2_shadow_attempt_grants
BEGIN SELECT RAISE(ABORT,'v2_shadow_attempt_grants is durable'); END;
CREATE TRIGGER v2_shadow_grant_reconciliations_no_replace BEFORE INSERT ON v2_shadow_grant_reconciliations
WHEN EXISTS(SELECT 1 FROM v2_shadow_grant_reconciliations p WHERE (p.grant_id=NEW.grant_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_grant_reconciliations rejects replacement'); END;
CREATE TRIGGER v2_shadow_grant_reconciliations_no_update BEFORE UPDATE ON v2_shadow_grant_reconciliations
BEGIN SELECT RAISE(ABORT,'v2_shadow_grant_reconciliations is immutable'); END;
CREATE TRIGGER v2_shadow_grant_reconciliations_no_delete BEFORE DELETE ON v2_shadow_grant_reconciliations
BEGIN SELECT RAISE(ABORT,'v2_shadow_grant_reconciliations is durable'); END;
CREATE TRIGGER v2_shadow_attempt_reconciliations_no_replace BEFORE INSERT ON v2_shadow_attempt_reconciliations
WHEN EXISTS(SELECT 1 FROM v2_shadow_attempt_reconciliations p WHERE (p.attempt_id=NEW.attempt_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_attempt_reconciliations rejects replacement'); END;
CREATE TRIGGER v2_shadow_attempt_reconciliations_no_update BEFORE UPDATE ON v2_shadow_attempt_reconciliations
BEGIN SELECT RAISE(ABORT,'v2_shadow_attempt_reconciliations is immutable'); END;
CREATE TRIGGER v2_shadow_attempt_reconciliations_no_delete BEFORE DELETE ON v2_shadow_attempt_reconciliations
BEGIN SELECT RAISE(ABORT,'v2_shadow_attempt_reconciliations is durable'); END;
CREATE TRIGGER v2_shadow_keyring_audits_no_replace BEFORE INSERT ON v2_shadow_keyring_audits
WHEN EXISTS(SELECT 1 FROM v2_shadow_keyring_audits p WHERE (p.audit_id=NEW.audit_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_keyring_audits rejects replacement'); END;
CREATE TRIGGER v2_shadow_keyring_audits_no_update BEFORE UPDATE ON v2_shadow_keyring_audits
BEGIN SELECT RAISE(ABORT,'v2_shadow_keyring_audits is immutable'); END;
CREATE TRIGGER v2_shadow_keyring_audits_no_delete BEFORE DELETE ON v2_shadow_keyring_audits
BEGIN SELECT RAISE(ABORT,'v2_shadow_keyring_audits is durable'); END;
CREATE TRIGGER v2_shadow_generation_escrow_bindings_no_replace BEFORE INSERT ON v2_shadow_generation_escrow_bindings
WHEN EXISTS(SELECT 1 FROM v2_shadow_generation_escrow_bindings p WHERE (p.reservation_id=NEW.reservation_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_generation_escrow_bindings rejects replacement'); END;
CREATE TRIGGER v2_shadow_generation_escrow_bindings_no_update BEFORE UPDATE ON v2_shadow_generation_escrow_bindings
BEGIN SELECT RAISE(ABORT,'v2_shadow_generation_escrow_bindings is immutable'); END;
CREATE TRIGGER v2_shadow_generation_escrow_bindings_no_delete BEFORE DELETE ON v2_shadow_generation_escrow_bindings
BEGIN SELECT RAISE(ABORT,'v2_shadow_generation_escrow_bindings is durable'); END;
CREATE TRIGGER v2_shadow_holds_no_replace BEFORE INSERT ON v2_shadow_holds
WHEN EXISTS(SELECT 1 FROM v2_shadow_holds p WHERE (p.hold_id=NEW.hold_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_holds rejects replacement'); END;
CREATE TRIGGER v2_shadow_holds_no_update BEFORE UPDATE ON v2_shadow_holds
BEGIN SELECT RAISE(ABORT,'v2_shadow_holds is immutable'); END;
CREATE TRIGGER v2_shadow_holds_no_delete BEFORE DELETE ON v2_shadow_holds
BEGIN SELECT RAISE(ABORT,'v2_shadow_holds is durable'); END;
CREATE TRIGGER v2_shadow_hold_releases_no_replace BEFORE INSERT ON v2_shadow_hold_releases
WHEN EXISTS(SELECT 1 FROM v2_shadow_hold_releases p WHERE (p.hold_id=NEW.hold_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_hold_releases rejects replacement'); END;
CREATE TRIGGER v2_shadow_hold_releases_no_update BEFORE UPDATE ON v2_shadow_hold_releases
BEGIN SELECT RAISE(ABORT,'v2_shadow_hold_releases is immutable'); END;
CREATE TRIGGER v2_shadow_hold_releases_no_delete BEFORE DELETE ON v2_shadow_hold_releases
BEGIN SELECT RAISE(ABORT,'v2_shadow_hold_releases is durable'); END;
CREATE TRIGGER v2_shadow_campaigns_no_replace BEFORE INSERT ON v2_shadow_campaigns
WHEN EXISTS(SELECT 1 FROM v2_shadow_campaigns p WHERE (p.campaign_id=NEW.campaign_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_campaigns rejects replacement'); END;
CREATE TRIGGER v2_shadow_campaigns_no_update BEFORE UPDATE ON v2_shadow_campaigns
BEGIN SELECT RAISE(ABORT,'v2_shadow_campaigns is immutable'); END;
CREATE TRIGGER v2_shadow_campaigns_no_delete BEFORE DELETE ON v2_shadow_campaigns
BEGIN SELECT RAISE(ABORT,'v2_shadow_campaigns is durable'); END;
CREATE TRIGGER v2_shadow_campaign_enrollments_no_replace BEFORE INSERT ON v2_shadow_campaign_enrollments
WHEN EXISTS(SELECT 1 FROM v2_shadow_campaign_enrollments p WHERE (p.enrollment_id=NEW.enrollment_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_campaign_enrollments rejects replacement'); END;
CREATE TRIGGER v2_shadow_campaign_enrollments_no_update BEFORE UPDATE ON v2_shadow_campaign_enrollments
BEGIN SELECT RAISE(ABORT,'v2_shadow_campaign_enrollments is immutable'); END;
CREATE TRIGGER v2_shadow_campaign_enrollments_no_delete BEFORE DELETE ON v2_shadow_campaign_enrollments
BEGIN SELECT RAISE(ABORT,'v2_shadow_campaign_enrollments is durable'); END;
CREATE TRIGGER v2_shadow_headroom_observations_no_replace BEFORE INSERT ON v2_shadow_headroom_observations
WHEN EXISTS(SELECT 1 FROM v2_shadow_headroom_observations p WHERE (p.observation_id=NEW.observation_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_headroom_observations rejects replacement'); END;
CREATE TRIGGER v2_shadow_headroom_observations_no_update BEFORE UPDATE ON v2_shadow_headroom_observations
BEGIN SELECT RAISE(ABORT,'v2_shadow_headroom_observations is immutable'); END;
CREATE TRIGGER v2_shadow_headroom_observations_no_delete BEFORE DELETE ON v2_shadow_headroom_observations
BEGIN SELECT RAISE(ABORT,'v2_shadow_headroom_observations is durable'); END;
CREATE TRIGGER v2_shadow_spend_ledger_no_replace BEFORE INSERT ON v2_shadow_spend_ledger
WHEN EXISTS(SELECT 1 FROM v2_shadow_spend_ledger p WHERE (p.entry_id=NEW.entry_id)
 OR (p.enrollment_id=NEW.enrollment_id AND p.utc_day=NEW.utc_day AND p.sample_sha256_hex=NEW.sample_sha256_hex AND NEW.entry_kind='daily_actual' AND p.entry_kind='daily_actual')
 OR (p.reservation_id=NEW.reservation_id AND NEW.entry_kind='generation_estimate' AND p.entry_kind='generation_estimate')
 OR (p.operation_id=NEW.operation_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_spend_ledger rejects replacement'); END;
CREATE TRIGGER v2_shadow_spend_ledger_no_update BEFORE UPDATE ON v2_shadow_spend_ledger
BEGIN SELECT RAISE(ABORT,'v2_shadow_spend_ledger is immutable'); END;
CREATE TRIGGER v2_shadow_spend_ledger_no_delete BEFORE DELETE ON v2_shadow_spend_ledger
BEGIN SELECT RAISE(ABORT,'v2_shadow_spend_ledger is durable'); END;

CREATE VIEW v2_shadow_budget_open AS
SELECT e.enrollment_id FROM v2_shadow_enrollment_exposure x JOIN v2_shadow_campaign_enrollments e USING(enrollment_id)
WHERE x.cost_nano_usd<=e.subcap_nano_usd AND (SELECT cost_nano_usd FROM v2_shadow_legacy_exposure)
 + COALESCE((SELECT SUM(cost_nano_usd) FROM v2_shadow_enrollment_exposure),0)<800000000;
CREATE TRIGGER v2_shadow_reservation_budget_recheck BEFORE INSERT ON v2_shadow_generations
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_budget_open WHERE enrollment_id=NEW.enrollment_id)
BEGIN SELECT RAISE(ABORT,'shadow reservation must recheck current combined campaign exposure'); END;

CREATE TRIGGER v2_shadow_replacement_releases_no_replace BEFORE INSERT ON v2_shadow_replacement_releases
WHEN EXISTS(SELECT 1 FROM v2_shadow_replacement_releases WHERE reservation_id=NEW.reservation_id AND ordinal=NEW.ordinal AND revision=NEW.revision)
BEGIN SELECT RAISE(ABORT,'shadow replacement allocation release rejects replacement'); END;
CREATE TRIGGER v2_shadow_replacement_releases_no_update BEFORE UPDATE ON v2_shadow_replacement_releases
BEGIN SELECT RAISE(ABORT,'shadow replacement allocation release is immutable'); END;
CREATE TRIGGER v2_shadow_replacement_releases_no_delete BEFORE DELETE ON v2_shadow_replacement_releases
BEGIN SELECT RAISE(ABORT,'shadow replacement allocation release is durable'); END;

CREATE TRIGGER v2_shadow_legacy_artifact_copy_insert BEFORE INSERT ON artifact_copies
WHEN EXISTS(SELECT 1 FROM v2_shadow_occupancy o JOIN storage_pools p ON p.bucket_name=o.bucket
 WHERE p.storage_pool_id=NEW.storage_pool_id AND o.physical_key=NEW.object_key)
BEGIN SELECT RAISE(ABORT,'shadow physical key cannot become a legacy artifact copy'); END;
CREATE TRIGGER v2_shadow_legacy_artifact_copy_update BEFORE UPDATE OF storage_pool_id,object_key,verification_state ON artifact_copies
WHEN EXISTS(SELECT 1 FROM v2_shadow_occupancy o JOIN storage_pools p ON p.bucket_name=o.bucket
 WHERE p.storage_pool_id=NEW.storage_pool_id AND o.physical_key=NEW.object_key)
BEGIN SELECT RAISE(ABORT,'shadow physical key cannot become a legacy artifact copy'); END;
