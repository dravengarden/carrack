-- Keep the existing immutable rows, checks and FK graph. The original fields
-- hold the first 4096 pairs. Only a saturated field can have an extension.
ALTER TABLE v2_shadow_enrollments ADD COLUMN extra_pairs INTEGER NOT NULL DEFAULT 0
 CHECK(extra_pairs BETWEEN 0 AND 258048 AND (extra_pairs=0 OR max_baseline_pairs=4096));
ALTER TABLE v2_shadow_policy_approvals ADD COLUMN extra_pairs INTEGER NOT NULL DEFAULT 0
 CHECK(extra_pairs BETWEEN 0 AND 258048 AND (extra_pairs=0 OR max_baseline_pairs=4096));
ALTER TABLE v2_shadow_baseline_captures ADD COLUMN extra_pairs INTEGER NOT NULL DEFAULT 0
 CHECK(extra_pairs BETWEEN 0 AND 258048 AND (extra_pairs=0 OR member_count=4096));
ALTER TABLE v2_shadow_baseline_seals ADD COLUMN extra_pairs INTEGER NOT NULL DEFAULT 0
 CHECK(extra_pairs BETWEEN 0 AND 258048 AND (extra_pairs=0 OR member_count=4096));

CREATE TRIGGER v2_shadow_approval_extension BEFORE INSERT ON v2_shadow_policy_approvals
WHEN NEW.extra_pairs!=(SELECT extra_pairs FROM v2_shadow_enrollments WHERE enrollment_id=NEW.enrollment_id)
BEGIN SELECT RAISE(ABORT,'shadow approval requires exact extended bound'); END;

-- Preserve the 0126 predicate exactly while pinning the receipt as
-- outer loop. Otherwise SQLite may visit every verified task before
-- probing a bounded page of receipt keys.
DROP VIEW v2_shadow_accepted_pairs;
CREATE VIEW v2_shadow_accepted_pairs AS
SELECT r.stream_id,r.receipt_key,r.receipt_sha256_hex,r.batch_task_id,
       m.attempt AS materialization_attempt,m.receipt_sha256_hex AS materialization_receipt_sha256_hex
FROM segment_stream_receipts r
CROSS JOIN segment_stream_sources s USING(stream_id)
CROSS JOIN tasks t ON t.task_id=r.batch_task_id AND t.dataset=s.dataset_id
CROSS JOIN task_materialization_receipts m ON m.task_id=t.task_id AND m.attempt=t.attempt_count
CROSS JOIN materialization_obligations o ON o.task_id=m.task_id AND o.attempt=m.attempt
CROSS JOIN task_attempt_results x ON x.task_id=m.task_id AND x.attempt=m.attempt
WHERE t.task_kind='segment.stream.seal' AND t.source='segment-stream' AND t.state IN ('verified','committed')
 AND m.receipt_schema='carrack-segment-materialization/v1' AND o.materialization_kind='segment_upload_set'
 AND m.upload_set_bucket=s.bucket_name AND o.credential_profile=s.credential_profile
 AND o.state='accepted' AND o.bucket_name=m.upload_set_bucket AND o.reference_key=m.upload_set_object_key
 AND o.reference_sha256_hex=m.upload_set_sha256_hex AND t.observation_id=m.upload_set_sha256_hex
 AND (o.reference_bytes IS NULL OR o.reference_bytes=m.upload_set_bytes)
 AND o.member_count=m.segment_count AND t.member_count=m.segment_count
 AND o.materialized_bytes=m.materialized_bytes AND t.source_bytes=m.materialized_bytes
 AND x.outcome='succeeded' AND x.receipt_digest_hex=m.upload_set_sha256_hex
 AND x.report_schema='carrack-segment-stream-task-result/v1'
 AND json_extract(x.report_json,'$.stream_id')=r.stream_id
 AND json_extract(x.report_json,'$.upload_set_bucket')=m.upload_set_bucket
 AND json_extract(x.report_json,'$.upload_set_object_key')=m.upload_set_object_key
 AND json_extract(x.report_json,'$.upload_set_sha256_hex')=m.upload_set_sha256_hex
 AND json_extract(x.report_json,'$.upload_set_bytes')=m.upload_set_bytes
 AND json_extract(x.report_json,'$.upload_receipts')=m.segment_count
 AND json_extract(x.report_json,'$.upload_set_uncompressed_bytes')=m.materialized_bytes
 AND (SELECT COUNT(*) FROM segment_stream_receipts b WHERE b.batch_task_id=t.task_id)=m.segment_count
 AND (SELECT COUNT(*) FROM segment_stream_receipts b WHERE b.batch_task_id=t.task_id AND b.stream_id=r.stream_id)=m.segment_count
 AND (SELECT SUM(uncompressed_bytes) FROM segment_stream_receipts b WHERE b.batch_task_id=t.task_id)=m.materialized_bytes;

-- A single OR inside EXISTS can scan an entire enrollment per member.
DROP TRIGGER v2_shadow_baseline_members_no_replace;
CREATE TRIGGER v2_shadow_baseline_members_no_replace BEFORE INSERT ON v2_shadow_baseline_members
WHEN EXISTS(SELECT 1 FROM v2_shadow_baseline_members WHERE enrollment_id=NEW.enrollment_id AND member_ordinal=NEW.member_ordinal)
 OR EXISTS(SELECT 1 FROM v2_shadow_baseline_members WHERE enrollment_id=NEW.enrollment_id AND stream_id=NEW.stream_id AND receipt_key=NEW.receipt_key)
BEGIN SELECT RAISE(ABORT,'v2_shadow_baseline_members rejects replacement'); END;

DROP TRIGGER v2_shadow_activation_capture;
DROP TRIGGER v2_shadow_baseline_member_guard;
DROP TRIGGER v2_shadow_capture_guard;
DROP TRIGGER v2_shadow_baseline_page_guard;
DROP TRIGGER v2_shadow_baseline_seal_guard;

-- Control appends the immutable materialization receipt, accepts the
-- obligation and verifies the task in ONE D1 batch. Freeze that append
-- frontier, never a clock. Pin its identity to detect renumbering. The
-- stream key ceiling also makes the walk finite under ongoing discovery.
CREATE TABLE v2_shadow_capture_steps (
 enrollment_id TEXT NOT NULL REFERENCES v2_shadow_enrollments(enrollment_id),
 step INTEGER NOT NULL CHECK(step>0),
 receipt_frontier INTEGER NOT NULL,
 frontier_digest TEXT,
 last_key TEXT NOT NULL,
 through_key TEXT NOT NULL,
 PRIMARY KEY(enrollment_id,step)
) STRICT, WITHOUT ROWID;
CREATE TRIGGER v2_shadow_steps_no_update BEFORE UPDATE ON v2_shadow_capture_steps
BEGIN SELECT RAISE(ABORT,'immutable shadow capture step'); END;
CREATE TRIGGER v2_shadow_steps_no_delete BEFORE DELETE ON v2_shadow_capture_steps
BEGIN SELECT RAISE(ABORT,'durable shadow capture step'); END;

CREATE VIEW v2_shadow_next_capture AS
SELECT e.enrollment_id, coalesce(p.step,0)+1 AS step,
 coalesce(p.receipt_frontier,(SELECT coalesce(max(rowid),0) FROM task_materialization_receipts)) AS receipt_frontier,
 CASE WHEN p.step IS NULL THEN (SELECT receipt_sha256_hex FROM task_materialization_receipts ORDER BY rowid DESC LIMIT 1)
      ELSE p.frontier_digest END AS frontier_digest,
 coalesce(p.last_key,(SELECT max(receipt_key) FROM segment_stream_receipts WHERE stream_id=e.stream_id),'') AS last_key,
 coalesce((SELECT max(receipt_key) FROM (
   SELECT receipt_key FROM segment_stream_receipts
   WHERE stream_id=e.stream_id AND receipt_key>coalesce(p.through_key,'')
     AND receipt_key<=coalesce(p.last_key,(SELECT max(receipt_key) FROM segment_stream_receipts WHERE stream_id=e.stream_id))
   ORDER BY receipt_key LIMIT 256
 )), '') AS through_key
FROM v2_shadow_enrollments e
JOIN v2_shadow_policy_activations a ON a.enrollment_id=e.enrollment_id AND a.activation_seq=1
LEFT JOIN v2_shadow_capture_steps p ON p.enrollment_id=e.enrollment_id AND p.step=(
 SELECT step FROM v2_shadow_capture_steps WHERE enrollment_id=e.enrollment_id ORDER BY step DESC LIMIT 1)
WHERE NOT EXISTS(SELECT 1 FROM v2_shadow_baseline_captures WHERE enrollment_id=e.enrollment_id);

CREATE TRIGGER v2_shadow_step_guard BEFORE INSERT ON v2_shadow_capture_steps
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_next_capture n WHERE n.enrollment_id=NEW.enrollment_id
 AND n.step=NEW.step AND n.receipt_frontier=NEW.receipt_frontier AND n.frontier_digest IS NEW.frontier_digest
 AND n.last_key=NEW.last_key AND n.through_key=NEW.through_key AND (n.through_key!='' OR n.last_key=''))
 OR (NEW.step=1 AND EXISTS(SELECT 1 FROM segment_stream_receipts
     WHERE stream_id=(SELECT stream_id FROM v2_shadow_enrollments WHERE enrollment_id=NEW.enrollment_id)
       AND receipt_key=''))
 OR NEW.frontier_digest IS NOT (SELECT receipt_sha256_hex FROM task_materialization_receipts WHERE rowid=NEW.receipt_frontier)
BEGIN SELECT RAISE(ABORT,'stale or invalid shadow capture step'); END;

CREATE TRIGGER v2_shadow_baseline_member_guard BEFORE INSERT ON v2_shadow_baseline_members
WHEN EXISTS(SELECT 1 FROM v2_shadow_baseline_captures WHERE enrollment_id=NEW.enrollment_id)
 OR NOT EXISTS(SELECT 1 FROM v2_shadow_enrollments e JOIN v2_shadow_capture_steps s USING(enrollment_id)
   JOIN task_materialization_receipts m ON m.task_id=NEW.batch_task_id AND m.attempt=NEW.materialization_attempt
   WHERE e.enrollment_id=NEW.enrollment_id AND e.stream_id=NEW.stream_id
   AND s.step=(SELECT step FROM v2_shadow_capture_steps WHERE enrollment_id=NEW.enrollment_id ORDER BY step DESC LIMIT 1)
   AND NEW.receipt_key<=s.through_key AND m.rowid<=s.receipt_frontier
   AND NEW.member_ordinal<=e.max_baseline_pairs+e.extra_pairs)
 OR NOT EXISTS(SELECT 1 FROM v2_shadow_accepted_pairs p WHERE p.stream_id=NEW.stream_id AND p.receipt_key=NEW.receipt_key
   AND p.receipt_sha256_hex=NEW.receipt_sha256_hex AND p.batch_task_id=NEW.batch_task_id AND p.materialization_attempt=NEW.materialization_attempt
   AND p.materialization_receipt_sha256_hex=NEW.materialization_receipt_sha256_hex)
BEGIN SELECT RAISE(ABORT,'shadow baseline closed or activation capture overflow'); END;

CREATE TRIGGER v2_shadow_capture_guard BEFORE INSERT ON v2_shadow_baseline_captures
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_policy_activations a JOIN v2_shadow_capture_steps s USING(enrollment_id)
 WHERE a.enrollment_id=NEW.enrollment_id AND a.activation_seq=1 AND a.activated_at_ms=NEW.captured_at_ms
 AND s.step=(SELECT step FROM v2_shadow_capture_steps WHERE enrollment_id=NEW.enrollment_id ORDER BY step DESC LIMIT 1)
 AND s.last_key=s.through_key)
 OR NEW.member_count+NEW.extra_pairs!=coalesce((SELECT member_ordinal FROM v2_shadow_baseline_members WHERE enrollment_id=NEW.enrollment_id ORDER BY member_ordinal DESC LIMIT 1),0)
BEGIN SELECT RAISE(ABORT,'shadow capture requires complete activation snapshot'); END;

CREATE TRIGGER v2_shadow_capture_page AFTER INSERT ON v2_shadow_capture_steps
BEGIN
 INSERT INTO v2_shadow_baseline_members
 SELECT NEW.enrollment_id,
   coalesce((SELECT member_ordinal FROM v2_shadow_baseline_members WHERE enrollment_id=NEW.enrollment_id ORDER BY member_ordinal DESC LIMIT 1),0)
     +row_number() OVER(ORDER BY r.receipt_key),p.*
 FROM segment_stream_receipts r
 CROSS JOIN task_materialization_receipts m ON m.task_id=r.batch_task_id AND m.rowid<=NEW.receipt_frontier
 CROSS JOIN v2_shadow_accepted_pairs p ON p.stream_id=r.stream_id AND p.receipt_key=r.receipt_key
   AND p.materialization_attempt=m.attempt
 WHERE r.stream_id=(SELECT stream_id FROM v2_shadow_enrollments WHERE enrollment_id=NEW.enrollment_id)
 AND r.receipt_key>coalesce((SELECT through_key FROM v2_shadow_capture_steps
   WHERE enrollment_id=NEW.enrollment_id AND step=NEW.step-1),'')
 AND r.receipt_key<=NEW.through_key;

 INSERT INTO v2_shadow_baseline_captures(enrollment_id,member_count,captured_at_ms,extra_pairs)
 SELECT NEW.enrollment_id,min(n,4096),a.activated_at_ms,max(n-4096,0)
 FROM v2_shadow_policy_activations a CROSS JOIN (
   SELECT coalesce((SELECT member_ordinal FROM v2_shadow_baseline_members WHERE enrollment_id=NEW.enrollment_id ORDER BY member_ordinal DESC LIMIT 1),0) AS n)
 WHERE a.enrollment_id=NEW.enrollment_id AND a.activation_seq=1 AND NEW.last_key=NEW.through_key;
END;

CREATE TRIGGER v2_shadow_activation_capture AFTER INSERT ON v2_shadow_policy_activations
WHEN NEW.activation_seq=1
BEGIN
 INSERT INTO v2_shadow_capture_steps SELECT * FROM v2_shadow_next_capture WHERE enrollment_id=NEW.enrollment_id;
 INSERT INTO v2_shadow_current_policies VALUES(NEW.enrollment_id,1,1,'active',NEW.actor,NEW.audit_reason,NEW.activated_at_ms);
END;

CREATE TRIGGER v2_shadow_baseline_page_guard BEFORE INSERT ON v2_shadow_baseline_pages
WHEN EXISTS(SELECT 1 FROM v2_shadow_baseline_seals WHERE enrollment_id=NEW.enrollment_id)
 OR NEW.page_seq!=1+coalesce((SELECT page_seq FROM v2_shadow_baseline_pages WHERE enrollment_id=NEW.enrollment_id ORDER BY page_seq DESC LIMIT 1),0)
 OR NEW.first_member_ordinal!=coalesce((SELECT first_member_ordinal+member_count FROM v2_shadow_baseline_pages
    WHERE enrollment_id=NEW.enrollment_id ORDER BY page_seq DESC LIMIT 1),1)
 OR NOT EXISTS(SELECT 1 FROM v2_shadow_baseline_captures c WHERE c.enrollment_id=NEW.enrollment_id AND NEW.sealed_at_ms>=c.captured_at_ms
   AND NEW.member_count=min(256,c.member_count+c.extra_pairs-NEW.first_member_ordinal+1))
BEGIN SELECT RAISE(ABORT,'shadow baseline seal pages must cover captured rows in order without replacement'); END;

CREATE TRIGGER v2_shadow_baseline_seal_guard BEFORE INSERT ON v2_shadow_baseline_seals
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_baseline_captures c WHERE c.enrollment_id=NEW.enrollment_id
   AND c.member_count=NEW.member_count AND c.extra_pairs=NEW.extra_pairs AND c.captured_at_ms<=NEW.sealed_at_ms)
 OR NEW.page_count!=coalesce((SELECT page_seq FROM v2_shadow_baseline_pages WHERE enrollment_id=NEW.enrollment_id ORDER BY page_seq DESC LIMIT 1),0)
 OR NEW.member_count+NEW.extra_pairs!=coalesce((SELECT first_member_ordinal+member_count-1 FROM v2_shadow_baseline_pages
    WHERE enrollment_id=NEW.enrollment_id ORDER BY page_seq DESC LIMIT 1),0)
 OR EXISTS(SELECT 1 FROM v2_shadow_baseline_pages p WHERE p.enrollment_id=NEW.enrollment_id AND p.sealed_at_ms>NEW.sealed_at_ms)
BEGIN SELECT RAISE(ABORT,'shadow baseline seal requires complete ordered captured population'); END;

-- Admission reads holds, never the full diagnostic receipt-pair join. The
-- WITHOUT ROWID secondary index also carries hold_id for the prefix probe.
CREATE INDEX v2_shadow_holds_enrollment_kind ON v2_shadow_holds(enrollment_id,kind);
CREATE VIEW v2_shadow_open_pair_holds AS
SELECT * FROM v2_shadow_open_holds
WHERE kind='integrity' AND hold_id GLOB 'pair-conflict:*';
