-- Control-selected finite work side authority; no task_specs rebuild,
-- alternate V1 schedule, or source-deletion task is introduced.
-- Pre-reservation prepare/sign/repair_prepare side specs bind the exact
-- enrollment, proposed reservation identity, current committed head
-- predecessor and selected member root before v2_shadow_generations exists.
CREATE TABLE v2_shadow_task_specs (
    task_id TEXT PRIMARY KEY NOT NULL REFERENCES tasks(task_id),
    operation_id TEXT NOT NULL UNIQUE,
    request_sha256_hex TEXT NOT NULL CHECK(length(request_sha256_hex)=64 AND request_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    enrollment_id TEXT NOT NULL REFERENCES v2_shadow_enrollments(enrollment_id),
    archive_id TEXT NOT NULL,
    reservation_id TEXT REFERENCES v2_shadow_generations(reservation_id),
    generation_seq INTEGER NOT NULL CHECK(generation_seq BETWEEN 1 AND 9007199254740991),
    ordinal TEXT,
    attempt_set_revision INTEGER,
    kind TEXT NOT NULL CHECK(kind IN ('prepare','sign','stage','marker','anchor','drill','scrub','repair_prepare','repair_stage')),
    member_root_sha256_hex TEXT NOT NULL CHECK(length(member_root_sha256_hex)=64 AND member_root_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    plan_binding_digest_hex TEXT NOT NULL CHECK(length(plan_binding_digest_hex)=64 AND plan_binding_digest_hex NOT GLOB '*[^0-9a-f]*'),
    member_count INTEGER NOT NULL CHECK(member_count BETWEEN 1 AND 4096),
    source_bytes INTEGER NOT NULL CHECK(source_bytes BETWEEN 0 AND 68719476736),
    destination_bytes_limit INTEGER NOT NULL CHECK(destination_bytes_limit BETWEEN 0 AND 68719476736),
    network_bytes_limit INTEGER NOT NULL CHECK(network_bytes_limit BETWEEN 0 AND 137438953472),
    runtime_limit_ms INTEGER NOT NULL CHECK(runtime_limit_ms BETWEEN 1 AND 172800000),
    deadline_ms INTEGER NOT NULL,
    selected_executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    selected_executor_generation INTEGER NOT NULL CHECK(selected_executor_generation>0),
    side_spec_json TEXT NOT NULL CHECK(json_valid(side_spec_json) AND length(CAST(side_spec_json AS BLOB))<=65536),
    side_spec_sha256_hex TEXT NOT NULL CHECK(length(side_spec_sha256_hex)=64 AND side_spec_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    proposed_reservation_id TEXT DEFAULT NULL CHECK(proposed_reservation_id IS NULL OR length(proposed_reservation_id) BETWEEN 1 AND 128),
    predecessor_reservation_id TEXT DEFAULT NULL REFERENCES v2_shadow_generations(reservation_id),
    predecessor_checkpoint_sha256 TEXT DEFAULT NULL CHECK(predecessor_checkpoint_sha256 IS NULL OR (length(predecessor_checkpoint_sha256)=64 AND predecessor_checkpoint_sha256 NOT GLOB '*[^0-9a-f]*')),
    FOREIGN KEY(archive_id,reservation_id,generation_seq) REFERENCES v2_shadow_generations(archive_id,reservation_id,generation_seq),
    FOREIGN KEY(reservation_id,ordinal,attempt_set_revision) REFERENCES v2_shadow_attempt_sets(reservation_id,ordinal,revision),
    CHECK((ordinal IS NULL)=(attempt_set_revision IS NULL)),
    CHECK(kind NOT IN ('stage','repair_stage') OR ordinal IS NOT NULL),
    CHECK(reservation_id IS NOT NULL OR (kind IN ('prepare','sign','repair_prepare') AND ordinal IS NULL)),
    CHECK((reservation_id IS NULL)=(proposed_reservation_id IS NOT NULL)),
    CHECK((reservation_id IS NULL)=(predecessor_checkpoint_sha256 IS NOT NULL)),
    CHECK(reservation_id IS NULL OR predecessor_reservation_id IS NULL),
    CHECK(reservation_id IS NOT NULL OR ((generation_seq=1 AND predecessor_reservation_id IS NULL AND predecessor_checkpoint_sha256=printf('%064d',0))
       OR (generation_seq>1 AND predecessor_reservation_id IS NOT NULL)))
) STRICT, WITHOUT ROWID;
CREATE INDEX v2_shadow_task_selected ON v2_shadow_task_specs(selected_executor_id,selected_executor_generation,deadline_ms,task_id);
CREATE INDEX v2_shadow_task_reservation ON v2_shadow_task_specs(reservation_id,ordinal,attempt_set_revision);
CREATE INDEX v2_shadow_task_proposed_reservation ON v2_shadow_task_specs(proposed_reservation_id) WHERE proposed_reservation_id IS NOT NULL;

CREATE VIEW v2_shadow_live_work_specs AS
SELECT s.* FROM v2_shadow_task_specs s
LEFT JOIN v2_shadow_generations g USING(reservation_id)
JOIN v2_shadow_enrollments e ON e.enrollment_id=s.enrollment_id
JOIN v2_shadow_heads h ON h.archive_id=e.archive_id
JOIN v2_shadow_current_policies p ON p.enrollment_id=s.enrollment_id
JOIN v2_shadow_capabilities c ON c.enrollment_id=p.enrollment_id AND c.activation_seq=p.activation_seq
JOIN v2_shadow_integrity_holds ih ON ih.enrollment_id=s.enrollment_id
WHERE ((s.kind IN ('prepare','sign') AND (
    (s.reservation_id IS NOT NULL AND EXISTS(SELECT 1 FROM v2_shadow_live_reservations r WHERE r.reservation_id=s.reservation_id))
    OR (s.reservation_id IS NULL AND s.archive_id=e.archive_id AND s.generation_seq=h.generation_seq+1
      AND s.predecessor_reservation_id IS h.reservation_id AND s.predecessor_checkpoint_sha256=h.checkpoint_sha256
      AND p.state='active' AND c.admission_enabled=1 AND ih.open_incidents=0 AND ih.drill_hold=0
      AND EXISTS(SELECT 1 FROM v2_shadow_baseline_seals bs WHERE bs.enrollment_id=s.enrollment_id)
      AND NOT EXISTS(SELECT 1 FROM v2_shadow_generations r WHERE r.archive_id=s.archive_id AND r.state='reserved')
      AND NOT EXISTS(SELECT 1 FROM v2_shadow_generations r WHERE r.reservation_id=s.proposed_reservation_id))))
 OR (s.kind='stage' AND s.reservation_id IS NOT NULL AND EXISTS(SELECT 1 FROM v2_shadow_live_attempt_slots a WHERE a.reservation_id=s.reservation_id AND a.ordinal=s.ordinal AND a.revision=s.attempt_set_revision)
      AND s.attempt_set_revision=1 AND g.kind='ordinary')
 OR (s.kind='repair_stage' AND s.reservation_id IS NOT NULL AND c.wave=2 AND c.repair_enabled=1 AND EXISTS(SELECT 1 FROM v2_shadow_live_attempt_slots a WHERE a.reservation_id=s.reservation_id AND a.ordinal=s.ordinal AND a.revision=s.attempt_set_revision)
     AND (s.attempt_set_revision>1 OR g.kind='successor_repair'))
 OR (s.kind='repair_prepare' AND c.wave=2 AND c.repair_enabled=1 AND (
    (s.reservation_id IS NOT NULL AND g.state='reserved'
      AND NOT EXISTS(SELECT 1 FROM v2_shadow_abandonment_intents a WHERE a.reservation_id=s.reservation_id))
    OR (s.reservation_id IS NULL AND p.state IN ('active','paused') AND s.archive_id=e.archive_id
      AND s.generation_seq=h.generation_seq+1 AND s.predecessor_reservation_id IS h.reservation_id
      AND s.predecessor_checkpoint_sha256=h.checkpoint_sha256
      AND NOT EXISTS(SELECT 1 FROM v2_shadow_generations r WHERE r.archive_id=s.archive_id AND r.state='reserved')
      AND NOT EXISTS(SELECT 1 FROM v2_shadow_generations r WHERE r.reservation_id=s.proposed_reservation_id))))
 OR (s.kind IN ('marker','anchor','drill','scrub') AND s.reservation_id IS NOT NULL AND g.state='committed'))
 AND s.deadline_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER);

CREATE TRIGGER v2_shadow_task_spec_guard BEFORE INSERT ON v2_shadow_task_specs
WHEN NOT EXISTS(SELECT 1 FROM tasks t JOIN v2_shadow_enrollments e ON e.dataset_id=t.dataset
 JOIN executors x ON x.executor_id=NEW.selected_executor_id
 WHERE t.task_id=NEW.task_id AND e.enrollment_id=NEW.enrollment_id AND e.archive_id=NEW.archive_id
  AND t.task_kind='v2.shadow.'||replace(NEW.kind,'_','-')
  AND t.task_schema=1 AND t.state='pending' AND t.selected_executor_id=NEW.selected_executor_id
  AND t.selected_executor_generation=NEW.selected_executor_generation AND x.generation=NEW.selected_executor_generation
  AND t.member_set_root_hex=NEW.member_root_sha256_hex AND t.member_count=NEW.member_count
  AND t.source_bytes=NEW.source_bytes AND t.destination_bytes_limit=NEW.destination_bytes_limit
  AND t.network_bytes_limit=NEW.network_bytes_limit AND t.runtime_limit_ms=NEW.runtime_limit_ms AND t.deadline_ms=NEW.deadline_ms
  AND NEW.deadline_ms-t.created_at_ms<=172800000
  AND ((NEW.reservation_id IS NOT NULL AND EXISTS(SELECT 1 FROM v2_shadow_generations g
        WHERE g.reservation_id=NEW.reservation_id AND g.enrollment_id=e.enrollment_id
          AND g.archive_id=NEW.archive_id AND g.generation_seq=NEW.generation_seq
          AND (NEW.ordinal IS NULL OR EXISTS(SELECT 1 FROM v2_shadow_attempt_sets a WHERE a.reservation_id=g.reservation_id
                AND a.ordinal=NEW.ordinal AND a.revision=NEW.attempt_set_revision AND a.plan_binding_digest_hex=NEW.plan_binding_digest_hex))))
    OR (NEW.reservation_id IS NULL AND EXISTS(SELECT 1 FROM v2_shadow_heads h
        JOIN v2_shadow_current_policies p ON p.enrollment_id=e.enrollment_id
        JOIN v2_shadow_capabilities c ON c.enrollment_id=p.enrollment_id AND c.activation_seq=p.activation_seq
        JOIN v2_shadow_integrity_holds ih ON ih.enrollment_id=e.enrollment_id
        WHERE h.archive_id=e.archive_id AND NEW.generation_seq=h.generation_seq+1
          AND NEW.predecessor_reservation_id IS h.reservation_id AND NEW.predecessor_checkpoint_sha256=h.checkpoint_sha256
          AND NOT EXISTS(SELECT 1 FROM v2_shadow_generations g WHERE g.archive_id=e.archive_id AND g.state='reserved')
          AND NOT EXISTS(SELECT 1 FROM v2_shadow_generations g WHERE g.reservation_id=NEW.proposed_reservation_id)
          AND ((NEW.kind IN ('prepare','sign') AND p.state='active' AND c.admission_enabled=1
                AND ih.open_incidents=0 AND ih.drill_hold=0
                AND EXISTS(SELECT 1 FROM v2_shadow_baseline_seals bs WHERE bs.enrollment_id=e.enrollment_id))
            OR (NEW.kind='repair_prepare' AND c.wave=2 AND c.repair_enabled=1 AND p.state IN ('active','paused')))))))
 OR EXISTS(SELECT 1 FROM task_specs WHERE task_id=NEW.task_id)
BEGIN SELECT RAISE(ABORT,'shadow side spec requires exact finite Control-selected task without legacy spec'); END;

CREATE TRIGGER v2_shadow_no_legacy_task_spec BEFORE INSERT ON task_specs
WHEN EXISTS(SELECT 1 FROM tasks t WHERE t.task_id=NEW.task_id AND t.task_kind GLOB 'v2.shadow.*')
BEGIN SELECT RAISE(ABORT,'shadow task requires typed shadow side spec'); END;

-- This is an additional D1 fence, not the claim API. P2-08 must keep the
-- legacy claim filters closed and bind the signed selected-work lane.
CREATE TRIGGER v2_shadow_task_lease_guard BEFORE UPDATE ON tasks
WHEN OLD.task_kind GLOB 'v2.shadow.*' AND NEW.state IN ('leased','running','output_uploaded','verified','committed')
 AND NOT EXISTS(SELECT 1 FROM v2_shadow_live_work_specs s WHERE s.task_id=OLD.task_id
   AND s.selected_executor_id=NEW.selected_executor_id AND s.selected_executor_generation=NEW.selected_executor_generation
   AND (NEW.lease_expires_at_ms IS NULL OR NEW.lease_expires_at_ms<=s.deadline_ms))
BEGIN SELECT RAISE(ABORT,'shadow task transition requires exact live selected-work side spec'); END;

CREATE TABLE v2_shadow_task_lease_bindings (
    task_id TEXT NOT NULL REFERENCES v2_shadow_task_specs(task_id),
    attempt INTEGER NOT NULL CHECK(attempt>0),
    reservation_id TEXT REFERENCES v2_shadow_generations(reservation_id),
    attempt_set_revision INTEGER,
    side_spec_sha256_hex TEXT NOT NULL,
    lease_token_hash_hex TEXT NOT NULL,
    leased_at_ms INTEGER NOT NULL,
    proposed_reservation_id TEXT DEFAULT NULL CHECK(proposed_reservation_id IS NULL OR length(proposed_reservation_id) BETWEEN 1 AND 128),
    PRIMARY KEY(task_id,attempt),
    FOREIGN KEY(task_id,attempt) REFERENCES task_attempts(task_id,attempt),
    CHECK((reservation_id IS NULL)=(proposed_reservation_id IS NOT NULL))
) STRICT, WITHOUT ROWID;
CREATE TRIGGER v2_shadow_lease_binding_guard BEFORE INSERT ON v2_shadow_task_lease_bindings
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_live_work_specs s JOIN task_attempts a USING(task_id)
 WHERE s.task_id=NEW.task_id AND a.attempt=NEW.attempt AND s.reservation_id IS NEW.reservation_id
  AND s.proposed_reservation_id IS NEW.proposed_reservation_id
  AND s.attempt_set_revision IS NEW.attempt_set_revision AND s.side_spec_sha256_hex=NEW.side_spec_sha256_hex
  AND a.executor_id=s.selected_executor_id AND a.executor_generation=s.selected_executor_generation
  AND a.lease_token_hash_hex=NEW.lease_token_hash_hex AND a.leased_at_ms=NEW.leased_at_ms AND a.lease_expires_at_ms<=s.deadline_ms)
BEGIN SELECT RAISE(ABORT,'shadow lease binding requires live exact reservation and selected executor attempt'); END;

CREATE TABLE v2_shadow_work_results (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL,
    result_digest_hex TEXT NOT NULL CHECK(length(result_digest_hex)=64 AND result_digest_hex NOT GLOB '*[^0-9a-f]*'),
    disposition TEXT NOT NULL CHECK(disposition IN ('accepted','reconciliation_only')),
    recorded_at_ms INTEGER NOT NULL,
    PRIMARY KEY(task_id,attempt),
    FOREIGN KEY(task_id,attempt) REFERENCES v2_shadow_task_lease_bindings(task_id,attempt)
) STRICT, WITHOUT ROWID;
CREATE TRIGGER v2_shadow_work_result_guard BEFORE INSERT ON v2_shadow_work_results
WHEN NEW.disposition='accepted' AND NOT EXISTS(SELECT 1 FROM v2_shadow_live_work_specs s JOIN v2_shadow_task_lease_bindings b USING(task_id)
 JOIN task_attempts a ON a.task_id=b.task_id AND a.attempt=b.attempt
 WHERE b.task_id=NEW.task_id AND b.attempt=NEW.attempt AND b.side_spec_sha256_hex=s.side_spec_sha256_hex
 AND a.lease_token_hash_hex=b.lease_token_hash_hex AND NEW.recorded_at_ms<=a.lease_expires_at_ms
 AND CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)<=a.lease_expires_at_ms)
BEGIN SELECT RAISE(ABORT,'late shadow result can only be reconciliation evidence'); END;
CREATE TRIGGER v2_shadow_generic_result_guard BEFORE INSERT ON task_attempt_results
WHEN EXISTS(SELECT 1 FROM v2_shadow_task_specs s WHERE s.task_id=NEW.task_id)
 AND NOT EXISTS(SELECT 1 FROM v2_shadow_work_results r WHERE r.task_id=NEW.task_id AND r.attempt=NEW.attempt
   AND r.result_digest_hex=NEW.receipt_digest_hex AND r.disposition='accepted')
BEGIN SELECT RAISE(ABORT,'shadow generic result requires exact typed lease-bound acceptance'); END;

CREATE TRIGGER v2_shadow_abandonment_task_drain BEFORE INSERT ON v2_shadow_abandonment_reconciliations
WHEN EXISTS(SELECT 1 FROM v2_shadow_task_specs s JOIN tasks t USING(task_id)
 WHERE s.reservation_id=NEW.reservation_id AND t.state NOT IN ('committed','failed','cancelled'))
 OR EXISTS(SELECT 1 FROM v2_shadow_task_specs s JOIN task_attempts a USING(task_id)
 WHERE s.reservation_id=NEW.reservation_id AND a.finished_at_ms IS NULL)
BEGIN SELECT RAISE(ABORT,'shadow abandonment requires leased work drained and exact task reconciliation'); END;

-- Durable intent before external side effects; retries are separate
-- append-only attempt/disposition records, never overwritten requests.
CREATE TABLE v2_shadow_dispatch_outbox (
    enrollment_id TEXT NOT NULL REFERENCES v2_shadow_enrollments(enrollment_id),
    operation_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('activate','intake','reserve','prepare','sign','grant','stage','seal','sink_copy','commit','abandon','marker','anchor','drill','scrub','retire','reconcile','repair','observe','tune')),
    request_sha256_hex TEXT NOT NULL CHECK(length(request_sha256_hex)=64 AND request_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    reservation_id TEXT REFERENCES v2_shadow_generations(reservation_id),
    ordinal TEXT,
    attempt_set_revision INTEGER,
    intent_json TEXT NOT NULL CHECK(json_valid(intent_json) AND length(CAST(intent_json AS BLOB))<=65536),
    created_at_ms INTEGER NOT NULL,
    deadline_ms INTEGER NOT NULL CHECK(deadline_ms>created_at_ms AND deadline_ms-created_at_ms<=172800000),
    PRIMARY KEY(enrollment_id,operation_id),
    CHECK((ordinal IS NULL)=(attempt_set_revision IS NULL))
) STRICT, WITHOUT ROWID;

CREATE TABLE v2_shadow_dispatch_attempts (
    enrollment_id TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    dispatch_seq INTEGER NOT NULL CHECK(dispatch_seq>0),
    request_sha256_hex TEXT NOT NULL,
    started_at_ms INTEGER NOT NULL,
    deadline_ms INTEGER NOT NULL CHECK(deadline_ms>started_at_ms),
    PRIMARY KEY(enrollment_id,operation_id,dispatch_seq),
    FOREIGN KEY(enrollment_id,operation_id) REFERENCES v2_shadow_dispatch_outbox(enrollment_id,operation_id)
) STRICT, WITHOUT ROWID;
CREATE TABLE v2_shadow_dispatch_results (
    enrollment_id TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    dispatch_seq INTEGER NOT NULL,
    outcome TEXT NOT NULL CHECK(outcome IN ('applied','rejected','reconciled_not_applied','unknown')),
    response_sha256_hex TEXT NOT NULL CHECK(length(response_sha256_hex)=64 AND response_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    recorded_at_ms INTEGER NOT NULL,
    PRIMARY KEY(enrollment_id,operation_id,dispatch_seq),
    FOREIGN KEY(enrollment_id,operation_id,dispatch_seq) REFERENCES v2_shadow_dispatch_attempts(enrollment_id,operation_id,dispatch_seq)
) STRICT, WITHOUT ROWID;
CREATE TABLE v2_shadow_dispatch_reconciliations (
    enrollment_id TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    dispatch_seq INTEGER NOT NULL,
    outcome TEXT NOT NULL CHECK(outcome IN ('applied','rejected','reconciled_not_applied')),
    evidence_sha256_hex TEXT NOT NULL CHECK(length(evidence_sha256_hex)=64 AND evidence_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    reconciled_at_ms INTEGER NOT NULL,
    PRIMARY KEY(enrollment_id,operation_id,dispatch_seq),
    FOREIGN KEY(enrollment_id,operation_id,dispatch_seq) REFERENCES v2_shadow_dispatch_results(enrollment_id,operation_id,dispatch_seq)
) STRICT, WITHOUT ROWID;
CREATE INDEX v2_shadow_dispatch_due ON v2_shadow_dispatch_outbox(deadline_ms,enrollment_id,operation_id);
CREATE TRIGGER v2_shadow_dispatch_attempt_guard BEFORE INSERT ON v2_shadow_dispatch_attempts
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_dispatch_outbox o WHERE o.enrollment_id=NEW.enrollment_id AND o.operation_id=NEW.operation_id
 AND o.request_sha256_hex=NEW.request_sha256_hex AND NEW.started_at_ms>=o.created_at_ms AND NEW.deadline_ms<=o.deadline_ms)
 OR NEW.dispatch_seq!=1+COALESCE((SELECT dispatch_seq FROM v2_shadow_dispatch_attempts a WHERE a.enrollment_id=NEW.enrollment_id AND a.operation_id=NEW.operation_id ORDER BY dispatch_seq DESC LIMIT 1),0)
 OR (NEW.dispatch_seq>1 AND NOT EXISTS(SELECT 1 FROM v2_shadow_dispatch_results r
   WHERE r.enrollment_id=NEW.enrollment_id AND r.operation_id=NEW.operation_id AND r.dispatch_seq=NEW.dispatch_seq-1
   AND (r.outcome='reconciled_not_applied' OR (r.outcome='unknown' AND EXISTS(
      SELECT 1 FROM v2_shadow_dispatch_reconciliations x WHERE x.enrollment_id=r.enrollment_id AND x.operation_id=r.operation_id AND x.dispatch_seq=r.dispatch_seq AND x.outcome='reconciled_not_applied')))))
BEGIN SELECT RAISE(ABORT,'shadow dispatch retry requires exact immutable intent and prior reconciled nonapplication'); END;
CREATE TRIGGER v2_shadow_dispatch_result_guard BEFORE INSERT ON v2_shadow_dispatch_results
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_dispatch_attempts a WHERE a.enrollment_id=NEW.enrollment_id
 AND a.operation_id=NEW.operation_id AND a.dispatch_seq=NEW.dispatch_seq AND NEW.recorded_at_ms>=a.started_at_ms)
BEGIN SELECT RAISE(ABORT,'shadow dispatch result requires exact started attempt'); END;
CREATE TRIGGER v2_shadow_dispatch_reconcile_guard BEFORE INSERT ON v2_shadow_dispatch_reconciliations
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_dispatch_results r WHERE r.enrollment_id=NEW.enrollment_id AND r.operation_id=NEW.operation_id
 AND r.dispatch_seq=NEW.dispatch_seq AND r.outcome='unknown' AND NEW.reconciled_at_ms>=r.recorded_at_ms)
BEGIN SELECT RAISE(ABORT,'shadow dispatch reconciliation requires prior unknown response'); END;

CREATE TABLE v2_shadow_due_cursors (
    enrollment_id TEXT NOT NULL REFERENCES v2_shadow_enrollments(enrollment_id),
    lane TEXT NOT NULL CHECK(lane IN ('intake','mandatory_reconcile','retire','scrub','drill','repair','ordinary','observe','tune')),
    revision INTEGER NOT NULL CHECK(revision>=0),
    scan_cycle INTEGER NOT NULL CHECK(scan_cycle>=0),
    keyset_cursor TEXT,
    next_due_at_ms INTEGER NOT NULL,
    last_selected_at_ms INTEGER,
    PRIMARY KEY(enrollment_id,lane)
) STRICT, WITHOUT ROWID;
CREATE INDEX v2_shadow_due_fair ON v2_shadow_due_cursors(lane,next_due_at_ms,last_selected_at_ms,enrollment_id);
CREATE TRIGGER v2_shadow_due_cursor_cas BEFORE UPDATE ON v2_shadow_due_cursors
WHEN NEW.enrollment_id!=OLD.enrollment_id OR NEW.lane!=OLD.lane OR NEW.revision!=OLD.revision+1
 OR NEW.scan_cycle NOT IN (OLD.scan_cycle,OLD.scan_cycle+1)
 OR (NEW.scan_cycle=OLD.scan_cycle AND OLD.keyset_cursor IS NOT NULL AND (NEW.keyset_cursor IS NULL OR NEW.keyset_cursor<OLD.keyset_cursor))
 OR (NEW.scan_cycle>OLD.scan_cycle AND NEW.keyset_cursor IS NOT NULL)
 OR (OLD.last_selected_at_ms IS NOT NULL AND (NEW.last_selected_at_ms IS NULL OR NEW.last_selected_at_ms<OLD.last_selected_at_ms))
BEGIN SELECT RAISE(ABORT,'shadow due cursor requires monotonic revision and bounded rotating scan cycle'); END;

-- Attributable B4/B5 observation lanes. Stage, seal, marker, repeated
-- receipts and repaired successors cannot increase useful committed bytes.
CREATE VIEW v2_shadow_useful_final_copy_bytes AS
SELECT g.enrollment_id,g.reservation_id,g.generation_seq,e.ordinal,e.encoded_bytes,g.terminal_at_ms AS committed_at_ms,g.activation_seq
FROM v2_shadow_generations g JOIN v2_shadow_sink_evidence e USING(reservation_id)
WHERE g.kind='ordinary' AND g.state='committed'
 AND e.revision=(SELECT min(revision) FROM v2_shadow_sink_evidence x WHERE x.reservation_id=e.reservation_id AND x.ordinal=e.ordinal);
CREATE TABLE v2_shadow_meter_observations (
    observation_id TEXT PRIMARY KEY NOT NULL,
    enrollment_id TEXT NOT NULL REFERENCES v2_shadow_enrollments(enrollment_id),
    activation_seq INTEGER NOT NULL,
    sample_sha256_hex TEXT NOT NULL CHECK(length(sample_sha256_hex)=64 AND sample_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    release_digest_hex TEXT NOT NULL,
    policy_content_digest_hex TEXT NOT NULL,
    profile_digest_hex TEXT NOT NULL,
    baseline_sha256_hex TEXT NOT NULL,
    window_start_ms INTEGER NOT NULL,
    window_end_ms INTEGER NOT NULL CHECK(window_end_ms>window_start_ms AND window_end_ms-window_start_ms<=2592000000),
    meters_json TEXT NOT NULL CHECK(json_valid(meters_json) AND json_type(meters_json)='object'),
    availability_json TEXT NOT NULL CHECK(json_valid(availability_json) AND json_type(availability_json)='object'),
    complete INTEGER NOT NULL CHECK(complete IN (0,1)),
    cost_nano_usd INTEGER CHECK(cost_nano_usd IS NULL OR cost_nano_usd BETWEEN 0 AND 9007199254740991),
    observed_at_ms INTEGER NOT NULL CHECK(observed_at_ms>=window_end_ms),
    expires_at_ms INTEGER NOT NULL CHECK(expires_at_ms>observed_at_ms AND expires_at_ms-observed_at_ms<=7776000000),
    UNIQUE(enrollment_id,sample_sha256_hex),
    FOREIGN KEY(enrollment_id,activation_seq) REFERENCES v2_shadow_policy_activations(enrollment_id,activation_seq)
) STRICT, WITHOUT ROWID;
CREATE INDEX v2_shadow_meter_window ON v2_shadow_meter_observations(enrollment_id,window_start_ms,window_end_ms);
CREATE INDEX v2_shadow_meter_expiry ON v2_shadow_meter_observations(expires_at_ms,observation_id);
CREATE TRIGGER v2_shadow_meter_scope_guard BEFORE INSERT ON v2_shadow_meter_observations
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_policy_activations a JOIN v2_shadow_campaign_enrollments e USING(enrollment_id) JOIN v2_shadow_campaigns c USING(campaign_id)
 WHERE a.enrollment_id=NEW.enrollment_id AND a.activation_seq=NEW.activation_seq AND a.policy_content_digest_hex=NEW.policy_content_digest_hex
  AND c.baseline_sha256_hex=NEW.baseline_sha256_hex)
 OR (NEW.complete=1 AND (NEW.cost_nano_usd IS NULL OR (SELECT COUNT(*) FROM json_each(NEW.meters_json))!=17 OR (SELECT COUNT(DISTINCT key) FROM json_each(NEW.meters_json))!=17
   OR EXISTS(SELECT 1 FROM json_each(NEW.meters_json) m WHERE m.type!='integer' OR m.value<0
        OR m.key NOT IN ('r2_class_a_ops','r2_class_b_ops','r2_standard_daily_peak_byte_days','worker_cpu_ms','worker_requests','do_requests','do_duration_gb_ms',
          'd1_rows_read','d1_rows_written','d1_storage_byte_months','do_rows_read','do_rows_written','do_storage_byte_months','log_ingested_bytes','log_retained_byte_days','queue_ops','r2_egress_bytes')
        OR json_extract(NEW.availability_json,'$.'||m.key) IS NOT 'known')))
BEGIN SELECT RAISE(ABORT,'shadow observation requires exact scope and complete attributable meter availability'); END;
CREATE TRIGGER v2_shadow_meter_expired_delete BEFORE DELETE ON v2_shadow_meter_observations
WHEN OLD.expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
BEGIN SELECT RAISE(ABORT,'shadow meter sample must be retained through bounded observation horizon'); END;

CREATE TABLE v2_shadow_cost_rollups (
    rollup_id TEXT PRIMARY KEY NOT NULL,
    observation_id TEXT NOT NULL REFERENCES v2_shadow_meter_observations(observation_id),
    enrollment_id TEXT NOT NULL REFERENCES v2_shadow_enrollments(enrollment_id),
    period TEXT NOT NULL CHECK(period IN ('daily','weekly','monthly')),
    window_start_ms INTEGER NOT NULL,
    window_end_ms INTEGER NOT NULL CHECK(window_end_ms>window_start_ms),
    useful_verified_encoded_bytes INTEGER NOT NULL CHECK(useful_verified_encoded_bytes BETWEEN 0 AND 9007199254740991),
    stage_bytes INTEGER NOT NULL CHECK(stage_bytes>=0),
    marker_bytes INTEGER NOT NULL CHECK(marker_bytes>=0),
    repair_bytes INTEGER NOT NULL CHECK(repair_bytes>=0),
    abandoned_retry_bytes INTEGER NOT NULL CHECK(abandoned_retry_bytes>=0),
    cost_nano_usd INTEGER CHECK(cost_nano_usd IS NULL OR cost_nano_usd>=0),
    complete INTEGER NOT NULL CHECK(complete IN (0,1)),
    rollup_sha256_hex TEXT NOT NULL UNIQUE CHECK(length(rollup_sha256_hex)=64 AND rollup_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    evaluated_at_ms INTEGER NOT NULL,
    expires_at_ms INTEGER NOT NULL CHECK(expires_at_ms>evaluated_at_ms AND expires_at_ms-evaluated_at_ms<=7776000000),
    UNIQUE(enrollment_id,period,window_start_ms,window_end_ms,observation_id)
) STRICT, WITHOUT ROWID;
CREATE INDEX v2_shadow_rollups_due ON v2_shadow_cost_rollups(enrollment_id,period,window_end_ms DESC);
CREATE INDEX v2_shadow_rollups_expiry ON v2_shadow_cost_rollups(expires_at_ms,rollup_id);
CREATE TRIGGER v2_shadow_rollup_guard BEFORE INSERT ON v2_shadow_cost_rollups
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_meter_observations o WHERE o.observation_id=NEW.observation_id
 AND o.enrollment_id=NEW.enrollment_id AND o.window_start_ms=NEW.window_start_ms AND o.window_end_ms=NEW.window_end_ms
 AND NEW.complete<=o.complete AND NEW.cost_nano_usd IS o.cost_nano_usd AND NEW.evaluated_at_ms>=o.observed_at_ms AND NEW.expires_at_ms<=o.expires_at_ms)
 OR NEW.useful_verified_encoded_bytes!=COALESCE((SELECT SUM(e.encoded_bytes) FROM v2_shadow_useful_final_copy_bytes e
   JOIN v2_shadow_meter_observations o ON o.observation_id=NEW.observation_id AND o.activation_seq=e.activation_seq
   WHERE e.enrollment_id=NEW.enrollment_id AND e.committed_at_ms>=NEW.window_start_ms AND e.committed_at_ms<NEW.window_end_ms),0)
BEGIN SELECT RAISE(ABORT,'shadow rollup denominator must be exact deduplicated committed final copies, not caller override'); END;
CREATE TRIGGER v2_shadow_rollup_expired_delete BEFORE DELETE ON v2_shadow_cost_rollups
WHEN OLD.expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
BEGIN SELECT RAISE(ABORT,'shadow rollup must be retained through bounded observation horizon'); END;

-- Tuning is separately default-frozen, scoped to a specific approved
-- shadow activation/envelope (or an exclusively dedicated sink).
CREATE VIEW v2_shadow_dedicated_sinks AS
SELECT a.sink_id,a.enrollment_id,a.activation_seq FROM v2_shadow_policy_activations a
JOIN v2_shadow_current_policies c USING(enrollment_id,activation_seq)
JOIN v2_shadow_enrollments e USING(enrollment_id)
JOIN v2_archive_sink_inventory s ON s.sink_id=a.sink_id
WHERE json_extract(s.tags_json,'$.cf_lookup_verify_datasets')=e.dataset_id
 AND NOT EXISTS(SELECT 1 FROM v2_shadow_policy_activations x WHERE x.sink_id=a.sink_id AND x.enrollment_id!=a.enrollment_id)
 AND NOT EXISTS(SELECT 1 FROM tier1_tuning_scopes t WHERE t.scope_kind='sink' AND t.scope_id=a.sink_id)
 AND NOT EXISTS(SELECT 1 FROM dataset_active_policies p JOIN policy_and_topology_revisions r ON r.content_digest_hex=p.active_policy_content_digest_hex
   JOIN json_each(r.payload_json,'$.approved_sink_principals') principal WHERE json_extract(principal.value,'$.sink_id')=a.sink_id);

CREATE TABLE v2_shadow_tuning_freeze (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    freeze_epoch INTEGER NOT NULL CHECK(freeze_epoch>=0),
    frozen INTEGER NOT NULL CHECK(frozen IN (0,1)),
    updated_at_ms INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
INSERT INTO v2_shadow_tuning_freeze VALUES(1,0,1,0);
CREATE TABLE v2_shadow_tuning_freeze_events (
    freeze_epoch INTEGER PRIMARY KEY CHECK(freeze_epoch>0),
    expected_epoch INTEGER NOT NULL CHECK(expected_epoch=freeze_epoch-1),
    frozen INTEGER NOT NULL CHECK(frozen IN (0,1)),
    actor TEXT NOT NULL,
    audit_reason TEXT NOT NULL CHECK(length(trim(audit_reason)) BETWEEN 8 AND 512),
    created_at_ms INTEGER NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TRIGGER v2_shadow_tuning_freeze_event_guard BEFORE INSERT ON v2_shadow_tuning_freeze_events
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_tuning_freeze f WHERE f.freeze_epoch=NEW.expected_epoch AND NEW.created_at_ms>=f.updated_at_ms)
BEGIN SELECT RAISE(ABORT,'shadow tuning freeze requires exact live epoch'); END;
CREATE TRIGGER v2_shadow_tuning_freeze_apply AFTER INSERT ON v2_shadow_tuning_freeze_events
BEGIN UPDATE v2_shadow_tuning_freeze SET freeze_epoch=NEW.freeze_epoch,frozen=NEW.frozen,updated_at_ms=NEW.created_at_ms WHERE singleton=1; END;
CREATE TRIGGER v2_shadow_tuning_freeze_cas BEFORE UPDATE ON v2_shadow_tuning_freeze
WHEN NEW.singleton!=OLD.singleton OR NEW.freeze_epoch!=OLD.freeze_epoch+1 OR NOT EXISTS(SELECT 1 FROM v2_shadow_tuning_freeze_events e
 WHERE e.freeze_epoch=NEW.freeze_epoch AND e.expected_epoch=OLD.freeze_epoch AND e.frozen=NEW.frozen AND e.created_at_ms=NEW.updated_at_ms)
BEGIN SELECT RAISE(ABORT,'shadow freeze mutation needs matching audit event'); END;

CREATE TABLE v2_shadow_tuning_scopes (
    scope_kind TEXT NOT NULL CHECK(scope_kind IN ('shadow_dataset','dedicated_sink')),
    scope_id TEXT NOT NULL,
    enrollment_id TEXT NOT NULL,
    activation_seq INTEGER NOT NULL,
    allowed_envelope_digest_hex TEXT NOT NULL,
    config_revision INTEGER NOT NULL CHECK(config_revision>=0),
    active_tunables_json TEXT NOT NULL CHECK(json_valid(active_tunables_json) AND length(CAST(active_tunables_json AS BLOB))<=16384),
    active_digest_hex TEXT NOT NULL,
    lkg_revision INTEGER NOT NULL CHECK(lkg_revision BETWEEN 0 AND config_revision),
    lkg_tunables_json TEXT NOT NULL CHECK(json_valid(lkg_tunables_json) AND length(CAST(lkg_tunables_json AS BLOB))<=16384),
    lkg_digest_hex TEXT NOT NULL,
    baseline_digest_hex TEXT NOT NULL,
    observation_started_at_ms INTEGER NOT NULL,
    last_applied_at_ms INTEGER NOT NULL,
    last_event_id TEXT,
    PRIMARY KEY(scope_kind,scope_id),
    FOREIGN KEY(enrollment_id,activation_seq) REFERENCES v2_shadow_policy_activations(enrollment_id,activation_seq)
) STRICT, WITHOUT ROWID;
CREATE TABLE v2_shadow_tuning_audit_events (
    event_id TEXT PRIMARY KEY NOT NULL,
    operation_id TEXT NOT NULL UNIQUE,
    request_sha256_hex TEXT NOT NULL CHECK(length(request_sha256_hex)=64 AND request_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    scope_kind TEXT NOT NULL,
    scope_id TEXT NOT NULL,
    enrollment_id TEXT NOT NULL,
    activation_seq INTEGER NOT NULL,
    allowed_envelope_digest_hex TEXT NOT NULL,
    expected_config_revision INTEGER NOT NULL,
    expected_freeze_epoch INTEGER NOT NULL,
    action TEXT NOT NULL CHECK(action IN ('apply','promote','rollback')),
    new_tunables_json TEXT NOT NULL CHECK(json_valid(new_tunables_json) AND length(CAST(new_tunables_json AS BLOB))<=16384),
    new_active_digest_hex TEXT NOT NULL,
    new_lkg_revision INTEGER NOT NULL,
    new_lkg_tunables_json TEXT NOT NULL CHECK(json_valid(new_lkg_tunables_json) AND length(CAST(new_lkg_tunables_json AS BLOB))<=16384),
    new_lkg_digest_hex TEXT NOT NULL,
    rollup_id TEXT,
    rollup_sha256_hex TEXT,
    actor TEXT NOT NULL,
    audit_reason TEXT NOT NULL CHECK(length(trim(audit_reason)) BETWEEN 8 AND 512),
    created_at_ms INTEGER NOT NULL,
    FOREIGN KEY(scope_kind,scope_id) REFERENCES v2_shadow_tuning_scopes(scope_kind,scope_id),
    CHECK((action='rollback') OR (rollup_id IS NOT NULL AND rollup_sha256_hex IS NOT NULL))
) STRICT, WITHOUT ROWID;

CREATE VIEW v2_shadow_live_tuning_scopes AS
SELECT t.* FROM v2_shadow_tuning_scopes t
JOIN v2_shadow_current_policies p USING(enrollment_id,activation_seq)
JOIN v2_shadow_policy_activations a USING(enrollment_id,activation_seq)
JOIN v2_shadow_enrollments e USING(enrollment_id)
JOIN v2_shadow_capabilities c USING(enrollment_id,activation_seq)
WHERE p.state='active' AND c.wave=2 AND c.tuning_enabled=1 AND a.allowed_envelope_digest_hex=t.allowed_envelope_digest_hex
 AND ((t.scope_kind='shadow_dataset' AND t.scope_id=e.dataset_id) OR
      (t.scope_kind='dedicated_sink' AND EXISTS(SELECT 1 FROM v2_shadow_dedicated_sinks s WHERE s.sink_id=t.scope_id AND s.enrollment_id=t.enrollment_id AND s.activation_seq=t.activation_seq)));

CREATE TRIGGER v2_shadow_tuning_scope_birth BEFORE INSERT ON v2_shadow_tuning_scopes
WHEN NEW.config_revision!=0 OR NEW.lkg_revision!=0 OR NEW.last_event_id IS NOT NULL OR NEW.lkg_digest_hex!=NEW.active_digest_hex OR NEW.lkg_tunables_json!=NEW.active_tunables_json
 OR NOT EXISTS(SELECT 1 FROM v2_shadow_current_policies p JOIN v2_shadow_policy_activations a USING(enrollment_id,activation_seq)
 JOIN v2_shadow_enrollments e USING(enrollment_id)
 WHERE p.enrollment_id=NEW.enrollment_id AND p.activation_seq=NEW.activation_seq AND a.allowed_envelope_digest_hex=NEW.allowed_envelope_digest_hex
 AND ((NEW.scope_kind='shadow_dataset' AND NEW.scope_id=e.dataset_id) OR (NEW.scope_kind='dedicated_sink' AND EXISTS(
    SELECT 1 FROM v2_shadow_dedicated_sinks s WHERE s.sink_id=NEW.scope_id AND s.enrollment_id=NEW.enrollment_id AND s.activation_seq=NEW.activation_seq))))
BEGIN SELECT RAISE(ABORT,'shadow tuning scope requires current exact activation/envelope or dedicated sink'); END;

CREATE TRIGGER v2_shadow_tuning_audit_guard BEFORE INSERT ON v2_shadow_tuning_audit_events
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_live_tuning_scopes t JOIN v2_shadow_tuning_freeze f ON f.singleton=1
 WHERE t.scope_kind=NEW.scope_kind AND t.scope_id=NEW.scope_id AND t.enrollment_id=NEW.enrollment_id AND t.activation_seq=NEW.activation_seq
  AND t.allowed_envelope_digest_hex=NEW.allowed_envelope_digest_hex AND t.config_revision=NEW.expected_config_revision AND f.freeze_epoch=NEW.expected_freeze_epoch
  AND (NEW.action='rollback' OR f.frozen=0)
  AND ((NEW.action='rollback' AND NEW.new_active_digest_hex=t.lkg_digest_hex AND NEW.new_tunables_json=t.lkg_tunables_json
       AND NEW.new_lkg_revision=t.lkg_revision AND NEW.new_lkg_digest_hex=t.lkg_digest_hex AND NEW.new_lkg_tunables_json=t.lkg_tunables_json)
    OR (NEW.action='apply' AND NEW.new_lkg_revision=t.lkg_revision AND NEW.new_lkg_digest_hex=t.lkg_digest_hex AND NEW.new_lkg_tunables_json=t.lkg_tunables_json
       AND NEW.created_at_ms>=t.last_applied_at_ms+604800000)
    OR (NEW.action='promote' AND NEW.new_active_digest_hex=t.active_digest_hex AND NEW.new_tunables_json=t.active_tunables_json
       AND NEW.new_lkg_revision=t.config_revision AND NEW.new_lkg_digest_hex=t.active_digest_hex AND NEW.new_lkg_tunables_json=t.active_tunables_json)))
 OR (NEW.action!='rollback' AND NOT EXISTS(SELECT 1 FROM v2_shadow_cost_rollups r JOIN v2_shadow_meter_observations o USING(observation_id)
    JOIN v2_shadow_tuning_scopes t ON t.scope_kind=NEW.scope_kind AND t.scope_id=NEW.scope_id
    WHERE r.rollup_id=NEW.rollup_id AND r.rollup_sha256_hex=NEW.rollup_sha256_hex AND r.enrollment_id=NEW.enrollment_id
      AND o.activation_seq=NEW.activation_seq AND o.baseline_sha256_hex=t.baseline_digest_hex AND r.complete=1 AND o.complete=1
      AND r.useful_verified_encoded_bytes>0 AND r.window_end_ms<=NEW.created_at_ms
      AND r.window_end_ms-r.window_start_ms>=604800000 AND r.window_start_ms>=t.observation_started_at_ms
      AND r.expires_at_ms>NEW.created_at_ms AND r.window_end_ms+604800000>=NEW.created_at_ms))
 OR ABS(NEW.created_at_ms-CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))>60000
BEGIN SELECT RAISE(ABORT,'shadow tuning audit requires live scope/freeze/revision/LKG and complete nonzero observations'); END;
CREATE TRIGGER v2_shadow_tuning_scope_cas BEFORE UPDATE ON v2_shadow_tuning_scopes
WHEN NEW.scope_kind!=OLD.scope_kind OR NEW.scope_id!=OLD.scope_id OR NEW.enrollment_id!=OLD.enrollment_id
 OR NEW.activation_seq!=OLD.activation_seq OR NEW.allowed_envelope_digest_hex!=OLD.allowed_envelope_digest_hex OR NEW.baseline_digest_hex!=OLD.baseline_digest_hex
 OR NEW.config_revision!=OLD.config_revision+1
 OR NOT EXISTS(SELECT 1 FROM v2_shadow_tuning_audit_events e JOIN v2_shadow_tuning_freeze f ON f.singleton=1
  JOIN v2_shadow_live_tuning_scopes t ON t.scope_kind=e.scope_kind AND t.scope_id=e.scope_id
  WHERE e.event_id=NEW.last_event_id AND e.scope_kind=OLD.scope_kind AND e.scope_id=OLD.scope_id AND e.expected_config_revision=OLD.config_revision
   AND e.expected_freeze_epoch=f.freeze_epoch AND (e.action='rollback' OR f.frozen=0)
   AND e.new_active_digest_hex=NEW.active_digest_hex AND e.new_tunables_json=NEW.active_tunables_json
   AND e.new_lkg_revision=NEW.lkg_revision AND e.new_lkg_digest_hex=NEW.lkg_digest_hex AND e.new_lkg_tunables_json=NEW.lkg_tunables_json
   AND e.created_at_ms=NEW.last_applied_at_ms AND NEW.observation_started_at_ms=e.created_at_ms)
BEGIN SELECT RAISE(ABORT,'shadow tuning mutation requires exact audit-backed live CAS and LKG'); END;

-- SQL cannot replace the shared typed Tier-1 validator, but never accept
-- hard fields, cross-sink read preference, or changed pilot chunk geometry
-- at this isolated persistence boundary.
CREATE TRIGGER v2_shadow_tuning_scalar_guard BEFORE INSERT ON v2_shadow_tuning_audit_events
WHEN EXISTS(SELECT 1 FROM json_each(NEW.new_tunables_json) j WHERE
  (NEW.scope_kind='shadow_dataset' AND j.key NOT IN ('ingest_target_bytes','ingest_max_members','compaction_min_pack_bytes','compaction_target_pack_bytes','compaction_max_members','cf_proxy_max_concurrent_shards','read_preference'))
  OR (NEW.scope_kind='dedicated_sink' AND j.key NOT IN ('retry_backoff_base_ms','retry_backoff_max_ms','gdrive_resumable_chunk_bytes')))
 OR (json_type(NEW.new_tunables_json,'$.gdrive_resumable_chunk_bytes') IS NOT NULL AND json_extract(NEW.new_tunables_json,'$.gdrive_resumable_chunk_bytes') IS NOT 67108864)
 OR EXISTS(SELECT 1 FROM json_each(NEW.new_tunables_json,'$.read_preference') p WHERE p.value NOT IN (
   SELECT a.sink_id FROM v2_shadow_policy_activations a WHERE a.enrollment_id=NEW.enrollment_id AND a.activation_seq=NEW.activation_seq))
BEGIN SELECT RAISE(ABORT,'shadow tuning cannot alter hard fields or frozen pilot transfer geometry'); END;

-- Durable authority and immutable history: also reject OR REPLACE on every
-- unique key (SQLite can otherwise skip DELETE triggers during replacement).
CREATE TRIGGER v2_shadow_task_specs_no_replace BEFORE INSERT ON v2_shadow_task_specs
WHEN EXISTS(SELECT 1 FROM v2_shadow_task_specs p WHERE (p.task_id=NEW.task_id)
 OR (p.operation_id=NEW.operation_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_task_specs rejects replacement'); END;
CREATE TRIGGER v2_shadow_task_specs_no_update BEFORE UPDATE ON v2_shadow_task_specs
BEGIN SELECT RAISE(ABORT,'v2_shadow_task_specs is immutable'); END;
CREATE TRIGGER v2_shadow_task_specs_no_delete BEFORE DELETE ON v2_shadow_task_specs
BEGIN SELECT RAISE(ABORT,'v2_shadow_task_specs is durable'); END;
CREATE TRIGGER v2_shadow_task_lease_bindings_no_replace BEFORE INSERT ON v2_shadow_task_lease_bindings
WHEN EXISTS(SELECT 1 FROM v2_shadow_task_lease_bindings p WHERE (p.task_id=NEW.task_id AND p.attempt=NEW.attempt))
BEGIN SELECT RAISE(ABORT,'v2_shadow_task_lease_bindings rejects replacement'); END;
CREATE TRIGGER v2_shadow_task_lease_bindings_no_update BEFORE UPDATE ON v2_shadow_task_lease_bindings
BEGIN SELECT RAISE(ABORT,'v2_shadow_task_lease_bindings is immutable'); END;
CREATE TRIGGER v2_shadow_task_lease_bindings_no_delete BEFORE DELETE ON v2_shadow_task_lease_bindings
BEGIN SELECT RAISE(ABORT,'v2_shadow_task_lease_bindings is durable'); END;
CREATE TRIGGER v2_shadow_work_results_no_replace BEFORE INSERT ON v2_shadow_work_results
WHEN EXISTS(SELECT 1 FROM v2_shadow_work_results p WHERE (p.task_id=NEW.task_id AND p.attempt=NEW.attempt))
BEGIN SELECT RAISE(ABORT,'v2_shadow_work_results rejects replacement'); END;
CREATE TRIGGER v2_shadow_work_results_no_update BEFORE UPDATE ON v2_shadow_work_results
BEGIN SELECT RAISE(ABORT,'v2_shadow_work_results is immutable'); END;
CREATE TRIGGER v2_shadow_work_results_no_delete BEFORE DELETE ON v2_shadow_work_results
BEGIN SELECT RAISE(ABORT,'v2_shadow_work_results is durable'); END;
CREATE TRIGGER v2_shadow_dispatch_outbox_no_replace BEFORE INSERT ON v2_shadow_dispatch_outbox
WHEN EXISTS(SELECT 1 FROM v2_shadow_dispatch_outbox p WHERE (p.enrollment_id=NEW.enrollment_id AND p.operation_id=NEW.operation_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_dispatch_outbox rejects replacement'); END;
CREATE TRIGGER v2_shadow_dispatch_outbox_no_update BEFORE UPDATE ON v2_shadow_dispatch_outbox
BEGIN SELECT RAISE(ABORT,'v2_shadow_dispatch_outbox is immutable'); END;
CREATE TRIGGER v2_shadow_dispatch_outbox_no_delete BEFORE DELETE ON v2_shadow_dispatch_outbox
BEGIN SELECT RAISE(ABORT,'v2_shadow_dispatch_outbox is durable'); END;
CREATE TRIGGER v2_shadow_dispatch_attempts_no_replace BEFORE INSERT ON v2_shadow_dispatch_attempts
WHEN EXISTS(SELECT 1 FROM v2_shadow_dispatch_attempts p WHERE (p.enrollment_id=NEW.enrollment_id AND p.operation_id=NEW.operation_id AND p.dispatch_seq=NEW.dispatch_seq))
BEGIN SELECT RAISE(ABORT,'v2_shadow_dispatch_attempts rejects replacement'); END;
CREATE TRIGGER v2_shadow_dispatch_attempts_no_update BEFORE UPDATE ON v2_shadow_dispatch_attempts
BEGIN SELECT RAISE(ABORT,'v2_shadow_dispatch_attempts is immutable'); END;
CREATE TRIGGER v2_shadow_dispatch_attempts_no_delete BEFORE DELETE ON v2_shadow_dispatch_attempts
BEGIN SELECT RAISE(ABORT,'v2_shadow_dispatch_attempts is durable'); END;
CREATE TRIGGER v2_shadow_dispatch_results_no_replace BEFORE INSERT ON v2_shadow_dispatch_results
WHEN EXISTS(SELECT 1 FROM v2_shadow_dispatch_results p WHERE (p.enrollment_id=NEW.enrollment_id AND p.operation_id=NEW.operation_id AND p.dispatch_seq=NEW.dispatch_seq))
BEGIN SELECT RAISE(ABORT,'v2_shadow_dispatch_results rejects replacement'); END;
CREATE TRIGGER v2_shadow_dispatch_results_no_update BEFORE UPDATE ON v2_shadow_dispatch_results
BEGIN SELECT RAISE(ABORT,'v2_shadow_dispatch_results is immutable'); END;
CREATE TRIGGER v2_shadow_dispatch_results_no_delete BEFORE DELETE ON v2_shadow_dispatch_results
BEGIN SELECT RAISE(ABORT,'v2_shadow_dispatch_results is durable'); END;
CREATE TRIGGER v2_shadow_dispatch_reconciliations_no_replace BEFORE INSERT ON v2_shadow_dispatch_reconciliations
WHEN EXISTS(SELECT 1 FROM v2_shadow_dispatch_reconciliations p WHERE (p.enrollment_id=NEW.enrollment_id AND p.operation_id=NEW.operation_id AND p.dispatch_seq=NEW.dispatch_seq))
BEGIN SELECT RAISE(ABORT,'v2_shadow_dispatch_reconciliations rejects replacement'); END;
CREATE TRIGGER v2_shadow_dispatch_reconciliations_no_update BEFORE UPDATE ON v2_shadow_dispatch_reconciliations
BEGIN SELECT RAISE(ABORT,'v2_shadow_dispatch_reconciliations is immutable'); END;
CREATE TRIGGER v2_shadow_dispatch_reconciliations_no_delete BEFORE DELETE ON v2_shadow_dispatch_reconciliations
BEGIN SELECT RAISE(ABORT,'v2_shadow_dispatch_reconciliations is durable'); END;
CREATE TRIGGER v2_shadow_due_cursors_no_replace BEFORE INSERT ON v2_shadow_due_cursors
WHEN EXISTS(SELECT 1 FROM v2_shadow_due_cursors p WHERE (p.enrollment_id=NEW.enrollment_id AND p.lane=NEW.lane))
BEGIN SELECT RAISE(ABORT,'v2_shadow_due_cursors rejects replacement'); END;
CREATE TRIGGER v2_shadow_due_cursors_no_delete BEFORE DELETE ON v2_shadow_due_cursors
BEGIN SELECT RAISE(ABORT,'v2_shadow_due_cursors is durable'); END;
CREATE TRIGGER v2_shadow_meter_observations_no_replace BEFORE INSERT ON v2_shadow_meter_observations
WHEN EXISTS(SELECT 1 FROM v2_shadow_meter_observations p WHERE (p.observation_id=NEW.observation_id)
 OR (p.enrollment_id=NEW.enrollment_id AND p.sample_sha256_hex=NEW.sample_sha256_hex))
BEGIN SELECT RAISE(ABORT,'v2_shadow_meter_observations rejects replacement'); END;
CREATE TRIGGER v2_shadow_meter_observations_no_update BEFORE UPDATE ON v2_shadow_meter_observations
BEGIN SELECT RAISE(ABORT,'v2_shadow_meter_observations is immutable'); END;
CREATE TRIGGER v2_shadow_cost_rollups_no_replace BEFORE INSERT ON v2_shadow_cost_rollups
WHEN EXISTS(SELECT 1 FROM v2_shadow_cost_rollups p WHERE (p.rollup_id=NEW.rollup_id)
 OR (p.enrollment_id=NEW.enrollment_id AND p.period=NEW.period AND p.window_start_ms=NEW.window_start_ms AND p.window_end_ms=NEW.window_end_ms AND p.observation_id=NEW.observation_id)
 OR (p.rollup_sha256_hex=NEW.rollup_sha256_hex))
BEGIN SELECT RAISE(ABORT,'v2_shadow_cost_rollups rejects replacement'); END;
CREATE TRIGGER v2_shadow_cost_rollups_no_update BEFORE UPDATE ON v2_shadow_cost_rollups
BEGIN SELECT RAISE(ABORT,'v2_shadow_cost_rollups is immutable'); END;
CREATE TRIGGER v2_shadow_tuning_freeze_no_replace BEFORE INSERT ON v2_shadow_tuning_freeze
WHEN EXISTS(SELECT 1 FROM v2_shadow_tuning_freeze p WHERE (p.singleton=NEW.singleton))
BEGIN SELECT RAISE(ABORT,'v2_shadow_tuning_freeze rejects replacement'); END;
CREATE TRIGGER v2_shadow_tuning_freeze_no_delete BEFORE DELETE ON v2_shadow_tuning_freeze
BEGIN SELECT RAISE(ABORT,'v2_shadow_tuning_freeze is durable'); END;
CREATE TRIGGER v2_shadow_tuning_freeze_events_no_replace BEFORE INSERT ON v2_shadow_tuning_freeze_events
WHEN EXISTS(SELECT 1 FROM v2_shadow_tuning_freeze_events p WHERE (p.freeze_epoch=NEW.freeze_epoch))
BEGIN SELECT RAISE(ABORT,'v2_shadow_tuning_freeze_events rejects replacement'); END;
CREATE TRIGGER v2_shadow_tuning_freeze_events_no_update BEFORE UPDATE ON v2_shadow_tuning_freeze_events
BEGIN SELECT RAISE(ABORT,'v2_shadow_tuning_freeze_events is immutable'); END;
CREATE TRIGGER v2_shadow_tuning_freeze_events_no_delete BEFORE DELETE ON v2_shadow_tuning_freeze_events
BEGIN SELECT RAISE(ABORT,'v2_shadow_tuning_freeze_events is durable'); END;
CREATE TRIGGER v2_shadow_tuning_scopes_no_replace BEFORE INSERT ON v2_shadow_tuning_scopes
WHEN EXISTS(SELECT 1 FROM v2_shadow_tuning_scopes p WHERE (p.scope_kind=NEW.scope_kind AND p.scope_id=NEW.scope_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_tuning_scopes rejects replacement'); END;
CREATE TRIGGER v2_shadow_tuning_scopes_no_delete BEFORE DELETE ON v2_shadow_tuning_scopes
BEGIN SELECT RAISE(ABORT,'v2_shadow_tuning_scopes is durable'); END;
CREATE TRIGGER v2_shadow_tuning_audit_events_no_replace BEFORE INSERT ON v2_shadow_tuning_audit_events
WHEN EXISTS(SELECT 1 FROM v2_shadow_tuning_audit_events p WHERE (p.event_id=NEW.event_id)
 OR (p.operation_id=NEW.operation_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_tuning_audit_events rejects replacement'); END;
CREATE TRIGGER v2_shadow_tuning_audit_events_no_update BEFORE UPDATE ON v2_shadow_tuning_audit_events
BEGIN SELECT RAISE(ABORT,'v2_shadow_tuning_audit_events is immutable'); END;
CREATE TRIGGER v2_shadow_tuning_audit_events_no_delete BEFORE DELETE ON v2_shadow_tuning_audit_events
BEGIN SELECT RAISE(ABORT,'v2_shadow_tuning_audit_events is durable'); END;
CREATE INDEX v2_shadow_rollup_observation ON v2_shadow_cost_rollups(observation_id);

-- An accepted audit event applies its exact isolated config/LKG mutation
-- atomically, not in a later transaction that could outlive the freeze or
-- observation window.
CREATE TRIGGER v2_shadow_tuning_audit_apply AFTER INSERT ON v2_shadow_tuning_audit_events
BEGIN UPDATE v2_shadow_tuning_scopes SET config_revision=config_revision+1,
 active_tunables_json=NEW.new_tunables_json,active_digest_hex=NEW.new_active_digest_hex,
 lkg_revision=NEW.new_lkg_revision,lkg_tunables_json=NEW.new_lkg_tunables_json,lkg_digest_hex=NEW.new_lkg_digest_hex,
 observation_started_at_ms=NEW.created_at_ms,last_applied_at_ms=NEW.created_at_ms,last_event_id=NEW.event_id
 WHERE scope_kind=NEW.scope_kind AND scope_id=NEW.scope_id AND config_revision=NEW.expected_config_revision; END;

CREATE TRIGGER v2_shadow_selected_attempt_birth BEFORE INSERT ON task_attempts
WHEN EXISTS(SELECT 1 FROM tasks t WHERE t.task_id=NEW.task_id AND t.task_kind GLOB 'v2.shadow.*')
 AND NOT EXISTS(SELECT 1 FROM v2_shadow_live_work_specs s WHERE s.task_id=NEW.task_id AND s.selected_executor_id=NEW.executor_id
   AND s.selected_executor_generation=NEW.executor_generation AND NEW.lease_expires_at_ms<=s.deadline_ms)
BEGIN SELECT RAISE(ABORT,'shadow task attempt requires exact selected finite work'); END;
CREATE TRIGGER v2_shadow_selected_attempt_renew BEFORE UPDATE OF lease_expires_at_ms ON task_attempts
WHEN NEW.lease_expires_at_ms>OLD.lease_expires_at_ms AND EXISTS(SELECT 1 FROM tasks t WHERE t.task_id=NEW.task_id AND t.task_kind GLOB 'v2.shadow.*')
 AND NOT EXISTS(SELECT 1 FROM v2_shadow_live_work_specs s JOIN v2_shadow_task_lease_bindings b USING(task_id)
   WHERE s.task_id=NEW.task_id AND b.attempt=NEW.attempt AND b.lease_token_hash_hex=NEW.lease_token_hash_hex
     AND s.selected_executor_id=NEW.executor_id AND s.selected_executor_generation=NEW.executor_generation
     AND NEW.lease_expires_at_ms<=s.deadline_ms AND OLD.finished_at_ms IS NULL)
BEGIN SELECT RAISE(ABORT,'shadow lease renewal requires exact live reservation/slot and bounded deadline'); END;
