-- Incremental raw shadow authority. No authoritative policy/owner is created.
-- Identity uses the existing global identity registry (a new dataset, not a
-- split of the source's archive). All capture and state transitions are local
-- D1 transactions; signatures/digests are verified by Control before writes.
CREATE TABLE v2_shadow_enrollments (
    enrollment_id TEXT PRIMARY KEY NOT NULL CHECK(length(enrollment_id) BETWEEN 1 AND 128),
    dataset_id TEXT NOT NULL UNIQUE REFERENCES datasets(dataset_id),
    archive_id TEXT NOT NULL UNIQUE,
    physical_root_slug TEXT NOT NULL UNIQUE,
    source_dataset_id TEXT NOT NULL REFERENCES datasets(dataset_id),
    stream_id TEXT NOT NULL UNIQUE REFERENCES segment_stream_sources(stream_id),
    source_archive_id TEXT NOT NULL,
    source_root_slug TEXT NOT NULL,
    replayability TEXT NOT NULL CHECK(replayability='unreplayable_realtime'),
    max_baseline_pairs INTEGER NOT NULL CHECK(max_baseline_pairs BETWEEN 0 AND 4096),
    custody_domain_a TEXT NOT NULL CHECK(length(trim(custody_domain_a))>0 AND custody_domain_a=lower(trim(custody_domain_a)) AND custody_domain_a NOT IN ('hawk','cloudflare')),
    custody_domain_b TEXT NOT NULL CHECK(length(trim(custody_domain_b))>0 AND custody_domain_b=lower(trim(custody_domain_b)) AND custody_domain_b NOT IN ('hawk','cloudflare') AND custody_domain_b!=custody_domain_a),
    custody_signer_a TEXT NOT NULL CHECK(length(custody_signer_a)>0),
    custody_signer_b TEXT NOT NULL CHECK(length(custody_signer_b)>0 AND custody_signer_b!=custody_signer_a),
    created_at_ms INTEGER NOT NULL CHECK(created_at_ms BETWEEN 1 AND 9007199254740991),
    actor TEXT NOT NULL CHECK(length(trim(actor))>0),
    audit_reason TEXT NOT NULL CHECK(length(trim(audit_reason)) BETWEEN 8 AND 512),
    CHECK(dataset_id=archive_id AND dataset_id!='canary-v2-google-001'),
    CHECK(dataset_id NOT IN (source_dataset_id,source_archive_id,source_root_slug)
      AND physical_root_slug NOT IN (source_dataset_id,source_archive_id,source_root_slug))
) STRICT, WITHOUT ROWID;

CREATE TRIGGER v2_shadow_enrollment_identity_guard BEFORE INSERT ON v2_shadow_enrollments
WHEN (SELECT COUNT(*) FROM v2_shadow_enrollments)>=2 OR NOT EXISTS (
    SELECT 1 FROM segment_stream_sources s JOIN datasets d ON d.dataset_id=s.dataset_id
    JOIN sources p ON p.source_id=d.source_id
    WHERE s.stream_id=NEW.stream_id AND s.dataset_id=NEW.source_dataset_id AND s.state='active'
      AND d.status='active' AND p.status='active' AND p.provider_kind='hyperliquid'
) OR NOT EXISTS (
    SELECT 1 FROM dataset_identity_reservations r JOIN datasets d USING(dataset_id)
    WHERE r.reservation_kind='dataset_archive' AND r.scope_id='*'
      AND r.dataset_id=NEW.dataset_id AND r.archive_id=NEW.archive_id
      AND r.physical_root_slug=NEW.physical_root_slug AND r.origin='v2_dataset_registry'
      AND r.v2_alias_eligible=1 AND d.status='active'
) OR EXISTS (
    SELECT 1 FROM dataset_identity_reservations r
    WHERE r.dataset_id=NEW.source_dataset_id AND r.reservation_kind='dataset_archive'
      AND (r.archive_id!=NEW.source_archive_id OR r.physical_root_slug!=NEW.source_root_slug)
) OR (NOT EXISTS(SELECT 1 FROM dataset_identity_reservations r WHERE r.dataset_id=NEW.source_dataset_id AND r.reservation_kind='dataset_archive')
   AND (NEW.source_archive_id!=NEW.source_dataset_id OR NEW.source_root_slug!=NEW.source_dataset_id))
  OR EXISTS (
    SELECT 1 FROM v2_shadow_enrollments e
    WHERE e.dataset_id=NEW.source_dataset_id OR e.source_dataset_id=NEW.dataset_id
) OR EXISTS (SELECT 1 FROM segment_stream_sources WHERE dataset_id=NEW.dataset_id)
  OR EXISTS (SELECT 1 FROM dataset_retention_owners WHERE dataset_id=NEW.dataset_id)
  OR EXISTS (SELECT 1 FROM dataset_policy_activations WHERE dataset_id=NEW.dataset_id OR archive_id=NEW.archive_id)
  OR EXISTS (SELECT 1 FROM archive_generations_v2 WHERE dataset_id=NEW.dataset_id OR archive_id=NEW.archive_id)
  OR EXISTS (SELECT 1 FROM dataset_active_policies WHERE dataset_id=NEW.dataset_id)
  OR EXISTS (SELECT 1 FROM dataset_tunable_configs WHERE dataset_id=NEW.dataset_id)
  OR EXISTS (SELECT 1 FROM v2_write_attempts WHERE dataset_id=NEW.dataset_id)
  OR EXISTS (SELECT 1 FROM staging_copies WHERE dataset_id=NEW.dataset_id)
  OR EXISTS (SELECT 1 FROM ingest_copy_deletions WHERE dataset_id=NEW.dataset_id)
  OR EXISTS (SELECT 1 FROM backup_recovery_generations WHERE archive_id=NEW.archive_id)
  OR EXISTS (SELECT 1 FROM backup_policies WHERE dataset_id=NEW.dataset_id)
  OR EXISTS (SELECT 1 FROM backup_sets WHERE dataset_id=NEW.dataset_id OR backup_set_id=NEW.archive_id)
  OR EXISTS (SELECT 1 FROM recovery_verification_receipts WHERE archive_id=NEW.archive_id AND receipt_kind!='key_backup_verified_receipt')
  OR EXISTS (SELECT 1 FROM tier1_tuning_scopes WHERE scope_kind='dataset' AND scope_id=NEW.dataset_id)
BEGIN SELECT RAISE(ABORT,'shadow requires an independent reserved identity without legacy authority and a registered raw source'); END;

-- The preview/approval digest binds policy, scope, expected revision and
-- the finite capture bound. The approval is never a legacy V4 approval.
CREATE TABLE v2_shadow_policy_approvals (
    approval_id TEXT PRIMARY KEY NOT NULL,
    enrollment_id TEXT NOT NULL REFERENCES v2_shadow_enrollments(enrollment_id),
    expected_activation_seq INTEGER NOT NULL CHECK(expected_activation_seq>=0),
    expected_policy_revision INTEGER NOT NULL CHECK(expected_policy_revision>=0),
    policy_content_digest_hex TEXT NOT NULL CHECK(length(policy_content_digest_hex)=64 AND policy_content_digest_hex NOT GLOB '*[^0-9a-f]*'),
    allowed_envelope_digest_hex TEXT NOT NULL CHECK(length(allowed_envelope_digest_hex)=64 AND allowed_envelope_digest_hex NOT GLOB '*[^0-9a-f]*'),
    approved_destinations_digest_hex TEXT NOT NULL CHECK(length(approved_destinations_digest_hex)=64 AND approved_destinations_digest_hex NOT GLOB '*[^0-9a-f]*'),
    max_baseline_pairs INTEGER NOT NULL CHECK(max_baseline_pairs BETWEEN 0 AND 4096),
    request_sha256_hex TEXT NOT NULL CHECK(length(request_sha256_hex)=64 AND request_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    actor TEXT NOT NULL CHECK(length(trim(actor))>0),
    audit_reason TEXT NOT NULL CHECK(length(trim(audit_reason)) BETWEEN 8 AND 512),
    approved_at_ms INTEGER NOT NULL CHECK(approved_at_ms>0),
    expires_at_ms INTEGER NOT NULL CHECK(expires_at_ms>approved_at_ms AND expires_at_ms-approved_at_ms<=86400000)
) STRICT, WITHOUT ROWID;

CREATE TABLE v2_shadow_policy_activations (
    enrollment_id TEXT NOT NULL REFERENCES v2_shadow_enrollments(enrollment_id),
    activation_seq INTEGER NOT NULL CHECK(activation_seq>0),
    predecessor_seq INTEGER NOT NULL CHECK(predecessor_seq=activation_seq-1),
    expected_policy_revision INTEGER NOT NULL CHECK(expected_policy_revision>=0),
    approval_id TEXT NOT NULL UNIQUE REFERENCES v2_shadow_policy_approvals(approval_id),
    operation_id TEXT NOT NULL UNIQUE,
    request_sha256_hex TEXT NOT NULL CHECK(length(request_sha256_hex)=64 AND request_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    policy_content_digest_hex TEXT NOT NULL CHECK(length(policy_content_digest_hex)=64 AND policy_content_digest_hex NOT GLOB '*[^0-9a-f]*'),
    allowed_envelope_digest_hex TEXT NOT NULL CHECK(length(allowed_envelope_digest_hex)=64 AND allowed_envelope_digest_hex NOT GLOB '*[^0-9a-f]*'),
    approved_destinations_digest_hex TEXT NOT NULL CHECK(length(approved_destinations_digest_hex)=64 AND approved_destinations_digest_hex NOT GLOB '*[^0-9a-f]*'),
    compiled_policy_json TEXT NOT NULL CHECK(json_valid(compiled_policy_json) AND length(CAST(compiled_policy_json AS BLOB))<=65536),
    sink_id TEXT NOT NULL REFERENCES v2_archive_sink_inventory(sink_id),
    account_id TEXT NOT NULL,
    physical_destination_key TEXT NOT NULL,
    endpoint_generation TEXT NOT NULL,
    capability_revision TEXT NOT NULL,
    drive_id TEXT NOT NULL CHECK(length(drive_id)>0),
    root_folder_id TEXT NOT NULL CHECK(length(root_folder_id)>0),
    object_prefix TEXT NOT NULL CHECK(object_prefix GLOB 'carrack-v2-shadow-?*' AND object_prefix NOT GLOB '*[^A-Za-z0-9._-]*'),
    grant_id TEXT NOT NULL,
    max_generation_objects INTEGER NOT NULL CHECK(max_generation_objects BETWEEN 2 AND 24),
    max_generation_stored_bytes INTEGER NOT NULL CHECK(max_generation_stored_bytes BETWEEN 1 AND 2147483648),
    max_encoded_object_bytes INTEGER NOT NULL CHECK(max_encoded_object_bytes BETWEEN 2097152 AND 1073741824),
    activated_at_ms INTEGER NOT NULL CHECK(activated_at_ms>0),
    actor TEXT NOT NULL CHECK(length(trim(actor))>0),
    audit_reason TEXT NOT NULL CHECK(length(trim(audit_reason)) BETWEEN 8 AND 512),
    PRIMARY KEY(enrollment_id,activation_seq)
) STRICT, WITHOUT ROWID;
CREATE INDEX v2_shadow_activations_sink ON v2_shadow_policy_activations(sink_id,account_id,endpoint_generation);

CREATE TABLE v2_shadow_current_policies (
    enrollment_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_enrollments(enrollment_id),
    activation_seq INTEGER NOT NULL,
    revision INTEGER NOT NULL CHECK(revision>0),
    state TEXT NOT NULL CHECK(state IN ('active','paused','closed')),
    actor TEXT NOT NULL CHECK(length(trim(actor))>0),
    audit_reason TEXT NOT NULL CHECK(length(trim(audit_reason)) BETWEEN 8 AND 512),
    updated_at_ms INTEGER NOT NULL,
    FOREIGN KEY(enrollment_id,activation_seq) REFERENCES v2_shadow_policy_activations(enrollment_id,activation_seq)
) STRICT, WITHOUT ROWID;

-- Explicit local authority starts absent. Environment switches are additional
-- gates in the reconciler; this record is not a substitute for them.
CREATE TABLE v2_shadow_capabilities (
    enrollment_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_enrollments(enrollment_id),
    revision INTEGER NOT NULL CHECK(revision>0),
    activation_seq INTEGER NOT NULL,
    wave INTEGER NOT NULL CHECK(wave IN (1,2)),
    admission_enabled INTEGER NOT NULL CHECK(admission_enabled IN (0,1)),
    repair_enabled INTEGER NOT NULL CHECK(repair_enabled IN (0,1)),
    early_retirement_enabled INTEGER NOT NULL CHECK(early_retirement_enabled IN (0,1)),
    tuning_enabled INTEGER NOT NULL CHECK(tuning_enabled IN (0,1)),
    actor TEXT NOT NULL CHECK(length(trim(actor))>0),
    audit_reason TEXT NOT NULL CHECK(length(trim(audit_reason)) BETWEEN 8 AND 512),
    updated_at_ms INTEGER NOT NULL,
    FOREIGN KEY(enrollment_id,activation_seq) REFERENCES v2_shadow_policy_activations(enrollment_id,activation_seq),
    CHECK(wave=2 OR (repair_enabled=0 AND early_retirement_enabled=0 AND tuning_enabled=0))
) STRICT, WITHOUT ROWID;

CREATE TRIGGER v2_shadow_policy_approval_guard BEFORE INSERT ON v2_shadow_policy_approvals
WHEN NOT EXISTS (
    SELECT 1 FROM v2_shadow_enrollments e WHERE e.enrollment_id=NEW.enrollment_id
      AND e.max_baseline_pairs=NEW.max_baseline_pairs
      AND NEW.expected_policy_revision=COALESCE((SELECT revision FROM v2_shadow_current_policies c WHERE c.enrollment_id=e.enrollment_id),0)
      AND NEW.expected_activation_seq=COALESCE((SELECT activation_seq FROM v2_shadow_current_policies c WHERE c.enrollment_id=e.enrollment_id),0)
) OR ABS(NEW.approved_at_ms-CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))>60000
BEGIN SELECT RAISE(ABORT,'shadow approval requires exact preview and current activation'); END;

CREATE TRIGGER v2_shadow_activation_guard BEFORE INSERT ON v2_shadow_policy_activations
WHEN NOT EXISTS (
    SELECT 1 FROM v2_shadow_policy_approvals p JOIN v2_shadow_enrollments e USING(enrollment_id)
    WHERE p.approval_id=NEW.approval_id AND p.enrollment_id=NEW.enrollment_id
      AND p.expected_activation_seq=NEW.predecessor_seq AND p.expected_policy_revision=NEW.expected_policy_revision
      AND p.policy_content_digest_hex=NEW.policy_content_digest_hex
      AND p.allowed_envelope_digest_hex=NEW.allowed_envelope_digest_hex
      AND p.approved_destinations_digest_hex=NEW.approved_destinations_digest_hex
      AND p.expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
      AND p.approved_at_ms<=NEW.activated_at_ms
      AND json_extract(NEW.compiled_policy_json,'$.spec.schema') IS 'carrack-shadow-dataset-policy/v1'
      AND json_extract(NEW.compiled_policy_json,'$.spec.mode') IS 'shadow_only'
      AND json_extract(NEW.compiled_policy_json,'$.spec.identity.dataset_id') IS e.dataset_id
      AND json_extract(NEW.compiled_policy_json,'$.spec.identity.archive_id') IS e.archive_id
      AND json_extract(NEW.compiled_policy_json,'$.spec.identity.physical_root_slug') IS e.physical_root_slug
      AND json_extract(NEW.compiled_policy_json,'$.spec.source.identity.dataset_id') IS e.source_dataset_id
      AND json_extract(NEW.compiled_policy_json,'$.spec.source.identity.archive_id') IS e.source_archive_id
      AND json_extract(NEW.compiled_policy_json,'$.spec.source.identity.physical_root_slug') IS e.source_root_slug
      AND json_extract(NEW.compiled_policy_json,'$.spec.source.stream_id') IS e.stream_id
      AND json_extract(NEW.compiled_policy_json,'$.spec.source.replayability') IS e.replayability
      AND json_extract(NEW.compiled_policy_json,'$.policy_content_digest_hex') IS NEW.policy_content_digest_hex
      AND json_extract(NEW.compiled_policy_json,'$.allowed_envelope_digest_hex') IS NEW.allowed_envelope_digest_hex
      AND json_extract(NEW.compiled_policy_json,'$.approved_destinations_digest_hex') IS NEW.approved_destinations_digest_hex
      AND json_extract(NEW.compiled_policy_json,'$.spec.packing.pack_format') IS 'carrpkv2_member_codecs_v4'
      AND json_extract(NEW.compiled_policy_json,'$.spec.packing.member_zstd_level') IS 3
      AND json_extract(NEW.compiled_policy_json,'$.spec.packing.extent_bytes') IS 536870912
      AND json_extract(NEW.compiled_policy_json,'$.spec.encryption_mode') IS 'carrenc1_required'
      AND json_extract(NEW.compiled_policy_json,'$.spec.max_generation_objects') IS NEW.max_generation_objects
      AND json_extract(NEW.compiled_policy_json,'$.spec.max_generation_stored_bytes') IS NEW.max_generation_stored_bytes
      AND json_extract(NEW.compiled_policy_json,'$.effective_max_encoded_pack_bytes') IS NEW.max_encoded_object_bytes
      AND json_extract(NEW.compiled_policy_json,'$.destination.sink_id') IS NEW.sink_id
      AND json_extract(NEW.compiled_policy_json,'$.destination.account_id') IS NEW.account_id
      AND json_extract(NEW.compiled_policy_json,'$.destination.physical_destination_key') IS NEW.physical_destination_key
      AND json_extract(NEW.compiled_policy_json,'$.destination.endpoint_generation') IS NEW.endpoint_generation
      AND json_extract(NEW.compiled_policy_json,'$.destination.capability_revision') IS NEW.capability_revision
      AND json_extract(NEW.compiled_policy_json,'$.destination.drive_id') IS NEW.drive_id
      AND json_extract(NEW.compiled_policy_json,'$.destination.root_folder_id') IS NEW.root_folder_id
      AND json_extract(NEW.compiled_policy_json,'$.destination.object_prefix') IS NEW.object_prefix
      AND json_extract(NEW.compiled_policy_json,'$.destination.grant_id') IS NEW.grant_id
) OR NEW.expected_policy_revision!=COALESCE((SELECT revision FROM v2_shadow_current_policies WHERE enrollment_id=NEW.enrollment_id),0)
  OR NEW.predecessor_seq!=COALESCE((SELECT activation_seq FROM v2_shadow_current_policies WHERE enrollment_id=NEW.enrollment_id),0)
  OR EXISTS(SELECT 1 FROM v2_shadow_current_policies WHERE enrollment_id=NEW.enrollment_id AND state='closed')
  OR EXISTS(SELECT 1 FROM v2_shadow_generations WHERE enrollment_id=NEW.enrollment_id AND state='reserved')
  OR NOT EXISTS (
    SELECT 1 FROM v2_archive_sink_inventory s JOIN v2_shadow_enrollments e ON e.enrollment_id=NEW.enrollment_id
    WHERE s.sink_id=NEW.sink_id AND s.account_id=NEW.account_id AND s.endpoint_generation=NEW.endpoint_generation
      AND s.physical_destination_key=NEW.physical_destination_key AND s.capability_revision=NEW.capability_revision
      AND s.status='active' AND s.authority_class='authoritative_backup' AND s.transport_class='cloud_api'
      AND s.carrenc1_supported=1 AND s.uses_managed_third_party_issuer=0 AND s.max_encoded_pack_bytes>=NEW.max_encoded_object_bytes
      AND json_extract(s.tags_json,'$.cf_provider_kind')='google_drive'
      AND json_extract(s.tags_json,'$.cf_drive_id')=NEW.drive_id
      AND json_extract(s.tags_json,'$.cf_root_folder_id')=NEW.root_folder_id
      AND json_extract(s.tags_json,'$.cf_object_prefix')=NEW.object_prefix
      AND json_extract(s.tags_json,'$.cf_upload_grant_id')=NEW.grant_id
      AND json_extract(s.tags_json,'$.cf_policy_allows_lookup_verify')='true'
      AND instr(','||replace(json_extract(s.tags_json,'$.cf_lookup_verify_datasets'),' ','')||',',','||e.dataset_id||',')>0
      AND s.observed_at_ms<=NEW.activated_at_ms
      AND s.observed_at_ms+min(s.observation_ttl_ms,86400000)>NEW.activated_at_ms
  ) OR EXISTS (
    SELECT 1 FROM v2_shadow_policy_activations a
    WHERE a.enrollment_id!=NEW.enrollment_id AND a.account_id=NEW.account_id
      AND a.drive_id=NEW.drive_id AND a.root_folder_id=NEW.root_folder_id
      AND (instr(a.object_prefix,NEW.object_prefix)=1 OR instr(NEW.object_prefix,a.object_prefix)=1)
  ) OR ABS(NEW.activated_at_ms-CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))>60000
BEGIN SELECT RAISE(ABORT,'shadow activation requires approved exact scope, fresh verified inventory and activation CAS'); END;

CREATE TRIGGER v2_shadow_current_policy_birth BEFORE INSERT ON v2_shadow_current_policies
WHEN NEW.revision!=1 OR NEW.activation_seq!=1 OR NEW.state!='active'
BEGIN SELECT RAISE(ABORT,'shadow current policy must start at first activation'); END;
CREATE TRIGGER v2_shadow_current_policy_cas BEFORE UPDATE ON v2_shadow_current_policies
WHEN NEW.enrollment_id!=OLD.enrollment_id OR NEW.revision!=OLD.revision+1 OR NEW.updated_at_ms<OLD.updated_at_ms
 OR OLD.state='closed' OR NEW.activation_seq NOT IN (OLD.activation_seq,OLD.activation_seq+1)
 OR (NEW.activation_seq!=OLD.activation_seq AND (NEW.state!='active' OR NOT EXISTS (
   SELECT 1 FROM v2_shadow_policy_activations a WHERE a.enrollment_id=NEW.enrollment_id
     AND a.activation_seq=NEW.activation_seq AND a.predecessor_seq=OLD.activation_seq)))
BEGIN SELECT RAISE(ABORT,'shadow current activation requires monotonic CAS'); END;
CREATE TRIGGER v2_shadow_capability_birth BEFORE INSERT ON v2_shadow_capabilities
WHEN NEW.revision!=1 OR NOT EXISTS(SELECT 1 FROM v2_shadow_current_policies c WHERE c.enrollment_id=NEW.enrollment_id AND c.activation_seq=NEW.activation_seq)
BEGIN SELECT RAISE(ABORT,'shadow capability requires exact current activation'); END;
CREATE TRIGGER v2_shadow_capability_cas BEFORE UPDATE ON v2_shadow_capabilities
WHEN NEW.enrollment_id!=OLD.enrollment_id OR NEW.revision!=OLD.revision+1 OR NEW.updated_at_ms<OLD.updated_at_ms
 OR NOT EXISTS(SELECT 1 FROM v2_shadow_current_policies c WHERE c.enrollment_id=NEW.enrollment_id AND c.activation_seq=NEW.activation_seq)
BEGIN SELECT RAISE(ABORT,'shadow capability requires revision CAS'); END;

-- Registered segment batches have no task_members rows: their immutable
-- segment receipt set is the membership. Match the exact result/obligation
-- and materialization attempt, complete member count and logical byte sum.
-- Neither discovery nor acceptance timestamps participate in the boundary.
CREATE VIEW v2_shadow_accepted_pairs AS
SELECT r.stream_id,r.receipt_key,r.receipt_sha256_hex,r.batch_task_id,
       m.attempt AS materialization_attempt,m.receipt_sha256_hex AS materialization_receipt_sha256_hex
FROM segment_stream_receipts r
JOIN segment_stream_sources s USING(stream_id)
JOIN tasks t ON t.task_id=r.batch_task_id AND t.dataset=s.dataset_id
JOIN task_materialization_receipts m ON m.task_id=t.task_id AND m.attempt=t.attempt_count
JOIN materialization_obligations o ON o.task_id=m.task_id AND o.attempt=m.attempt
JOIN task_attempt_results x ON x.task_id=m.task_id AND x.attempt=m.attempt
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

CREATE TABLE v2_shadow_baseline_members (
    enrollment_id TEXT NOT NULL REFERENCES v2_shadow_enrollments(enrollment_id),
    member_ordinal INTEGER NOT NULL CHECK(member_ordinal>0),
    stream_id TEXT NOT NULL,
    receipt_key TEXT NOT NULL,
    receipt_sha256_hex TEXT NOT NULL CHECK(length(receipt_sha256_hex)=64 AND receipt_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    batch_task_id TEXT NOT NULL,
    materialization_attempt INTEGER NOT NULL CHECK(materialization_attempt>0),
    materialization_receipt_sha256_hex TEXT NOT NULL CHECK(length(materialization_receipt_sha256_hex)=64 AND materialization_receipt_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    PRIMARY KEY(enrollment_id,member_ordinal),
    UNIQUE(enrollment_id,stream_id,receipt_key)
) STRICT, WITHOUT ROWID;

CREATE TABLE v2_shadow_baseline_captures (
    enrollment_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_enrollments(enrollment_id),
    member_count INTEGER NOT NULL CHECK(member_count BETWEEN 0 AND 4096),
    captured_at_ms INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE v2_shadow_baseline_pages (
    enrollment_id TEXT NOT NULL REFERENCES v2_shadow_baseline_captures(enrollment_id),
    page_seq INTEGER NOT NULL CHECK(page_seq>0),
    first_member_ordinal INTEGER NOT NULL CHECK(first_member_ordinal>0),
    member_count INTEGER NOT NULL CHECK(member_count BETWEEN 1 AND 256),
    page_sha256_hex TEXT NOT NULL CHECK(length(page_sha256_hex)=64 AND page_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    sealed_at_ms INTEGER NOT NULL,
    PRIMARY KEY(enrollment_id,page_seq)
) STRICT, WITHOUT ROWID;

CREATE TABLE v2_shadow_baseline_seals (
    enrollment_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_baseline_captures(enrollment_id),
    member_count INTEGER NOT NULL CHECK(member_count BETWEEN 0 AND 4096),
    page_count INTEGER NOT NULL CHECK(page_count>=0),
    ordered_root_sha256_hex TEXT NOT NULL CHECK(length(ordered_root_sha256_hex)=64 AND ordered_root_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    sealed_at_ms INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TRIGGER v2_shadow_baseline_member_guard BEFORE INSERT ON v2_shadow_baseline_members
WHEN EXISTS(SELECT 1 FROM v2_shadow_baseline_captures WHERE enrollment_id=NEW.enrollment_id)
 OR NOT EXISTS(SELECT 1 FROM v2_shadow_enrollments e JOIN v2_shadow_policy_activations a USING(enrollment_id)
   WHERE e.enrollment_id=NEW.enrollment_id AND a.activation_seq=1
   AND e.stream_id=NEW.stream_id AND NEW.member_ordinal<=e.max_baseline_pairs)
 OR NOT EXISTS(SELECT 1 FROM v2_shadow_accepted_pairs p WHERE p.stream_id=NEW.stream_id AND p.receipt_key=NEW.receipt_key
   AND p.receipt_sha256_hex=NEW.receipt_sha256_hex AND p.batch_task_id=NEW.batch_task_id AND p.materialization_attempt=NEW.materialization_attempt
   AND p.materialization_receipt_sha256_hex=NEW.materialization_receipt_sha256_hex)
BEGIN SELECT RAISE(ABORT,'shadow baseline closed or activation capture overflow'); END;

CREATE TRIGGER v2_shadow_capture_guard BEFORE INSERT ON v2_shadow_baseline_captures
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_policy_activations a WHERE a.enrollment_id=NEW.enrollment_id AND a.activation_seq=1 AND a.activated_at_ms=NEW.captured_at_ms)
 OR NEW.member_count!=(SELECT COUNT(*) FROM v2_shadow_baseline_members WHERE enrollment_id=NEW.enrollment_id)
BEGIN SELECT RAISE(ABORT,'shadow capture must bind atomic first activation'); END;

CREATE TRIGGER v2_shadow_activation_capture AFTER INSERT ON v2_shadow_policy_activations
WHEN NEW.activation_seq=1
BEGIN
    INSERT INTO v2_shadow_baseline_members
    SELECT NEW.enrollment_id,row_number() OVER(ORDER BY p.stream_id,p.receipt_key),
           p.stream_id,p.receipt_key,p.receipt_sha256_hex,p.batch_task_id,p.materialization_attempt,p.materialization_receipt_sha256_hex
    FROM (SELECT pairs.* FROM v2_shadow_accepted_pairs pairs JOIN v2_shadow_enrollments e ON e.stream_id=pairs.stream_id
      WHERE e.enrollment_id=NEW.enrollment_id ORDER BY pairs.stream_id,pairs.receipt_key
      LIMIT (SELECT max_baseline_pairs+1 FROM v2_shadow_enrollments WHERE enrollment_id=NEW.enrollment_id)) p
    ORDER BY p.stream_id,p.receipt_key;
    INSERT INTO v2_shadow_baseline_captures
    SELECT NEW.enrollment_id,COUNT(*),NEW.activated_at_ms FROM v2_shadow_baseline_members WHERE enrollment_id=NEW.enrollment_id;
    INSERT INTO v2_shadow_current_policies VALUES(NEW.enrollment_id,1,1,'active',NEW.actor,NEW.audit_reason,NEW.activated_at_ms);
END;

CREATE TRIGGER v2_shadow_activation_advance AFTER INSERT ON v2_shadow_policy_activations
WHEN NEW.activation_seq>1
BEGIN
    UPDATE v2_shadow_current_policies SET activation_seq=NEW.activation_seq,revision=revision+1,
      state='active',actor=NEW.actor,audit_reason=NEW.audit_reason,updated_at_ms=NEW.activated_at_ms
    WHERE enrollment_id=NEW.enrollment_id AND activation_seq=NEW.predecessor_seq;
END;

CREATE TRIGGER v2_shadow_baseline_page_guard BEFORE INSERT ON v2_shadow_baseline_pages
WHEN EXISTS(SELECT 1 FROM v2_shadow_baseline_seals WHERE enrollment_id=NEW.enrollment_id)
 OR NEW.page_seq!=1+COALESCE((SELECT page_seq FROM v2_shadow_baseline_pages WHERE enrollment_id=NEW.enrollment_id ORDER BY page_seq DESC LIMIT 1),0)
 OR NEW.first_member_ordinal!=1+COALESCE((SELECT sum(member_count) FROM v2_shadow_baseline_pages WHERE enrollment_id=NEW.enrollment_id),0)
 OR NOT EXISTS(SELECT 1 FROM v2_shadow_baseline_captures c WHERE c.enrollment_id=NEW.enrollment_id AND NEW.sealed_at_ms>=c.captured_at_ms
   AND NEW.first_member_ordinal+NEW.member_count-1<=c.member_count)
BEGIN SELECT RAISE(ABORT,'shadow baseline seal pages must cover captured rows in order'); END;

CREATE TRIGGER v2_shadow_baseline_seal_guard BEFORE INSERT ON v2_shadow_baseline_seals
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_baseline_captures c WHERE c.enrollment_id=NEW.enrollment_id
   AND c.member_count=NEW.member_count AND c.captured_at_ms<=NEW.sealed_at_ms)
 OR NEW.page_count!=(SELECT COUNT(*) FROM v2_shadow_baseline_pages WHERE enrollment_id=NEW.enrollment_id)
 OR NEW.member_count!=COALESCE((SELECT SUM(member_count) FROM v2_shadow_baseline_pages WHERE enrollment_id=NEW.enrollment_id),0)
 OR EXISTS(SELECT 1 FROM v2_shadow_baseline_pages p WHERE p.enrollment_id=NEW.enrollment_id AND p.sealed_at_ms>NEW.sealed_at_ms)
BEGIN SELECT RAISE(ABORT,'shadow baseline seal requires complete ordered captured population'); END;

CREATE TABLE v2_shadow_intake (
    intake_seq INTEGER PRIMARY KEY AUTOINCREMENT,
    enrollment_id TEXT NOT NULL REFERENCES v2_shadow_baseline_seals(enrollment_id),
    stream_id TEXT NOT NULL,
    receipt_key TEXT NOT NULL,
    receipt_sha256_hex TEXT NOT NULL CHECK(length(receipt_sha256_hex)=64 AND receipt_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    batch_task_id TEXT NOT NULL,
    materialization_attempt INTEGER NOT NULL CHECK(materialization_attempt>0),
    materialization_receipt_sha256_hex TEXT NOT NULL CHECK(length(materialization_receipt_sha256_hex)=64 AND materialization_receipt_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    admitted_at_ms INTEGER NOT NULL,
    UNIQUE(enrollment_id,stream_id,receipt_key),
    UNIQUE(enrollment_id,intake_seq)
) STRICT;
CREATE INDEX v2_shadow_intake_selection ON v2_shadow_intake(enrollment_id,intake_seq);

CREATE TRIGGER v2_shadow_intake_guard BEFORE INSERT ON v2_shadow_intake
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_current_policies c JOIN v2_shadow_capabilities cap USING(enrollment_id,activation_seq)
   JOIN v2_shadow_enrollments e USING(enrollment_id) JOIN v2_shadow_baseline_seals b USING(enrollment_id)
   WHERE e.enrollment_id=NEW.enrollment_id AND e.stream_id=NEW.stream_id AND c.state='active' AND cap.admission_enabled=1)
 OR EXISTS(SELECT 1 FROM v2_shadow_baseline_members b WHERE b.enrollment_id=NEW.enrollment_id AND b.stream_id=NEW.stream_id AND b.receipt_key=NEW.receipt_key)
 OR NOT EXISTS(SELECT 1 FROM v2_shadow_accepted_pairs p WHERE p.stream_id=NEW.stream_id AND p.receipt_key=NEW.receipt_key
   AND p.receipt_sha256_hex=NEW.receipt_sha256_hex AND p.batch_task_id=NEW.batch_task_id
   AND p.materialization_attempt=NEW.materialization_attempt AND p.materialization_receipt_sha256_hex=NEW.materialization_receipt_sha256_hex)
BEGIN SELECT RAISE(ABORT,'shadow intake requires sealed baseline anti-join and exact accepted receipt pair'); END;
CREATE TRIGGER v2_shadow_intake_monotonic AFTER INSERT ON v2_shadow_intake
WHEN NEW.intake_seq<=0 OR NEW.intake_seq!=(SELECT intake_seq FROM v2_shadow_intake ORDER BY intake_seq DESC LIMIT 1)
BEGIN SELECT RAISE(ABORT,'shadow intake sequence must advance'); END;

-- A reservation ID, unlike the committed sequence, is never reused.
CREATE TABLE v2_shadow_generations (
    reservation_id TEXT PRIMARY KEY NOT NULL CHECK(length(reservation_id) BETWEEN 1 AND 128),
    enrollment_id TEXT NOT NULL REFERENCES v2_shadow_enrollments(enrollment_id),
    archive_id TEXT NOT NULL,
    generation_seq INTEGER NOT NULL CHECK(generation_seq BETWEEN 1 AND 9007199254740991),
    activation_seq INTEGER NOT NULL,
    predecessor_reservation_id TEXT REFERENCES v2_shadow_generations(reservation_id),
    predecessor_checkpoint_sha256 TEXT NOT NULL CHECK(length(predecessor_checkpoint_sha256)=64 AND predecessor_checkpoint_sha256 NOT GLOB '*[^0-9a-f]*'),
    kind TEXT NOT NULL CHECK(kind IN ('ordinary','successor_repair')),
    repair_incident_id TEXT REFERENCES v2_shadow_loss_incidents(incident_id),
    state TEXT NOT NULL CHECK(state IN ('reserved','committed','abandoned')),
    reserved_checkpoint_sha256 TEXT NOT NULL CHECK(length(reserved_checkpoint_sha256)=64 AND reserved_checkpoint_sha256 NOT GLOB '*[^0-9a-f]*'),
    namespace_root_sha256 TEXT NOT NULL CHECK(length(namespace_root_sha256)=64 AND namespace_root_sha256 NOT GLOB '*[^0-9a-f]*'),
    logical_membership_root_sha256 TEXT NOT NULL CHECK(length(logical_membership_root_sha256)=64 AND logical_membership_root_sha256 NOT GLOB '*[^0-9a-f]*'),
    planned_stored_bytes INTEGER NOT NULL CHECK(planned_stored_bytes BETWEEN 1 AND 2147483648),
    planned_r2_footprint_bytes INTEGER NOT NULL CHECK(planned_r2_footprint_bytes BETWEEN 4194417 AND 5368709120),
    expected_capacity_revision INTEGER NOT NULL CHECK(expected_capacity_revision>=0),
    planned_object_count INTEGER NOT NULL CHECK(planned_object_count BETWEEN 2 AND 24),
    max_ordinal_bytes INTEGER NOT NULL CHECK(max_ordinal_bytes BETWEEN 1 AND 1073741824),
    reserved_at_ms INTEGER NOT NULL CHECK(reserved_at_ms>0),
    terminal_at_ms INTEGER,
    terminal_reason TEXT CHECK(terminal_reason IN ('committed','repair_preemption','missing_source','operator_abandonment','reconciled_failure')),
    terminal_incident_id TEXT REFERENCES v2_shadow_loss_incidents(incident_id),
    terminal_audit_reason TEXT,
    operation_id TEXT NOT NULL UNIQUE,
    request_sha256_hex TEXT NOT NULL CHECK(length(request_sha256_hex)=64 AND request_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    actor TEXT NOT NULL CHECK(length(trim(actor))>0),
    audit_reason TEXT NOT NULL CHECK(length(trim(audit_reason)) BETWEEN 8 AND 512),
    UNIQUE(archive_id,reservation_id,generation_seq),
    FOREIGN KEY(enrollment_id,activation_seq) REFERENCES v2_shadow_policy_activations(enrollment_id,activation_seq),
    CHECK(planned_r2_footprint_bytes<=2*planned_stored_bytes+1073741824),
    CHECK((kind='ordinary' AND repair_incident_id IS NULL) OR (kind='successor_repair' AND repair_incident_id IS NOT NULL)),
    CHECK((state='reserved' AND terminal_at_ms IS NULL AND terminal_reason IS NULL AND terminal_incident_id IS NULL AND terminal_audit_reason IS NULL)
       OR (state!='reserved' AND terminal_at_ms IS NOT NULL AND terminal_at_ms>=reserved_at_ms AND terminal_reason IS NOT NULL
           AND terminal_audit_reason IS NOT NULL AND length(trim(terminal_audit_reason)) BETWEEN 8 AND 512
           AND ((state='committed' AND terminal_reason='committed') OR (state='abandoned' AND terminal_reason!='committed'))
           AND ((terminal_reason='repair_preemption')=(terminal_incident_id IS NOT NULL))))
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX v2_shadow_one_live_reservation ON v2_shadow_generations(archive_id) WHERE state='reserved';
CREATE UNIQUE INDEX v2_shadow_one_committed_sequence ON v2_shadow_generations(archive_id,generation_seq) WHERE state='committed';

CREATE TABLE v2_shadow_heads (
    archive_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_enrollments(archive_id),
    generation_seq INTEGER NOT NULL CHECK(generation_seq>=0),
    reservation_id TEXT REFERENCES v2_shadow_generations(reservation_id),
    checkpoint_sha256 TEXT NOT NULL CHECK(length(checkpoint_sha256)=64 AND checkpoint_sha256 NOT GLOB '*[^0-9a-f]*'),
    CHECK((generation_seq=0 AND reservation_id IS NULL AND checkpoint_sha256=printf('%064d',0))
       OR (generation_seq>0 AND reservation_id IS NOT NULL))
) STRICT, WITHOUT ROWID;

CREATE TABLE v2_shadow_integrity_holds (
    enrollment_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_enrollments(enrollment_id),
    revision INTEGER NOT NULL CHECK(revision>=0),
    open_incidents INTEGER NOT NULL CHECK(open_incidents>=0),
    drill_hold INTEGER NOT NULL CHECK(drill_hold IN (0,1)),
    updated_at_ms INTEGER NOT NULL,
    audit_reason TEXT NOT NULL CHECK(length(trim(audit_reason)) BETWEEN 8 AND 512)
) STRICT, WITHOUT ROWID;

CREATE TABLE v2_shadow_loss_incidents (
    incident_id TEXT PRIMARY KEY NOT NULL,
    enrollment_id TEXT NOT NULL REFERENCES v2_shadow_enrollments(enrollment_id),
    affected_reservation_id TEXT NOT NULL REFERENCES v2_shadow_generations(reservation_id),
    affected_proof_id TEXT REFERENCES v2_shadow_proofs(proof_id),
    ordinal TEXT,
    kind TEXT NOT NULL CHECK(kind IN ('committed_loss','precommit_loss')),
    lost_before_qualification INTEGER NOT NULL CHECK(lost_before_qualification IN (0,1)),
    evidence_sha256_hex TEXT NOT NULL CHECK(length(evidence_sha256_hex)=64 AND evidence_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    confirmed_at_ms INTEGER NOT NULL CHECK(confirmed_at_ms>0),
    actor TEXT NOT NULL CHECK(length(trim(actor))>0),
    audit_reason TEXT NOT NULL CHECK(length(trim(audit_reason)) BETWEEN 8 AND 512),
    CHECK((kind='committed_loss' AND affected_proof_id IS NOT NULL)
       OR (kind='precommit_loss' AND affected_proof_id IS NULL AND ordinal IS NOT NULL AND lost_before_qualification=0))
) STRICT, WITHOUT ROWID;
CREATE INDEX v2_shadow_incident_archive ON v2_shadow_loss_incidents(enrollment_id,affected_reservation_id);

CREATE TABLE v2_shadow_incident_resolutions (
    incident_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_loss_incidents(incident_id),
    replacement_reservation_id TEXT NOT NULL REFERENCES v2_shadow_generations(reservation_id),
    evidence_sha256_hex TEXT NOT NULL CHECK(length(evidence_sha256_hex)=64 AND evidence_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    resolved_at_ms INTEGER NOT NULL,
    actor TEXT NOT NULL CHECK(length(trim(actor))>0),
    audit_reason TEXT NOT NULL CHECK(length(trim(audit_reason)) BETWEEN 8 AND 512)
) STRICT, WITHOUT ROWID;

-- A successor may advance despite its parent's committed loss, but never
-- prove or commit through an unresolved loss of its own reserved objects.
CREATE VIEW v2_shadow_open_precommit_losses AS
SELECT i.affected_reservation_id AS reservation_id,i.ordinal,i.incident_id
FROM v2_shadow_loss_incidents i WHERE i.kind='precommit_loss'
 AND NOT EXISTS(SELECT 1 FROM v2_shadow_incident_resolutions r WHERE r.incident_id=i.incident_id);

CREATE TRIGGER v2_shadow_enrollment_init AFTER INSERT ON v2_shadow_enrollments
BEGIN
    INSERT INTO v2_shadow_heads VALUES(NEW.archive_id,0,NULL,printf('%064d',0));
    INSERT INTO v2_shadow_integrity_holds VALUES(NEW.enrollment_id,0,0,0,NEW.created_at_ms,NEW.audit_reason);
END;

CREATE TRIGGER v2_shadow_head_birth BEFORE INSERT ON v2_shadow_heads
WHEN NEW.generation_seq!=0
BEGIN SELECT RAISE(ABORT,'shadow head must begin empty'); END;
CREATE TRIGGER v2_shadow_head_cas BEFORE UPDATE ON v2_shadow_heads
WHEN NEW.archive_id!=OLD.archive_id OR NEW.generation_seq!=OLD.generation_seq+1 OR NOT EXISTS(
    SELECT 1 FROM v2_shadow_generations g WHERE g.archive_id=NEW.archive_id AND g.generation_seq=NEW.generation_seq
      AND g.reservation_id=NEW.reservation_id AND g.state='committed' AND g.reserved_checkpoint_sha256=NEW.checkpoint_sha256
      AND g.predecessor_reservation_id IS OLD.reservation_id AND g.predecessor_checkpoint_sha256=OLD.checkpoint_sha256)
BEGIN SELECT RAISE(ABORT,'shadow head requires exact next committed predecessor CAS'); END;

CREATE TRIGGER v2_shadow_integrity_hold_birth BEFORE INSERT ON v2_shadow_integrity_holds
WHEN NEW.revision!=0 OR NEW.open_incidents!=0 OR NEW.drill_hold!=0
BEGIN SELECT RAISE(ABORT,'shadow integrity hold starts empty'); END;
CREATE TRIGGER v2_shadow_integrity_hold_cas BEFORE UPDATE ON v2_shadow_integrity_holds
WHEN NEW.enrollment_id!=OLD.enrollment_id OR NEW.revision!=OLD.revision+1 OR NEW.updated_at_ms<OLD.updated_at_ms
 OR NEW.open_incidents!=(SELECT COUNT(*) FROM v2_shadow_loss_incidents i WHERE i.enrollment_id=NEW.enrollment_id
    AND NOT EXISTS(SELECT 1 FROM v2_shadow_incident_resolutions r WHERE r.incident_id=i.incident_id))
BEGIN SELECT RAISE(ABORT,'shadow integrity hold requires exact unresolved incident count and revision CAS'); END;

CREATE TABLE v2_shadow_abandonment_intents (
    reservation_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_generations(reservation_id),
    reason TEXT NOT NULL CHECK(reason IN ('repair_preemption','missing_source','operator_abandonment','reconciled_failure')),
    incident_id TEXT REFERENCES v2_shadow_loss_incidents(incident_id),
    fenced_at_ms INTEGER NOT NULL,
    actor TEXT NOT NULL CHECK(length(trim(actor))>0),
    audit_reason TEXT NOT NULL CHECK(length(trim(audit_reason)) BETWEEN 8 AND 512),
    CHECK((reason='repair_preemption')=(incident_id IS NOT NULL))
) STRICT, WITHOUT ROWID;
CREATE TABLE v2_shadow_abandonment_reconciliations (
    reservation_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_abandonment_intents(reservation_id),
    reconciliation_sha256_hex TEXT NOT NULL CHECK(length(reconciliation_sha256_hex)=64 AND reconciliation_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    reconciled_at_ms INTEGER NOT NULL,
    actor TEXT NOT NULL CHECK(length(trim(actor))>0),
    audit_reason TEXT NOT NULL CHECK(length(trim(audit_reason)) BETWEEN 8 AND 512)
) STRICT, WITHOUT ROWID;

CREATE TRIGGER v2_shadow_incident_guard BEFORE INSERT ON v2_shadow_loss_incidents
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_generations g WHERE g.reservation_id=NEW.affected_reservation_id AND g.enrollment_id=NEW.enrollment_id
   AND ((NEW.kind='committed_loss' AND g.state='committed' AND NEW.confirmed_at_ms>=g.terminal_at_ms AND EXISTS(SELECT 1 FROM v2_shadow_proofs p WHERE p.reservation_id=g.reservation_id AND p.proof_id=NEW.affected_proof_id))
     OR (NEW.kind='precommit_loss' AND g.state='reserved' AND EXISTS(SELECT 1 FROM v2_shadow_object_plan p WHERE p.reservation_id=g.reservation_id AND p.ordinal=NEW.ordinal))))
 OR EXISTS(SELECT 1 FROM v2_shadow_loss_incidents i WHERE i.enrollment_id=NEW.enrollment_id
    AND i.affected_reservation_id=NEW.affected_reservation_id AND i.kind=NEW.kind AND i.ordinal IS NEW.ordinal
    AND NOT EXISTS(SELECT 1 FROM v2_shadow_incident_resolutions r WHERE r.incident_id=i.incident_id))
 OR ABS(NEW.confirmed_at_ms-CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))>60000
BEGIN SELECT RAISE(ABORT,'shadow incident requires exact confirmed affected authority'); END;

CREATE TRIGGER v2_shadow_incident_open AFTER INSERT ON v2_shadow_loss_incidents
BEGIN
    UPDATE v2_shadow_integrity_holds SET open_incidents=open_incidents+1,revision=revision+1,
      updated_at_ms=max(updated_at_ms,NEW.confirmed_at_ms),audit_reason=NEW.audit_reason WHERE enrollment_id=NEW.enrollment_id;
    INSERT INTO v2_shadow_abandonment_intents
    SELECT g.reservation_id,'repair_preemption',NEW.incident_id,max(NEW.confirmed_at_ms,g.reserved_at_ms),NEW.actor,NEW.audit_reason
    FROM v2_shadow_generations g WHERE g.enrollment_id=NEW.enrollment_id AND g.state='reserved' AND g.kind='ordinary'
      AND NEW.kind='committed_loss' AND NOT EXISTS(SELECT 1 FROM v2_shadow_abandonment_intents a WHERE a.reservation_id=g.reservation_id);
END;

CREATE TRIGGER v2_shadow_incident_close AFTER INSERT ON v2_shadow_incident_resolutions
BEGIN
    UPDATE v2_shadow_integrity_holds SET open_incidents=open_incidents-1,revision=revision+1,
      updated_at_ms=max(updated_at_ms,NEW.resolved_at_ms),audit_reason=NEW.audit_reason
    WHERE enrollment_id=(SELECT enrollment_id FROM v2_shadow_loss_incidents WHERE incident_id=NEW.incident_id);
END;

CREATE TRIGGER v2_shadow_abandonment_intent_guard BEFORE INSERT ON v2_shadow_abandonment_intents
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_generations g WHERE g.reservation_id=NEW.reservation_id AND g.state='reserved'
  AND NEW.fenced_at_ms>=g.reserved_at_ms AND (NEW.reason!='repair_preemption' OR (g.kind='ordinary' AND EXISTS(
    SELECT 1 FROM v2_shadow_loss_incidents i WHERE i.incident_id=NEW.incident_id AND i.enrollment_id=g.enrollment_id
      AND i.kind='committed_loss' AND NOT EXISTS(SELECT 1 FROM v2_shadow_incident_resolutions c WHERE c.incident_id=i.incident_id)))))
BEGIN SELECT RAISE(ABORT,'shadow abandonment requires live fenced reservation and exact preemption incident'); END;
CREATE TRIGGER v2_shadow_abandonment_reconcile_guard BEFORE INSERT ON v2_shadow_abandonment_reconciliations
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_abandonment_intents a JOIN v2_shadow_generations g USING(reservation_id)
  WHERE a.reservation_id=NEW.reservation_id AND g.state='reserved' AND NEW.reconciled_at_ms>=a.fenced_at_ms)
BEGIN SELECT RAISE(ABORT,'shadow abandonment reconciliation requires fenced live reservation'); END;

CREATE VIEW v2_shadow_live_reservations AS
SELECT g.* FROM v2_shadow_generations g JOIN v2_shadow_current_policies c USING(enrollment_id,activation_seq)
JOIN v2_shadow_capabilities cap USING(enrollment_id,activation_seq)
JOIN v2_shadow_integrity_holds h USING(enrollment_id)
WHERE g.state='reserved' AND c.state IN ('active','paused')
 AND NOT EXISTS(SELECT 1 FROM v2_shadow_abandonment_intents a WHERE a.reservation_id=g.reservation_id)
 AND ((g.kind='ordinary' AND h.open_incidents=0 AND h.drill_hold=0)
      OR (g.kind='successor_repair' AND cap.wave=2 AND cap.repair_enabled=1));

CREATE TRIGGER v2_shadow_reservation_guard BEFORE INSERT ON v2_shadow_generations
WHEN NEW.state!='reserved' OR NOT EXISTS(
    SELECT 1 FROM v2_shadow_enrollments e JOIN v2_shadow_current_policies c USING(enrollment_id)
    JOIN v2_shadow_policy_activations a USING(enrollment_id,activation_seq)
    JOIN v2_shadow_capabilities cap USING(enrollment_id,activation_seq)
    JOIN v2_shadow_baseline_seals b USING(enrollment_id)
    JOIN v2_shadow_heads h ON h.archive_id=e.archive_id
    JOIN v2_shadow_integrity_holds i USING(enrollment_id)
    WHERE e.enrollment_id=NEW.enrollment_id AND e.archive_id=NEW.archive_id
      AND c.state='active' AND c.activation_seq=NEW.activation_seq
      AND NEW.generation_seq=h.generation_seq+1 AND NEW.predecessor_reservation_id IS h.reservation_id
      AND NEW.predecessor_checkpoint_sha256=h.checkpoint_sha256
      AND NEW.planned_stored_bytes<=a.max_generation_stored_bytes AND NEW.planned_object_count<=a.max_generation_objects
      AND NEW.max_ordinal_bytes<=a.max_encoded_object_bytes
      AND ((NEW.kind='ordinary' AND cap.admission_enabled=1 AND i.open_incidents=0 AND i.drill_hold=0)
        OR (NEW.kind='successor_repair' AND cap.wave=2 AND cap.repair_enabled=1 AND EXISTS(
          SELECT 1 FROM v2_shadow_loss_incidents l WHERE l.incident_id=NEW.repair_incident_id AND l.enrollment_id=e.enrollment_id
          AND l.kind='committed_loss' AND NOT EXISTS(SELECT 1 FROM v2_shadow_incident_resolutions r WHERE r.incident_id=l.incident_id))))
) OR EXISTS(SELECT 1 FROM v2_shadow_generations WHERE archive_id=NEW.archive_id AND state='reserved')
BEGIN SELECT RAISE(ABORT,'shadow reservation requires current exact committed head, activation, sealed baseline and live capability'); END;

CREATE TABLE v2_shadow_windows (
    reservation_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_generations(reservation_id),
    source_manifest_sha256_hex TEXT NOT NULL CHECK(length(source_manifest_sha256_hex)=64 AND source_manifest_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    source_pin_sha256_hex TEXT NOT NULL CHECK(length(source_pin_sha256_hex)=64 AND source_pin_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    member_count INTEGER NOT NULL CHECK(member_count BETWEEN 1 AND 4096),
    layout_spec_ref TEXT NOT NULL,
    encoder_revision TEXT NOT NULL,
    retained_until_ms INTEGER NOT NULL,
    frozen_at_ms INTEGER NOT NULL CHECK(frozen_at_ms>0 AND retained_until_ms>frozen_at_ms)
) STRICT, WITHOUT ROWID;

CREATE TABLE v2_shadow_window_members (
    reservation_id TEXT NOT NULL REFERENCES v2_shadow_windows(reservation_id),
    intake_seq INTEGER NOT NULL REFERENCES v2_shadow_intake(intake_seq),
    member_ordinal INTEGER NOT NULL CHECK(member_ordinal>0),
    source_pin_sha256_hex TEXT NOT NULL CHECK(length(source_pin_sha256_hex)=64 AND source_pin_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    PRIMARY KEY(reservation_id,intake_seq),
    UNIQUE(reservation_id,member_ordinal)
) STRICT, WITHOUT ROWID;

CREATE TABLE v2_shadow_current_claims (
    intake_seq INTEGER PRIMARY KEY REFERENCES v2_shadow_intake(intake_seq),
    revision INTEGER NOT NULL CHECK(revision>=0),
    reservation_id TEXT,
    state TEXT NOT NULL CHECK(state IN ('pending','claimed','committed')),
    FOREIGN KEY(reservation_id,intake_seq) REFERENCES v2_shadow_window_members(reservation_id,intake_seq),
    CHECK((state='pending')=(reservation_id IS NULL))
) STRICT, WITHOUT ROWID;

CREATE TRIGGER v2_shadow_intake_claim_birth AFTER INSERT ON v2_shadow_intake
BEGIN INSERT INTO v2_shadow_current_claims VALUES(NEW.intake_seq,0,NULL,'pending'); END;
CREATE TRIGGER v2_shadow_claim_birth_guard BEFORE INSERT ON v2_shadow_current_claims
WHEN NEW.revision!=0 OR NEW.state!='pending'
BEGIN SELECT RAISE(ABORT,'shadow claim must start pending'); END;
CREATE TRIGGER v2_shadow_claim_cas BEFORE UPDATE ON v2_shadow_current_claims
WHEN NEW.intake_seq!=OLD.intake_seq OR NEW.revision!=OLD.revision+1 OR NOT (
  (OLD.state='pending' AND NEW.state='claimed' AND EXISTS(
    SELECT 1 FROM v2_shadow_window_members m JOIN v2_shadow_live_reservations g USING(reservation_id)
    WHERE m.reservation_id=NEW.reservation_id AND m.intake_seq=NEW.intake_seq AND g.kind='ordinary'))
  OR (OLD.state='claimed' AND EXISTS(SELECT 1 FROM v2_shadow_generations g WHERE g.reservation_id=OLD.reservation_id
     AND ((g.state='abandoned' AND NEW.state='pending') OR (g.state='committed' AND NEW.state='committed' AND NEW.reservation_id=OLD.reservation_id))))
)
BEGIN SELECT RAISE(ABORT,'shadow member claim requires exact monotonic reservation CAS'); END;
CREATE TRIGGER v2_shadow_window_guard BEFORE INSERT ON v2_shadow_windows
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_live_reservations g JOIN v2_shadow_policy_activations a USING(enrollment_id,activation_seq)
  WHERE g.reservation_id=NEW.reservation_id AND NEW.layout_spec_ref=json_extract(a.compiled_policy_json,'$.spec.layout_spec_ref'))
BEGIN SELECT RAISE(ABORT,'shadow window requires live frozen layout'); END;
CREATE TRIGGER v2_shadow_member_guard BEFORE INSERT ON v2_shadow_window_members
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_windows w JOIN v2_shadow_live_reservations g USING(reservation_id)
    JOIN v2_shadow_intake i ON i.intake_seq=NEW.intake_seq AND i.enrollment_id=g.enrollment_id
    JOIN v2_shadow_current_claims c USING(intake_seq)
    WHERE w.reservation_id=NEW.reservation_id AND g.kind='ordinary' AND c.state='pending'
      AND NEW.member_ordinal<=w.member_count
      AND NOT EXISTS(SELECT 1 FROM v2_shadow_generation_signing_keys k WHERE k.reservation_id=g.reservation_id))
 OR NEW.member_ordinal!=1+COALESCE((SELECT member_ordinal FROM v2_shadow_window_members WHERE reservation_id=NEW.reservation_id ORDER BY member_ordinal DESC LIMIT 1),0)
BEGIN SELECT RAISE(ABORT,'shadow members require unclaimed accepted intake and unsealed finite window'); END;
CREATE TRIGGER v2_shadow_member_claim AFTER INSERT ON v2_shadow_window_members
BEGIN UPDATE v2_shadow_current_claims SET reservation_id=NEW.reservation_id,state='claimed',revision=revision+1 WHERE intake_seq=NEW.intake_seq AND state='pending'; END;

CREATE TABLE v2_shadow_object_plan (
    reservation_id TEXT NOT NULL REFERENCES v2_shadow_generations(reservation_id),
    ordinal TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('data','recovery')),
    ordinal_index INTEGER NOT NULL CHECK(ordinal_index BETWEEN 0 AND 23),
    wire_version INTEGER NOT NULL CHECK(wire_version=4),
    plaintext_bytes INTEGER NOT NULL CHECK(plaintext_bytes BETWEEN 1 AND 1073741824),
    ciphertext_bytes INTEGER NOT NULL CHECK(ciphertext_bytes BETWEEN 1 AND 1073741824),
    plaintext_sha256_hex TEXT NOT NULL CHECK(length(plaintext_sha256_hex)=64 AND plaintext_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    frozen_manifest_sha256_hex TEXT NOT NULL CHECK(length(frozen_manifest_sha256_hex)=64 AND frozen_manifest_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    frame_manifest_digest_hex TEXT NOT NULL CHECK(length(frame_manifest_digest_hex)=64 AND frame_manifest_digest_hex NOT GLOB '*[^0-9a-f]*'),
    plan_binding_digest_hex TEXT NOT NULL CHECK(length(plan_binding_digest_hex)=64 AND plan_binding_digest_hex NOT GLOB '*[^0-9a-f]*'),
    first_member_ordinal INTEGER,
    member_count INTEGER,
    PRIMARY KEY(reservation_id,ordinal),
    CHECK(ordinal=( CASE role WHEN 'data' THEN 'D' ELSE 'R' END )||ordinal_index),
    CHECK((role='data' AND first_member_ordinal IS NOT NULL AND first_member_ordinal>=0 AND member_count IS NOT NULL AND member_count>0)
       OR (role='recovery' AND first_member_ordinal IS NULL AND member_count IS NULL)),
    -- CARRENC1 header 64, 16-byte tags, 1,048,560-byte plaintext frames.
    CHECK(ciphertext_bytes=64+plaintext_bytes+16*((plaintext_bytes+1048559)/1048560))
) STRICT, WITHOUT ROWID;

CREATE TABLE v2_shadow_generation_signing_keys (
    reservation_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_generations(reservation_id),
    signer_key_id TEXT NOT NULL CHECK(length(signer_key_id)>0),
    verifying_key_b64 TEXT NOT NULL CHECK(length(verifying_key_b64)=44),
    signed_checkpoint_b64 TEXT NOT NULL CHECK(length(signed_checkpoint_b64) BETWEEN 1 AND 65536),
    checkpoint_sha256_hex TEXT NOT NULL CHECK(length(checkpoint_sha256_hex)=64 AND checkpoint_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    physical_plan_root_sha256_hex TEXT NOT NULL CHECK(length(physical_plan_root_sha256_hex)=64 AND physical_plan_root_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    frozen_plan_digest_hex TEXT NOT NULL CHECK(length(frozen_plan_digest_hex)=64 AND frozen_plan_digest_hex NOT GLOB '*[^0-9a-f]*'),
    frozen_at_ms INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TRIGGER v2_shadow_plan_guard BEFORE INSERT ON v2_shadow_object_plan
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_live_reservations g WHERE g.reservation_id=NEW.reservation_id AND NEW.ciphertext_bytes<=g.max_ordinal_bytes
   AND g.planned_stored_bytes>=NEW.plaintext_bytes+COALESCE((SELECT SUM(plaintext_bytes) FROM v2_shadow_object_plan WHERE reservation_id=NEW.reservation_id),0)
   AND g.planned_object_count>(SELECT COUNT(*) FROM v2_shadow_object_plan WHERE reservation_id=NEW.reservation_id))
 OR EXISTS(SELECT 1 FROM v2_shadow_generation_signing_keys k WHERE k.reservation_id=NEW.reservation_id)
 OR NEW.ordinal_index!=(SELECT COUNT(*) FROM v2_shadow_object_plan WHERE reservation_id=NEW.reservation_id AND role=NEW.role)
 OR (NEW.role='data' AND EXISTS(SELECT 1 FROM v2_shadow_object_plan WHERE reservation_id=NEW.reservation_id AND role='recovery'))
 OR (NEW.role='data' AND NEW.first_member_ordinal!=COALESCE((SELECT SUM(member_count) FROM v2_shadow_object_plan WHERE reservation_id=NEW.reservation_id AND role='data'),0))
BEGIN SELECT RAISE(ABORT,'shadow object plan requires bounded canonical frozen D/R geometry'); END;

CREATE TRIGGER v2_shadow_signing_key_guard BEFORE INSERT ON v2_shadow_generation_signing_keys
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_live_reservations g JOIN v2_shadow_windows w USING(reservation_id)
    WHERE g.reservation_id=NEW.reservation_id AND g.reserved_checkpoint_sha256=NEW.checkpoint_sha256_hex
      AND g.planned_object_count=(SELECT COUNT(*) FROM v2_shadow_object_plan WHERE reservation_id=g.reservation_id)
      AND g.planned_stored_bytes=(SELECT SUM(plaintext_bytes) FROM v2_shadow_object_plan WHERE reservation_id=g.reservation_id)
      AND g.planned_r2_footprint_bytes=(SELECT SUM(plaintext_bytes+ciphertext_bytes) FROM v2_shadow_object_plan WHERE reservation_id=g.reservation_id)+4194416
      AND g.max_ordinal_bytes=(SELECT ciphertext_bytes FROM v2_shadow_object_plan WHERE reservation_id=g.reservation_id ORDER BY ciphertext_bytes DESC LIMIT 1)
      AND EXISTS(SELECT 1 FROM v2_shadow_object_plan WHERE reservation_id=g.reservation_id AND ordinal='D0')
      AND EXISTS(SELECT 1 FROM v2_shadow_object_plan WHERE reservation_id=g.reservation_id AND ordinal='R0')
      AND (g.kind='successor_repair' OR w.member_count=(SELECT COUNT(*) FROM v2_shadow_window_members WHERE reservation_id=g.reservation_id)))
BEGIN SELECT RAISE(ABORT,'shadow signing authority requires complete exact frozen window and D/R plan'); END;

CREATE TABLE v2_shadow_proofs (
    proof_id TEXT PRIMARY KEY NOT NULL,
    reservation_id TEXT NOT NULL UNIQUE REFERENCES v2_shadow_generations(reservation_id),
    checkpoint_sha256_hex TEXT NOT NULL CHECK(length(checkpoint_sha256_hex)=64 AND checkpoint_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    namespace_root_sha256_hex TEXT NOT NULL CHECK(length(namespace_root_sha256_hex)=64 AND namespace_root_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    replica_root_sha256_hex TEXT NOT NULL CHECK(length(replica_root_sha256_hex)=64 AND replica_root_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    authority_digest_hex TEXT NOT NULL CHECK(length(authority_digest_hex)=64 AND authority_digest_hex NOT GLOB '*[^0-9a-f]*'),
    sink_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    endpoint_generation TEXT NOT NULL,
    codec TEXT NOT NULL CHECK(codec='carrenc1'),
    verified_at_ms INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE v2_shadow_commit_attestations (
    reservation_id TEXT PRIMARY KEY NOT NULL REFERENCES v2_shadow_generations(reservation_id),
    proof_id TEXT NOT NULL UNIQUE REFERENCES v2_shadow_proofs(proof_id),
    signer_key_id TEXT NOT NULL,
    replica_manifest_b64 TEXT NOT NULL CHECK(length(replica_manifest_b64) BETWEEN 1 AND 262144),
    commit_attestation_b64 TEXT NOT NULL CHECK(length(commit_attestation_b64) BETWEEN 1 AND 65536),
    commit_attestation_sha256_hex TEXT NOT NULL CHECK(length(commit_attestation_sha256_hex)=64 AND commit_attestation_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    signature_b64 TEXT NOT NULL CHECK(length(signature_b64)=88),
    committed_at_ms INTEGER NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TRIGGER v2_shadow_proof_guard BEFORE INSERT ON v2_shadow_proofs
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_live_reservations g JOIN v2_shadow_generation_signing_keys k USING(reservation_id)
  JOIN v2_shadow_policy_activations a USING(enrollment_id,activation_seq)
  WHERE g.reservation_id=NEW.reservation_id AND g.reserved_checkpoint_sha256=NEW.checkpoint_sha256_hex
    AND g.namespace_root_sha256=NEW.namespace_root_sha256_hex AND a.sink_id=NEW.sink_id
    AND a.account_id=NEW.account_id AND a.endpoint_generation=NEW.endpoint_generation AND NEW.verified_at_ms>=g.reserved_at_ms)
 OR EXISTS(SELECT 1 FROM v2_shadow_open_precommit_losses i WHERE i.reservation_id=NEW.reservation_id)
 OR ABS(NEW.verified_at_ms-CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))>60000
BEGIN SELECT RAISE(ABORT,'shadow proof requires live signed reservation and exact verified Google scope'); END;

CREATE TRIGGER v2_shadow_attestation_guard BEFORE INSERT ON v2_shadow_commit_attestations
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_live_reservations g JOIN v2_shadow_proofs p USING(reservation_id)
   JOIN v2_shadow_generation_signing_keys k USING(reservation_id)
   WHERE g.reservation_id=NEW.reservation_id AND p.proof_id=NEW.proof_id AND k.signer_key_id=NEW.signer_key_id
     AND NEW.committed_at_ms>=p.verified_at_ms)
 OR EXISTS(SELECT 1 FROM v2_shadow_open_precommit_losses i WHERE i.reservation_id=NEW.reservation_id)
 OR ABS(NEW.committed_at_ms-CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))>60000
BEGIN SELECT RAISE(ABORT,'shadow commit attestation requires exact live signed proof'); END;

CREATE TRIGGER v2_shadow_generation_terminal_guard BEFORE UPDATE ON v2_shadow_generations
WHEN OLD.state!='reserved' OR NEW.state NOT IN ('committed','abandoned')
 OR NEW.reservation_id!=OLD.reservation_id OR NEW.enrollment_id!=OLD.enrollment_id OR NEW.archive_id!=OLD.archive_id
 OR NEW.generation_seq!=OLD.generation_seq OR NEW.activation_seq!=OLD.activation_seq
 OR NEW.predecessor_reservation_id IS NOT OLD.predecessor_reservation_id OR NEW.predecessor_checkpoint_sha256!=OLD.predecessor_checkpoint_sha256
 OR NEW.kind!=OLD.kind OR NEW.repair_incident_id IS NOT OLD.repair_incident_id
 OR NEW.reserved_checkpoint_sha256!=OLD.reserved_checkpoint_sha256 OR NEW.namespace_root_sha256!=OLD.namespace_root_sha256
 OR NEW.logical_membership_root_sha256!=OLD.logical_membership_root_sha256 OR NEW.planned_stored_bytes!=OLD.planned_stored_bytes
 OR NEW.planned_r2_footprint_bytes!=OLD.planned_r2_footprint_bytes OR NEW.expected_capacity_revision!=OLD.expected_capacity_revision
 OR NEW.planned_object_count!=OLD.planned_object_count OR NEW.max_ordinal_bytes!=OLD.max_ordinal_bytes OR NEW.reserved_at_ms!=OLD.reserved_at_ms
 OR NEW.operation_id!=OLD.operation_id OR NEW.request_sha256_hex!=OLD.request_sha256_hex OR NEW.actor!=OLD.actor OR NEW.audit_reason!=OLD.audit_reason
 OR ABS(NEW.terminal_at_ms-CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))>60000
 OR (NEW.state='committed' AND NOT EXISTS(
    SELECT 1 FROM v2_shadow_live_reservations g JOIN v2_shadow_commit_attestations c USING(reservation_id)
    JOIN v2_shadow_heads h USING(archive_id)
    WHERE g.reservation_id=OLD.reservation_id AND g.generation_seq=h.generation_seq+1 AND g.predecessor_reservation_id IS h.reservation_id
      AND g.predecessor_checkpoint_sha256=h.checkpoint_sha256 AND c.committed_at_ms=NEW.terminal_at_ms))
 OR (NEW.state='abandoned' AND NOT EXISTS(
    SELECT 1 FROM v2_shadow_abandonment_intents a JOIN v2_shadow_abandonment_reconciliations r USING(reservation_id)
    WHERE a.reservation_id=OLD.reservation_id AND a.reason=NEW.terminal_reason AND a.incident_id IS NEW.terminal_incident_id
      AND r.reconciled_at_ms<=NEW.terminal_at_ms))
BEGIN SELECT RAISE(ABORT,'shadow generation permits only audited reconciled abandonment or exact live commit CAS'); END;

CREATE TRIGGER v2_shadow_generation_commit AFTER UPDATE OF state ON v2_shadow_generations
WHEN NEW.state='committed'
BEGIN
    UPDATE v2_shadow_heads SET generation_seq=NEW.generation_seq,reservation_id=NEW.reservation_id,checkpoint_sha256=NEW.reserved_checkpoint_sha256
      WHERE archive_id=NEW.archive_id AND reservation_id IS NEW.predecessor_reservation_id;
    UPDATE v2_shadow_current_claims SET revision=revision+1,state='committed' WHERE reservation_id=NEW.reservation_id AND state='claimed';
END;
CREATE TRIGGER v2_shadow_generation_abandon AFTER UPDATE OF state ON v2_shadow_generations
WHEN NEW.state='abandoned'
BEGIN UPDATE v2_shadow_current_claims SET revision=revision+1,state='pending',reservation_id=NULL WHERE reservation_id=NEW.reservation_id AND state='claimed'; END;

-- No old guard is replaced. Reject the identity at every authoritative birth
-- or update, including attempts to manufacture an intermediate policy/owner.
CREATE TRIGGER v2_shadow_no_legacy_restore BEFORE INSERT ON recovery_verification_receipts
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE e.archive_id=NEW.archive_id)
 AND (NEW.receipt_kind!='key_backup_verified_receipt'
   OR (SELECT mode FROM crypto_keyring_cutover_state WHERE singleton=1)!='crypto_attested_only')
BEGIN SELECT RAISE(ABORT,'shadow identity requires isolated drill authority; only attested key escrow is shared'); END;
CREATE TRIGGER v2_shadow_no_legacy_dataset_policy_activations_insert BEFORE INSERT ON dataset_policy_activations
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE e.dataset_id=NEW.dataset_id OR e.archive_id=NEW.archive_id OR e.physical_root_slug=NEW.physical_root_slug)
BEGIN SELECT RAISE(ABORT,'shadow identity is excluded from legacy dataset_policy_activations authority'); END;
CREATE TRIGGER v2_shadow_no_legacy_dataset_policy_activations_update BEFORE UPDATE ON dataset_policy_activations
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE e.dataset_id=NEW.dataset_id OR e.archive_id=NEW.archive_id OR e.physical_root_slug=NEW.physical_root_slug)
BEGIN SELECT RAISE(ABORT,'shadow identity is excluded from legacy dataset_policy_activations authority'); END;
CREATE TRIGGER v2_shadow_no_legacy_dataset_active_policies_insert BEFORE INSERT ON dataset_active_policies
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE e.dataset_id=NEW.dataset_id OR e.archive_id=NEW.archive_id OR e.physical_root_slug=NEW.physical_root_slug)
BEGIN SELECT RAISE(ABORT,'shadow identity is excluded from legacy dataset_active_policies authority'); END;
CREATE TRIGGER v2_shadow_no_legacy_dataset_active_policies_update BEFORE UPDATE ON dataset_active_policies
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE e.dataset_id=NEW.dataset_id OR e.archive_id=NEW.archive_id OR e.physical_root_slug=NEW.physical_root_slug)
BEGIN SELECT RAISE(ABORT,'shadow identity is excluded from legacy dataset_active_policies authority'); END;
CREATE TRIGGER v2_shadow_no_legacy_dataset_tunable_configs_insert BEFORE INSERT ON dataset_tunable_configs
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE e.dataset_id=NEW.dataset_id)
BEGIN SELECT RAISE(ABORT,'shadow identity is excluded from legacy dataset_tunable_configs authority'); END;
CREATE TRIGGER v2_shadow_no_legacy_dataset_tunable_configs_update BEFORE UPDATE ON dataset_tunable_configs
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE e.dataset_id=NEW.dataset_id)
BEGIN SELECT RAISE(ABORT,'shadow identity is excluded from legacy dataset_tunable_configs authority'); END;
CREATE TRIGGER v2_shadow_no_legacy_archive_generations_v2_insert BEFORE INSERT ON archive_generations_v2
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE e.dataset_id=NEW.dataset_id OR e.archive_id=NEW.archive_id OR e.physical_root_slug=NEW.physical_root_slug)
BEGIN SELECT RAISE(ABORT,'shadow identity is excluded from legacy archive_generations_v2 authority'); END;
CREATE TRIGGER v2_shadow_no_legacy_archive_generations_v2_update BEFORE UPDATE ON archive_generations_v2
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE e.dataset_id=NEW.dataset_id OR e.archive_id=NEW.archive_id OR e.physical_root_slug=NEW.physical_root_slug)
BEGIN SELECT RAISE(ABORT,'shadow identity is excluded from legacy archive_generations_v2 authority'); END;
CREATE TRIGGER v2_shadow_no_legacy_replica_proofs_v2_insert BEFORE INSERT ON replica_proofs_v2
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE e.dataset_id=NEW.dataset_id OR e.physical_root_slug=NEW.physical_root_slug)
BEGIN SELECT RAISE(ABORT,'shadow identity is excluded from legacy replica_proofs_v2 authority'); END;
CREATE TRIGGER v2_shadow_no_legacy_replica_proofs_v2_update BEFORE UPDATE ON replica_proofs_v2
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE e.dataset_id=NEW.dataset_id OR e.physical_root_slug=NEW.physical_root_slug)
BEGIN SELECT RAISE(ABORT,'shadow identity is excluded from legacy replica_proofs_v2 authority'); END;
CREATE TRIGGER v2_shadow_no_legacy_dataset_retention_owners_insert BEFORE INSERT ON dataset_retention_owners
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE e.dataset_id=NEW.dataset_id)
BEGIN SELECT RAISE(ABORT,'shadow identity is excluded from legacy dataset_retention_owners authority'); END;
CREATE TRIGGER v2_shadow_no_legacy_dataset_retention_owners_update BEFORE UPDATE ON dataset_retention_owners
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE e.dataset_id=NEW.dataset_id)
BEGIN SELECT RAISE(ABORT,'shadow identity is excluded from legacy dataset_retention_owners authority'); END;
CREATE TRIGGER v2_shadow_no_legacy_tier1_tuning_scopes_insert BEFORE INSERT ON tier1_tuning_scopes
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE NEW.scope_kind='dataset' AND e.dataset_id=NEW.scope_id)
BEGIN SELECT RAISE(ABORT,'shadow identity is excluded from legacy tier1_tuning_scopes authority'); END;
CREATE TRIGGER v2_shadow_no_legacy_tier1_tuning_scopes_update BEFORE UPDATE ON tier1_tuning_scopes
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE NEW.scope_kind='dataset' AND e.dataset_id=NEW.scope_id)
BEGIN SELECT RAISE(ABORT,'shadow identity is excluded from legacy tier1_tuning_scopes authority'); END;
CREATE TRIGGER v2_shadow_no_legacy_discard_evidence_receipts_insert BEFORE INSERT ON discard_evidence_receipts
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE e.dataset_id=NEW.dataset_id)
BEGIN SELECT RAISE(ABORT,'shadow identity is excluded from legacy discard_evidence_receipts authority'); END;
CREATE TRIGGER v2_shadow_no_legacy_discard_evidence_receipts_update BEFORE UPDATE ON discard_evidence_receipts
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE e.dataset_id=NEW.dataset_id)
BEGIN SELECT RAISE(ABORT,'shadow identity is excluded from legacy discard_evidence_receipts authority'); END;
CREATE TRIGGER v2_shadow_no_legacy_plan_envelopes_v2_insert BEFORE INSERT ON plan_envelopes_v2
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE e.dataset_id=NEW.dataset_id)
BEGIN SELECT RAISE(ABORT,'shadow identity is excluded from legacy plan_envelopes_v2 authority'); END;
CREATE TRIGGER v2_shadow_no_legacy_plan_envelopes_v2_update BEFORE UPDATE ON plan_envelopes_v2
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE e.dataset_id=NEW.dataset_id)
BEGIN SELECT RAISE(ABORT,'shadow identity is excluded from legacy plan_envelopes_v2 authority'); END;
CREATE TRIGGER v2_shadow_no_legacy_staging_copies_insert BEFORE INSERT ON staging_copies
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE e.dataset_id=NEW.dataset_id)
BEGIN SELECT RAISE(ABORT,'shadow identity is excluded from legacy staging_copies authority'); END;
CREATE TRIGGER v2_shadow_no_legacy_staging_copies_update BEFORE UPDATE ON staging_copies
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE e.dataset_id=NEW.dataset_id)
BEGIN SELECT RAISE(ABORT,'shadow identity is excluded from legacy staging_copies authority'); END;
CREATE TRIGGER v2_shadow_no_legacy_ingest_copy_deletions_insert BEFORE INSERT ON ingest_copy_deletions
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE e.dataset_id=NEW.dataset_id)
BEGIN SELECT RAISE(ABORT,'shadow identity is excluded from legacy ingest_copy_deletions authority'); END;
CREATE TRIGGER v2_shadow_no_legacy_ingest_copy_deletions_update BEFORE UPDATE ON ingest_copy_deletions
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE e.dataset_id=NEW.dataset_id)
BEGIN SELECT RAISE(ABORT,'shadow identity is excluded from legacy ingest_copy_deletions authority'); END;
CREATE TRIGGER v2_shadow_no_legacy_backup_policies_insert BEFORE INSERT ON backup_policies
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE e.dataset_id=NEW.dataset_id)
BEGIN SELECT RAISE(ABORT,'shadow identity is excluded from legacy backup_policies authority'); END;
CREATE TRIGGER v2_shadow_no_legacy_backup_policies_update BEFORE UPDATE ON backup_policies
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE e.dataset_id=NEW.dataset_id)
BEGIN SELECT RAISE(ABORT,'shadow identity is excluded from legacy backup_policies authority'); END;
CREATE TRIGGER v2_shadow_no_legacy_backup_sets_insert BEFORE INSERT ON backup_sets
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE e.dataset_id=NEW.dataset_id OR e.archive_id=NEW.backup_set_id)
BEGIN SELECT RAISE(ABORT,'shadow identity is excluded from legacy backup_sets authority'); END;
CREATE TRIGGER v2_shadow_no_legacy_backup_sets_update BEFORE UPDATE ON backup_sets
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE e.dataset_id=NEW.dataset_id OR e.archive_id=NEW.backup_set_id)
BEGIN SELECT RAISE(ABORT,'shadow identity is excluded from legacy backup_sets authority'); END;
CREATE TRIGGER v2_shadow_no_legacy_backup_recovery_generations_insert BEFORE INSERT ON backup_recovery_generations
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE e.archive_id=NEW.archive_id)
BEGIN SELECT RAISE(ABORT,'shadow identity is excluded from legacy backup_recovery_generations authority'); END;
CREATE TRIGGER v2_shadow_no_legacy_backup_recovery_generations_update BEFORE UPDATE ON backup_recovery_generations
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE e.archive_id=NEW.archive_id)
BEGIN SELECT RAISE(ABORT,'shadow identity is excluded from legacy backup_recovery_generations authority'); END;
CREATE TRIGGER v2_shadow_no_legacy_v2_write_attempts_insert BEFORE INSERT ON v2_write_attempts
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE e.dataset_id=NEW.dataset_id)
BEGIN SELECT RAISE(ABORT,'shadow identity is excluded from legacy v2_write_attempts authority'); END;
CREATE TRIGGER v2_shadow_no_legacy_v2_write_attempts_update BEFORE UPDATE ON v2_write_attempts
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE e.dataset_id=NEW.dataset_id)
BEGIN SELECT RAISE(ABORT,'shadow identity is excluded from legacy v2_write_attempts authority'); END;
CREATE TRIGGER v2_shadow_no_legacy_task_raw_retirement_decisions_insert BEFORE INSERT ON task_raw_retirement_decisions
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE EXISTS(SELECT 1 FROM tasks t WHERE t.task_id=NEW.task_id AND t.dataset=e.dataset_id))
BEGIN SELECT RAISE(ABORT,'shadow identity is excluded from legacy task_raw_retirement_decisions authority'); END;
CREATE TRIGGER v2_shadow_no_legacy_task_raw_retirement_decisions_update BEFORE UPDATE ON task_raw_retirement_decisions
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments e WHERE EXISTS(SELECT 1 FROM tasks t WHERE t.task_id=NEW.task_id AND t.dataset=e.dataset_id))
BEGIN SELECT RAISE(ABORT,'shadow identity is excluded from legacy task_raw_retirement_decisions authority'); END;

-- Pairing drift is a conflict, never a new intake sequence or a silently
-- excluded baseline member. The bounded reconciler examines this view
-- for the stream before scanning its next page.
CREATE VIEW v2_shadow_receipt_pair_conflicts AS
SELECT b.enrollment_id,p.stream_id,p.receipt_key FROM (
 SELECT enrollment_id,stream_id,receipt_key,receipt_sha256_hex,batch_task_id,materialization_attempt,materialization_receipt_sha256_hex
 FROM v2_shadow_baseline_members
 UNION ALL
 SELECT enrollment_id,stream_id,receipt_key,receipt_sha256_hex,batch_task_id,materialization_attempt,materialization_receipt_sha256_hex
 FROM v2_shadow_intake
) b JOIN v2_shadow_accepted_pairs p USING(stream_id,receipt_key)
WHERE b.receipt_sha256_hex!=p.receipt_sha256_hex OR b.batch_task_id!=p.batch_task_id
 OR b.materialization_attempt!=p.materialization_attempt OR b.materialization_receipt_sha256_hex!=p.materialization_receipt_sha256_hex;

CREATE TABLE v2_shadow_policy_state_events (
    enrollment_id TEXT NOT NULL REFERENCES v2_shadow_enrollments(enrollment_id),
    revision INTEGER NOT NULL CHECK(revision>1),
    activation_seq INTEGER NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('active','paused','closed')),
    operation_id TEXT NOT NULL UNIQUE,
    request_sha256_hex TEXT NOT NULL CHECK(length(request_sha256_hex)=64 AND request_sha256_hex NOT GLOB '*[^0-9a-f]*'),
    actor TEXT NOT NULL,
    audit_reason TEXT NOT NULL CHECK(length(trim(audit_reason)) BETWEEN 8 AND 512),
    created_at_ms INTEGER NOT NULL,
    PRIMARY KEY(enrollment_id,revision),
    FOREIGN KEY(enrollment_id,activation_seq) REFERENCES v2_shadow_policy_activations(enrollment_id,activation_seq)
) STRICT, WITHOUT ROWID;
CREATE TRIGGER v2_shadow_state_event_guard BEFORE INSERT ON v2_shadow_policy_state_events
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_current_policies p WHERE p.enrollment_id=NEW.enrollment_id
 AND p.activation_seq=NEW.activation_seq AND p.revision=NEW.revision-1 AND p.state!='closed' AND p.state!=NEW.state AND NEW.created_at_ms>=p.updated_at_ms)
BEGIN SELECT RAISE(ABORT,'shadow pause/resume/close requires exact audited revision CAS'); END;
CREATE TRIGGER v2_shadow_state_event_apply AFTER INSERT ON v2_shadow_policy_state_events
BEGIN UPDATE v2_shadow_current_policies SET revision=NEW.revision,state=NEW.state,actor=NEW.actor,audit_reason=NEW.audit_reason,updated_at_ms=NEW.created_at_ms
 WHERE enrollment_id=NEW.enrollment_id AND revision=NEW.revision-1; END;
CREATE TRIGGER v2_shadow_policy_state_audit BEFORE UPDATE ON v2_shadow_current_policies
WHEN NEW.activation_seq=OLD.activation_seq AND NOT EXISTS(SELECT 1 FROM v2_shadow_policy_state_events e
 WHERE e.enrollment_id=NEW.enrollment_id AND e.revision=NEW.revision AND e.activation_seq=NEW.activation_seq
 AND e.state=NEW.state AND e.actor=NEW.actor AND e.audit_reason=NEW.audit_reason AND e.created_at_ms=NEW.updated_at_ms)
BEGIN SELECT RAISE(ABORT,'shadow policy state change requires immutable audit event'); END;

-- Durable authority and immutable history: also reject OR REPLACE on every
-- unique key (SQLite can otherwise skip DELETE triggers during replacement).
CREATE TRIGGER v2_shadow_enrollments_no_replace BEFORE INSERT ON v2_shadow_enrollments
WHEN EXISTS(SELECT 1 FROM v2_shadow_enrollments p WHERE (p.enrollment_id=NEW.enrollment_id)
 OR (p.stream_id=NEW.stream_id)
 OR (p.physical_root_slug=NEW.physical_root_slug)
 OR (p.archive_id=NEW.archive_id)
 OR (p.dataset_id=NEW.dataset_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_enrollments rejects replacement'); END;
CREATE TRIGGER v2_shadow_enrollments_no_update BEFORE UPDATE ON v2_shadow_enrollments
BEGIN SELECT RAISE(ABORT,'v2_shadow_enrollments is immutable'); END;
CREATE TRIGGER v2_shadow_enrollments_no_delete BEFORE DELETE ON v2_shadow_enrollments
BEGIN SELECT RAISE(ABORT,'v2_shadow_enrollments is durable'); END;
CREATE TRIGGER v2_shadow_policy_approvals_no_replace BEFORE INSERT ON v2_shadow_policy_approvals
WHEN EXISTS(SELECT 1 FROM v2_shadow_policy_approvals p WHERE (p.approval_id=NEW.approval_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_policy_approvals rejects replacement'); END;
CREATE TRIGGER v2_shadow_policy_approvals_no_update BEFORE UPDATE ON v2_shadow_policy_approvals
BEGIN SELECT RAISE(ABORT,'v2_shadow_policy_approvals is immutable'); END;
CREATE TRIGGER v2_shadow_policy_approvals_no_delete BEFORE DELETE ON v2_shadow_policy_approvals
BEGIN SELECT RAISE(ABORT,'v2_shadow_policy_approvals is durable'); END;
CREATE TRIGGER v2_shadow_policy_activations_no_replace BEFORE INSERT ON v2_shadow_policy_activations
WHEN EXISTS(SELECT 1 FROM v2_shadow_policy_activations p WHERE (p.enrollment_id=NEW.enrollment_id AND p.activation_seq=NEW.activation_seq)
 OR (p.operation_id=NEW.operation_id)
 OR (p.approval_id=NEW.approval_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_policy_activations rejects replacement'); END;
CREATE TRIGGER v2_shadow_policy_activations_no_update BEFORE UPDATE ON v2_shadow_policy_activations
BEGIN SELECT RAISE(ABORT,'v2_shadow_policy_activations is immutable'); END;
CREATE TRIGGER v2_shadow_policy_activations_no_delete BEFORE DELETE ON v2_shadow_policy_activations
BEGIN SELECT RAISE(ABORT,'v2_shadow_policy_activations is durable'); END;
CREATE TRIGGER v2_shadow_current_policies_no_replace BEFORE INSERT ON v2_shadow_current_policies
WHEN EXISTS(SELECT 1 FROM v2_shadow_current_policies p WHERE (p.enrollment_id=NEW.enrollment_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_current_policies rejects replacement'); END;
CREATE TRIGGER v2_shadow_current_policies_no_delete BEFORE DELETE ON v2_shadow_current_policies
BEGIN SELECT RAISE(ABORT,'v2_shadow_current_policies is durable'); END;
CREATE TRIGGER v2_shadow_capabilities_no_replace BEFORE INSERT ON v2_shadow_capabilities
WHEN EXISTS(SELECT 1 FROM v2_shadow_capabilities p WHERE (p.enrollment_id=NEW.enrollment_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_capabilities rejects replacement'); END;
CREATE TRIGGER v2_shadow_capabilities_no_delete BEFORE DELETE ON v2_shadow_capabilities
BEGIN SELECT RAISE(ABORT,'v2_shadow_capabilities is durable'); END;
CREATE TRIGGER v2_shadow_baseline_members_no_replace BEFORE INSERT ON v2_shadow_baseline_members
WHEN EXISTS(SELECT 1 FROM v2_shadow_baseline_members p WHERE (p.enrollment_id=NEW.enrollment_id AND p.member_ordinal=NEW.member_ordinal)
 OR (p.enrollment_id=NEW.enrollment_id AND p.stream_id=NEW.stream_id AND p.receipt_key=NEW.receipt_key))
BEGIN SELECT RAISE(ABORT,'v2_shadow_baseline_members rejects replacement'); END;
CREATE TRIGGER v2_shadow_baseline_members_no_update BEFORE UPDATE ON v2_shadow_baseline_members
BEGIN SELECT RAISE(ABORT,'v2_shadow_baseline_members is immutable'); END;
CREATE TRIGGER v2_shadow_baseline_members_no_delete BEFORE DELETE ON v2_shadow_baseline_members
BEGIN SELECT RAISE(ABORT,'v2_shadow_baseline_members is durable'); END;
CREATE TRIGGER v2_shadow_baseline_captures_no_replace BEFORE INSERT ON v2_shadow_baseline_captures
WHEN EXISTS(SELECT 1 FROM v2_shadow_baseline_captures p WHERE (p.enrollment_id=NEW.enrollment_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_baseline_captures rejects replacement'); END;
CREATE TRIGGER v2_shadow_baseline_captures_no_update BEFORE UPDATE ON v2_shadow_baseline_captures
BEGIN SELECT RAISE(ABORT,'v2_shadow_baseline_captures is immutable'); END;
CREATE TRIGGER v2_shadow_baseline_captures_no_delete BEFORE DELETE ON v2_shadow_baseline_captures
BEGIN SELECT RAISE(ABORT,'v2_shadow_baseline_captures is durable'); END;
CREATE TRIGGER v2_shadow_baseline_pages_no_replace BEFORE INSERT ON v2_shadow_baseline_pages
WHEN EXISTS(SELECT 1 FROM v2_shadow_baseline_pages p WHERE (p.enrollment_id=NEW.enrollment_id AND p.page_seq=NEW.page_seq))
BEGIN SELECT RAISE(ABORT,'v2_shadow_baseline_pages rejects replacement'); END;
CREATE TRIGGER v2_shadow_baseline_pages_no_update BEFORE UPDATE ON v2_shadow_baseline_pages
BEGIN SELECT RAISE(ABORT,'v2_shadow_baseline_pages is immutable'); END;
CREATE TRIGGER v2_shadow_baseline_pages_no_delete BEFORE DELETE ON v2_shadow_baseline_pages
BEGIN SELECT RAISE(ABORT,'v2_shadow_baseline_pages is durable'); END;
CREATE TRIGGER v2_shadow_baseline_seals_no_replace BEFORE INSERT ON v2_shadow_baseline_seals
WHEN EXISTS(SELECT 1 FROM v2_shadow_baseline_seals p WHERE (p.enrollment_id=NEW.enrollment_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_baseline_seals rejects replacement'); END;
CREATE TRIGGER v2_shadow_baseline_seals_no_update BEFORE UPDATE ON v2_shadow_baseline_seals
BEGIN SELECT RAISE(ABORT,'v2_shadow_baseline_seals is immutable'); END;
CREATE TRIGGER v2_shadow_baseline_seals_no_delete BEFORE DELETE ON v2_shadow_baseline_seals
BEGIN SELECT RAISE(ABORT,'v2_shadow_baseline_seals is durable'); END;
CREATE TRIGGER v2_shadow_intake_no_replace BEFORE INSERT ON v2_shadow_intake
WHEN EXISTS(SELECT 1 FROM v2_shadow_intake p WHERE (p.intake_seq=NEW.intake_seq)
 OR (p.enrollment_id=NEW.enrollment_id AND p.intake_seq=NEW.intake_seq)
 OR (p.enrollment_id=NEW.enrollment_id AND p.stream_id=NEW.stream_id AND p.receipt_key=NEW.receipt_key))
BEGIN SELECT RAISE(ABORT,'v2_shadow_intake rejects replacement'); END;
CREATE TRIGGER v2_shadow_intake_no_update BEFORE UPDATE ON v2_shadow_intake
BEGIN SELECT RAISE(ABORT,'v2_shadow_intake is immutable'); END;
CREATE TRIGGER v2_shadow_intake_no_delete BEFORE DELETE ON v2_shadow_intake
BEGIN SELECT RAISE(ABORT,'v2_shadow_intake is durable'); END;
CREATE TRIGGER v2_shadow_generations_no_replace BEFORE INSERT ON v2_shadow_generations
WHEN EXISTS(SELECT 1 FROM v2_shadow_generations p WHERE (p.reservation_id=NEW.reservation_id)
 OR (p.archive_id=NEW.archive_id AND p.generation_seq=NEW.generation_seq AND NEW.state='committed' AND p.state='committed')
 OR (p.archive_id=NEW.archive_id AND NEW.state='reserved' AND p.state='reserved')
 OR (p.archive_id=NEW.archive_id AND p.reservation_id=NEW.reservation_id AND p.generation_seq=NEW.generation_seq)
 OR (p.operation_id=NEW.operation_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_generations rejects replacement'); END;
CREATE TRIGGER v2_shadow_generations_no_delete BEFORE DELETE ON v2_shadow_generations
BEGIN SELECT RAISE(ABORT,'v2_shadow_generations is durable'); END;
CREATE TRIGGER v2_shadow_heads_no_replace BEFORE INSERT ON v2_shadow_heads
WHEN EXISTS(SELECT 1 FROM v2_shadow_heads p WHERE (p.archive_id=NEW.archive_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_heads rejects replacement'); END;
CREATE TRIGGER v2_shadow_heads_no_delete BEFORE DELETE ON v2_shadow_heads
BEGIN SELECT RAISE(ABORT,'v2_shadow_heads is durable'); END;
CREATE TRIGGER v2_shadow_integrity_holds_no_replace BEFORE INSERT ON v2_shadow_integrity_holds
WHEN EXISTS(SELECT 1 FROM v2_shadow_integrity_holds p WHERE (p.enrollment_id=NEW.enrollment_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_integrity_holds rejects replacement'); END;
CREATE TRIGGER v2_shadow_integrity_holds_no_delete BEFORE DELETE ON v2_shadow_integrity_holds
BEGIN SELECT RAISE(ABORT,'v2_shadow_integrity_holds is durable'); END;
CREATE TRIGGER v2_shadow_loss_incidents_no_replace BEFORE INSERT ON v2_shadow_loss_incidents
WHEN EXISTS(SELECT 1 FROM v2_shadow_loss_incidents p WHERE (p.incident_id=NEW.incident_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_loss_incidents rejects replacement'); END;
CREATE TRIGGER v2_shadow_loss_incidents_no_update BEFORE UPDATE ON v2_shadow_loss_incidents
BEGIN SELECT RAISE(ABORT,'v2_shadow_loss_incidents is immutable'); END;
CREATE TRIGGER v2_shadow_loss_incidents_no_delete BEFORE DELETE ON v2_shadow_loss_incidents
BEGIN SELECT RAISE(ABORT,'v2_shadow_loss_incidents is durable'); END;
CREATE TRIGGER v2_shadow_incident_resolutions_no_replace BEFORE INSERT ON v2_shadow_incident_resolutions
WHEN EXISTS(SELECT 1 FROM v2_shadow_incident_resolutions p WHERE (p.incident_id=NEW.incident_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_incident_resolutions rejects replacement'); END;
CREATE TRIGGER v2_shadow_incident_resolutions_no_update BEFORE UPDATE ON v2_shadow_incident_resolutions
BEGIN SELECT RAISE(ABORT,'v2_shadow_incident_resolutions is immutable'); END;
CREATE TRIGGER v2_shadow_incident_resolutions_no_delete BEFORE DELETE ON v2_shadow_incident_resolutions
BEGIN SELECT RAISE(ABORT,'v2_shadow_incident_resolutions is durable'); END;
CREATE TRIGGER v2_shadow_abandonment_intents_no_replace BEFORE INSERT ON v2_shadow_abandonment_intents
WHEN EXISTS(SELECT 1 FROM v2_shadow_abandonment_intents p WHERE (p.reservation_id=NEW.reservation_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_abandonment_intents rejects replacement'); END;
CREATE TRIGGER v2_shadow_abandonment_intents_no_update BEFORE UPDATE ON v2_shadow_abandonment_intents
BEGIN SELECT RAISE(ABORT,'v2_shadow_abandonment_intents is immutable'); END;
CREATE TRIGGER v2_shadow_abandonment_intents_no_delete BEFORE DELETE ON v2_shadow_abandonment_intents
BEGIN SELECT RAISE(ABORT,'v2_shadow_abandonment_intents is durable'); END;
CREATE TRIGGER v2_shadow_abandonment_reconciliations_no_replace BEFORE INSERT ON v2_shadow_abandonment_reconciliations
WHEN EXISTS(SELECT 1 FROM v2_shadow_abandonment_reconciliations p WHERE (p.reservation_id=NEW.reservation_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_abandonment_reconciliations rejects replacement'); END;
CREATE TRIGGER v2_shadow_abandonment_reconciliations_no_update BEFORE UPDATE ON v2_shadow_abandonment_reconciliations
BEGIN SELECT RAISE(ABORT,'v2_shadow_abandonment_reconciliations is immutable'); END;
CREATE TRIGGER v2_shadow_abandonment_reconciliations_no_delete BEFORE DELETE ON v2_shadow_abandonment_reconciliations
BEGIN SELECT RAISE(ABORT,'v2_shadow_abandonment_reconciliations is durable'); END;
CREATE TRIGGER v2_shadow_windows_no_replace BEFORE INSERT ON v2_shadow_windows
WHEN EXISTS(SELECT 1 FROM v2_shadow_windows p WHERE (p.reservation_id=NEW.reservation_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_windows rejects replacement'); END;
CREATE TRIGGER v2_shadow_windows_no_update BEFORE UPDATE ON v2_shadow_windows
BEGIN SELECT RAISE(ABORT,'v2_shadow_windows is immutable'); END;
CREATE TRIGGER v2_shadow_windows_no_delete BEFORE DELETE ON v2_shadow_windows
BEGIN SELECT RAISE(ABORT,'v2_shadow_windows is durable'); END;
CREATE TRIGGER v2_shadow_window_members_no_replace BEFORE INSERT ON v2_shadow_window_members
WHEN EXISTS(SELECT 1 FROM v2_shadow_window_members p WHERE (p.reservation_id=NEW.reservation_id AND p.intake_seq=NEW.intake_seq)
 OR (p.reservation_id=NEW.reservation_id AND p.member_ordinal=NEW.member_ordinal))
BEGIN SELECT RAISE(ABORT,'v2_shadow_window_members rejects replacement'); END;
CREATE TRIGGER v2_shadow_window_members_no_update BEFORE UPDATE ON v2_shadow_window_members
BEGIN SELECT RAISE(ABORT,'v2_shadow_window_members is immutable'); END;
CREATE TRIGGER v2_shadow_window_members_no_delete BEFORE DELETE ON v2_shadow_window_members
BEGIN SELECT RAISE(ABORT,'v2_shadow_window_members is durable'); END;
CREATE TRIGGER v2_shadow_current_claims_no_replace BEFORE INSERT ON v2_shadow_current_claims
WHEN EXISTS(SELECT 1 FROM v2_shadow_current_claims p WHERE (p.intake_seq=NEW.intake_seq))
BEGIN SELECT RAISE(ABORT,'v2_shadow_current_claims rejects replacement'); END;
CREATE TRIGGER v2_shadow_current_claims_no_delete BEFORE DELETE ON v2_shadow_current_claims
BEGIN SELECT RAISE(ABORT,'v2_shadow_current_claims is durable'); END;
CREATE TRIGGER v2_shadow_object_plan_no_replace BEFORE INSERT ON v2_shadow_object_plan
WHEN EXISTS(SELECT 1 FROM v2_shadow_object_plan p WHERE (p.reservation_id=NEW.reservation_id AND p.ordinal=NEW.ordinal))
BEGIN SELECT RAISE(ABORT,'v2_shadow_object_plan rejects replacement'); END;
CREATE TRIGGER v2_shadow_object_plan_no_update BEFORE UPDATE ON v2_shadow_object_plan
BEGIN SELECT RAISE(ABORT,'v2_shadow_object_plan is immutable'); END;
CREATE TRIGGER v2_shadow_object_plan_no_delete BEFORE DELETE ON v2_shadow_object_plan
BEGIN SELECT RAISE(ABORT,'v2_shadow_object_plan is durable'); END;
CREATE TRIGGER v2_shadow_generation_signing_keys_no_replace BEFORE INSERT ON v2_shadow_generation_signing_keys
WHEN EXISTS(SELECT 1 FROM v2_shadow_generation_signing_keys p WHERE (p.reservation_id=NEW.reservation_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_generation_signing_keys rejects replacement'); END;
CREATE TRIGGER v2_shadow_generation_signing_keys_no_update BEFORE UPDATE ON v2_shadow_generation_signing_keys
BEGIN SELECT RAISE(ABORT,'v2_shadow_generation_signing_keys is immutable'); END;
CREATE TRIGGER v2_shadow_generation_signing_keys_no_delete BEFORE DELETE ON v2_shadow_generation_signing_keys
BEGIN SELECT RAISE(ABORT,'v2_shadow_generation_signing_keys is durable'); END;
CREATE TRIGGER v2_shadow_proofs_no_replace BEFORE INSERT ON v2_shadow_proofs
WHEN EXISTS(SELECT 1 FROM v2_shadow_proofs p WHERE (p.proof_id=NEW.proof_id)
 OR (p.reservation_id=NEW.reservation_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_proofs rejects replacement'); END;
CREATE TRIGGER v2_shadow_proofs_no_update BEFORE UPDATE ON v2_shadow_proofs
BEGIN SELECT RAISE(ABORT,'v2_shadow_proofs is immutable'); END;
CREATE TRIGGER v2_shadow_proofs_no_delete BEFORE DELETE ON v2_shadow_proofs
BEGIN SELECT RAISE(ABORT,'v2_shadow_proofs is durable'); END;
CREATE TRIGGER v2_shadow_commit_attestations_no_replace BEFORE INSERT ON v2_shadow_commit_attestations
WHEN EXISTS(SELECT 1 FROM v2_shadow_commit_attestations p WHERE (p.reservation_id=NEW.reservation_id)
 OR (p.proof_id=NEW.proof_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_commit_attestations rejects replacement'); END;
CREATE TRIGGER v2_shadow_commit_attestations_no_update BEFORE UPDATE ON v2_shadow_commit_attestations
BEGIN SELECT RAISE(ABORT,'v2_shadow_commit_attestations is immutable'); END;
CREATE TRIGGER v2_shadow_commit_attestations_no_delete BEFORE DELETE ON v2_shadow_commit_attestations
BEGIN SELECT RAISE(ABORT,'v2_shadow_commit_attestations is durable'); END;
CREATE TRIGGER v2_shadow_policy_state_events_no_replace BEFORE INSERT ON v2_shadow_policy_state_events
WHEN EXISTS(SELECT 1 FROM v2_shadow_policy_state_events p WHERE (p.enrollment_id=NEW.enrollment_id AND p.revision=NEW.revision)
 OR (p.operation_id=NEW.operation_id))
BEGIN SELECT RAISE(ABORT,'v2_shadow_policy_state_events rejects replacement'); END;
CREATE TRIGGER v2_shadow_policy_state_events_no_update BEFORE UPDATE ON v2_shadow_policy_state_events
BEGIN SELECT RAISE(ABORT,'v2_shadow_policy_state_events is immutable'); END;
CREATE TRIGGER v2_shadow_policy_state_events_no_delete BEFORE DELETE ON v2_shadow_policy_state_events
BEGIN SELECT RAISE(ABORT,'v2_shadow_policy_state_events is durable'); END;

-- Ordered single-leaf probes for frozen plan and global protected margin.
CREATE INDEX v2_shadow_object_plan_max_cipher ON v2_shadow_object_plan(reservation_id,ciphertext_bytes DESC);
CREATE INDEX v2_shadow_protected_window_size ON v2_shadow_generations(planned_stored_bytes DESC)
 WHERE kind='ordinary' AND state IN ('reserved','committed');
CREATE INDEX v2_shadow_generation_lineage ON v2_shadow_generations(archive_id,generation_seq,state);

-- Keep the audit history of the independent capability CAS, including
-- disabling a lane. Replacing or deleting the current record is forbidden.
CREATE TABLE v2_shadow_capability_history (
    enrollment_id TEXT NOT NULL REFERENCES v2_shadow_enrollments(enrollment_id),
    revision INTEGER NOT NULL CHECK(revision>0),
    activation_seq INTEGER NOT NULL,
    wave INTEGER NOT NULL CHECK(wave IN (1,2)),
    admission_enabled INTEGER NOT NULL CHECK(admission_enabled IN (0,1)),
    repair_enabled INTEGER NOT NULL CHECK(repair_enabled IN (0,1)),
    early_retirement_enabled INTEGER NOT NULL CHECK(early_retirement_enabled IN (0,1)),
    tuning_enabled INTEGER NOT NULL CHECK(tuning_enabled IN (0,1)),
    actor TEXT NOT NULL,
    audit_reason TEXT NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY(enrollment_id,revision),
    FOREIGN KEY(enrollment_id,activation_seq) REFERENCES v2_shadow_policy_activations(enrollment_id,activation_seq)
) STRICT, WITHOUT ROWID;
CREATE TRIGGER v2_shadow_capability_history_exact BEFORE INSERT ON v2_shadow_capability_history
WHEN NOT EXISTS(SELECT 1 FROM v2_shadow_capabilities c WHERE c.enrollment_id=NEW.enrollment_id AND c.revision=NEW.revision
 AND c.activation_seq=NEW.activation_seq AND c.wave=NEW.wave AND c.admission_enabled=NEW.admission_enabled
 AND c.repair_enabled=NEW.repair_enabled AND c.early_retirement_enabled=NEW.early_retirement_enabled AND c.tuning_enabled=NEW.tuning_enabled
 AND c.actor=NEW.actor AND c.audit_reason=NEW.audit_reason AND c.updated_at_ms=NEW.updated_at_ms)
 OR EXISTS(SELECT 1 FROM v2_shadow_capability_history h WHERE h.enrollment_id=NEW.enrollment_id AND h.revision=NEW.revision)
BEGIN SELECT RAISE(ABORT,'shadow capability history requires exact current CAS and rejects replacement'); END;
CREATE TRIGGER v2_shadow_capability_history_birth AFTER INSERT ON v2_shadow_capabilities
BEGIN INSERT INTO v2_shadow_capability_history SELECT * FROM v2_shadow_capabilities WHERE enrollment_id=NEW.enrollment_id; END;
CREATE TRIGGER v2_shadow_capability_history_advance AFTER UPDATE ON v2_shadow_capabilities
BEGIN INSERT INTO v2_shadow_capability_history SELECT * FROM v2_shadow_capabilities WHERE enrollment_id=NEW.enrollment_id; END;
CREATE TRIGGER v2_shadow_capability_history_no_update BEFORE UPDATE ON v2_shadow_capability_history
BEGIN SELECT RAISE(ABORT,'shadow capability audit history is immutable'); END;
CREATE TRIGGER v2_shadow_capability_history_no_delete BEFORE DELETE ON v2_shadow_capability_history
BEGIN SELECT RAISE(ABORT,'shadow capability audit history is durable'); END;
