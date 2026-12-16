-- Accept the existing Hyperliquid S3 registration without rewriting V1 sources.
DROP TRIGGER v2_shadow_enrollment_identity_guard;

CREATE TRIGGER v2_shadow_enrollment_identity_guard BEFORE INSERT ON v2_shadow_enrollments
WHEN (SELECT COUNT(*) FROM v2_shadow_enrollments)>=2 OR NOT EXISTS (
    SELECT 1 FROM segment_stream_sources s JOIN datasets d ON d.dataset_id=s.dataset_id
    JOIN sources p ON p.source_id=d.source_id
    WHERE s.stream_id=NEW.stream_id AND s.dataset_id=NEW.source_dataset_id AND s.state='active'
      AND d.status='active' AND p.status='active' AND (p.provider_kind='hyperliquid' OR (p.source_id='hyperliquid' AND p.provider_kind='s3-compatible'))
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
