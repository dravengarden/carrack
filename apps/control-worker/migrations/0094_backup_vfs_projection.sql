-- Keep the browser namespace page-oriented and content-addressed. These rows
-- are a D1 projection of the immutable logical index, not a replacement for
-- the cloud-resident restore authority.
PRAGMA foreign_keys = ON;

CREATE TABLE backup_publish_vfs_evidence_pages (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL CHECK (attempt > 0),
    page_sequence INTEGER NOT NULL CHECK (page_sequence >= 0),
    executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    executor_generation INTEGER NOT NULL CHECK (executor_generation > 0),
    lease_token_hash_hex TEXT NOT NULL CHECK (
        length(lease_token_hash_hex) = 64
        AND lease_token_hash_hex NOT GLOB '*[^0-9a-f]*'
    ),
    contract_digest_hex TEXT NOT NULL CHECK (
        length(contract_digest_hex) = 64
        AND contract_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    archive_root_sha256_hex TEXT NOT NULL CHECK (
        length(archive_root_sha256_hex) = 64
        AND archive_root_sha256_hex NOT GLOB '*[^0-9a-f]*'
    ),
    artifact_count INTEGER NOT NULL CHECK (artifact_count BETWEEN 1 AND 256),
    page_sha256_hex TEXT NOT NULL CHECK (
        length(page_sha256_hex) = 64
        AND page_sha256_hex NOT GLOB '*[^0-9a-f]*'
    ),
    page_bytes INTEGER NOT NULL CHECK (page_bytes BETWEEN 1 AND 786432),
    request_digest_hex TEXT NOT NULL CHECK (
        length(request_digest_hex) = 64
        AND request_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    staged_at_ms INTEGER NOT NULL,
    PRIMARY KEY (task_id, attempt, page_sequence),
    UNIQUE (task_id, attempt, page_sha256_hex),
    FOREIGN KEY (task_id, attempt) REFERENCES task_attempts(task_id, attempt)
);

CREATE TABLE backup_publish_vfs_artifacts (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL CHECK (attempt > 0),
    page_sequence INTEGER NOT NULL CHECK (page_sequence >= 0),
    artifact_kind TEXT NOT NULL CHECK (artifact_kind IN (
        'archive_root', 'directory_manifest', 'page_index', 'entry_page'
    )),
    artifact_sha256_hex TEXT NOT NULL CHECK (
        length(artifact_sha256_hex) = 64
        AND artifact_sha256_hex NOT GLOB '*[^0-9a-f]*'
    ),
    directory_id TEXT,
    logical_path TEXT,
    artifact_sequence INTEGER CHECK (
        artifact_sequence IS NULL OR artifact_sequence >= 0
    ),
    artifact_bytes INTEGER NOT NULL CHECK (artifact_bytes BETWEEN 1 AND 524288),
    artifact_json TEXT NOT NULL CHECK (
        json_valid(artifact_json)
        AND length(CAST(artifact_json AS BLOB)) BETWEEN 1 AND 524288
    ),
    PRIMARY KEY (task_id, attempt, artifact_kind, artifact_sha256_hex),
    FOREIGN KEY (task_id, attempt, page_sequence)
        REFERENCES backup_publish_vfs_evidence_pages(task_id, attempt, page_sequence),
    CHECK (
        (artifact_kind = 'archive_root'
         AND directory_id IS NULL AND logical_path IS NULL
         AND artifact_sequence IS NULL)
        OR
        (artifact_kind = 'directory_manifest'
         AND directory_id IS NOT NULL AND logical_path IS NOT NULL
         AND artifact_sequence IS NULL)
        OR
        (artifact_kind IN ('page_index', 'entry_page')
         AND directory_id IS NOT NULL AND logical_path IS NULL
         AND artifact_sequence IS NOT NULL)
    )
);

CREATE UNIQUE INDEX backup_publish_vfs_one_root
    ON backup_publish_vfs_artifacts(task_id, attempt)
    WHERE artifact_kind = 'archive_root';
CREATE UNIQUE INDEX backup_publish_vfs_directory_identity
    ON backup_publish_vfs_artifacts(task_id, attempt, directory_id)
    WHERE artifact_kind = 'directory_manifest';
CREATE UNIQUE INDEX backup_publish_vfs_directory_path
    ON backup_publish_vfs_artifacts(task_id, attempt, logical_path)
    WHERE artifact_kind = 'directory_manifest';
CREATE UNIQUE INDEX backup_publish_vfs_page_index_sequence
    ON backup_publish_vfs_artifacts(
        task_id, attempt, directory_id, artifact_sequence
    ) WHERE artifact_kind = 'page_index';
CREATE UNIQUE INDEX backup_publish_vfs_entry_page_sequence
    ON backup_publish_vfs_artifacts(
        task_id, attempt, directory_id, artifact_sequence
    ) WHERE artifact_kind = 'entry_page';
CREATE INDEX backup_publish_vfs_page_coverage
    ON backup_publish_vfs_artifacts(task_id, attempt, page_sequence);

CREATE TRIGGER backup_publish_vfs_evidence_pages_update_forbidden
BEFORE UPDATE ON backup_publish_vfs_evidence_pages
BEGIN
    SELECT RAISE(ABORT, 'backup VFS evidence pages are immutable');
END;

CREATE TRIGGER backup_publish_vfs_artifacts_update_forbidden
BEFORE UPDATE ON backup_publish_vfs_artifacts
BEGIN
    SELECT RAISE(ABORT, 'backup VFS artifacts are immutable');
END;

CREATE TABLE backup_vfs_finalizations (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL CHECK (attempt > 0),
    backup_replica_plan_id TEXT NOT NULL UNIQUE
        REFERENCES backup_replica_plans(backup_replica_plan_id),
    archive_root_sha256_hex TEXT NOT NULL CHECK (
        length(archive_root_sha256_hex) = 64
        AND archive_root_sha256_hex NOT GLOB '*[^0-9a-f]*'
    ),
    root_directory_id TEXT NOT NULL CHECK (length(root_directory_id) = 64),
    root_directory_manifest_sha256_hex TEXT NOT NULL CHECK (
        length(root_directory_manifest_sha256_hex) = 64
        AND root_directory_manifest_sha256_hex NOT GLOB '*[^0-9a-f]*'
    ),
    directory_manifest_set_root_hex TEXT NOT NULL CHECK (
        length(directory_manifest_set_root_hex) = 64
        AND directory_manifest_set_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    page_index_set_root_hex TEXT NOT NULL CHECK (
        length(page_index_set_root_hex) = 64
        AND page_index_set_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    entry_page_set_root_hex TEXT NOT NULL CHECK (
        length(entry_page_set_root_hex) = 64
        AND entry_page_set_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    directory_count INTEGER NOT NULL CHECK (directory_count > 0),
    page_index_count INTEGER NOT NULL CHECK (page_index_count >= 0),
    entry_page_count INTEGER NOT NULL CHECK (entry_page_count >= 0),
    file_count INTEGER NOT NULL CHECK (file_count > 0),
    total_logical_bytes INTEGER NOT NULL CHECK (total_logical_bytes > 0),
    finalized_at_ms INTEGER NOT NULL,
    PRIMARY KEY (task_id, attempt),
    FOREIGN KEY (task_id, attempt)
        REFERENCES backup_publish_finalizations(task_id, attempt)
);

-- A terminal VFS row is accepted only when the normalized, immutable
-- projection is complete and the archive root binds the exact control-plane
-- dataset, backup set, content plan, logical root, and source membership.
CREATE TRIGGER backup_vfs_finalizations_accept_exact_projection
BEFORE INSERT ON backup_vfs_finalizations
WHEN NOT EXISTS (
    SELECT 1
      FROM backup_publish_finalizations finalization
      JOIN backup_replica_plans plan
        ON plan.backup_replica_plan_id = finalization.backup_replica_plan_id
      JOIN backup_sets backup_set
        ON backup_set.backup_set_id = plan.backup_set_id
      JOIN tasks task ON task.task_id = finalization.task_id
      JOIN backup_publish_vfs_artifacts root
        ON root.task_id = finalization.task_id
       AND root.attempt = finalization.attempt
       AND root.artifact_kind = 'archive_root'
     WHERE finalization.task_id = NEW.task_id
       AND finalization.attempt = NEW.attempt
       AND finalization.backup_replica_plan_id = NEW.backup_replica_plan_id
       AND root.artifact_sha256_hex = NEW.archive_root_sha256_hex
       AND json_extract(root.artifact_json, '$.schema') =
           'carrack-backup-vfs-archive-root/v1'
       AND json_extract(root.artifact_json, '$.archive_id') =
           COALESCE(backup_set.dataset_id, backup_set.backup_set_id)
       AND json_extract(root.artifact_json, '$.backup_set_id') =
           plan.backup_set_id
       AND json_extract(root.artifact_json, '$.generation_id') =
           plan.contract_digest_hex
       AND json_extract(root.artifact_json, '$.logical_index_root_sha256') =
           plan.logical_index_root_hex
       AND json_extract(root.artifact_json, '$.source_membership_root_sha256') =
           plan.source_membership_root_hex
       AND json_extract(root.artifact_json, '$.root_directory_id') =
           NEW.root_directory_id
       AND json_extract(
               root.artifact_json, '$.root_directory_manifest_sha256'
           ) = NEW.root_directory_manifest_sha256_hex
       AND json_extract(root.artifact_json, '$.directory_manifest_set_root') =
           NEW.directory_manifest_set_root_hex
       AND json_extract(root.artifact_json, '$.page_index_set_root') =
           NEW.page_index_set_root_hex
       AND json_extract(root.artifact_json, '$.entry_page_set_root') =
           NEW.entry_page_set_root_hex
       AND CAST(json_extract(root.artifact_json, '$.directory_count') AS INTEGER) =
           NEW.directory_count
       AND CAST(json_extract(root.artifact_json, '$.page_index_count') AS INTEGER) =
           NEW.page_index_count
       AND CAST(json_extract(root.artifact_json, '$.entry_page_count') AS INTEGER) =
           NEW.entry_page_count
       AND CAST(json_extract(root.artifact_json, '$.file_count') AS INTEGER) =
           NEW.file_count
       AND CAST(json_extract(root.artifact_json, '$.total_logical_bytes') AS INTEGER) =
           NEW.total_logical_bytes
       AND NEW.file_count = plan.member_count
       AND NEW.total_logical_bytes = plan.total_logical_bytes
       AND EXISTS (
           SELECT 1 FROM backup_publish_vfs_artifacts manifest
            WHERE manifest.task_id = NEW.task_id
              AND manifest.attempt = NEW.attempt
              AND manifest.artifact_kind = 'directory_manifest'
              AND manifest.artifact_sha256_hex =
                  NEW.root_directory_manifest_sha256_hex
              AND manifest.directory_id = NEW.root_directory_id
       )
       AND NOT EXISTS (
           SELECT 1 FROM backup_publish_vfs_artifacts manifest
            WHERE manifest.task_id = NEW.task_id
              AND manifest.attempt = NEW.attempt
              AND manifest.artifact_kind = 'directory_manifest'
              AND (
                  json_extract(manifest.artifact_json, '$.archive_id') !=
                      COALESCE(backup_set.dataset_id, backup_set.backup_set_id)
                  OR json_extract(manifest.artifact_json, '$.backup_set_id') !=
                      plan.backup_set_id
                  OR json_extract(manifest.artifact_json, '$.generation_id') !=
                      plan.contract_digest_hex
              )
       )
       AND (SELECT COUNT(*) FROM backup_publish_vfs_artifacts artifact
             WHERE artifact.task_id = NEW.task_id
               AND artifact.attempt = NEW.attempt
               AND artifact.artifact_kind = 'archive_root') = 1
       AND (SELECT COUNT(*) FROM backup_publish_vfs_artifacts artifact
             WHERE artifact.task_id = NEW.task_id
               AND artifact.attempt = NEW.attempt
               AND artifact.artifact_kind = 'directory_manifest') =
           NEW.directory_count
       AND (SELECT COUNT(*) FROM backup_publish_vfs_artifacts artifact
             WHERE artifact.task_id = NEW.task_id
               AND artifact.attempt = NEW.attempt
               AND artifact.artifact_kind = 'page_index') =
           NEW.page_index_count
       AND (SELECT COUNT(*) FROM backup_publish_vfs_artifacts artifact
             WHERE artifact.task_id = NEW.task_id
               AND artifact.attempt = NEW.attempt
               AND artifact.artifact_kind = 'entry_page') =
           NEW.entry_page_count
       AND (SELECT COUNT(*) FROM backup_publish_vfs_artifacts artifact
             WHERE artifact.task_id = NEW.task_id
               AND artifact.attempt = NEW.attempt) =
           1 + NEW.directory_count + NEW.page_index_count + NEW.entry_page_count
       AND (SELECT COUNT(*) FROM backup_publish_vfs_evidence_pages page
             WHERE page.task_id = NEW.task_id AND page.attempt = NEW.attempt) > 0
       AND (SELECT MIN(page_sequence) FROM backup_publish_vfs_evidence_pages page
             WHERE page.task_id = NEW.task_id AND page.attempt = NEW.attempt) = 0
       AND (SELECT MAX(page_sequence) + 1
              FROM backup_publish_vfs_evidence_pages page
             WHERE page.task_id = NEW.task_id AND page.attempt = NEW.attempt) =
           (SELECT COUNT(*) FROM backup_publish_vfs_evidence_pages page
             WHERE page.task_id = NEW.task_id AND page.attempt = NEW.attempt)
       AND NOT EXISTS (
           SELECT 1 FROM backup_publish_vfs_evidence_pages page
            WHERE page.task_id = NEW.task_id AND page.attempt = NEW.attempt
              AND page.artifact_count != (
                  SELECT COUNT(*) FROM backup_publish_vfs_artifacts artifact
                   WHERE artifact.task_id = page.task_id
                     AND artifact.attempt = page.attempt
                     AND artifact.page_sequence = page.page_sequence
              )
       )
)
BEGIN
    SELECT RAISE(ABORT, 'backup VFS finalization lacks an exact complete projection');
END;

CREATE TRIGGER backup_vfs_finalizations_update_forbidden
BEFORE UPDATE ON backup_vfs_finalizations
BEGIN
    SELECT RAISE(ABORT, 'finalized backup VFS authority is immutable');
END;

CREATE TRIGGER backup_vfs_finalizations_delete_forbidden
BEFORE DELETE ON backup_vfs_finalizations
BEGIN
    SELECT RAISE(ABORT, 'finalized backup VFS authority is durable');
END;

-- The existing replica authority remains the cloud-resident recovery and
-- predecessor contract. VFS is a separately finalized derived projection; it
-- must not create a circular dependency inside the publication-finalization
-- trigger or make recovery depend on retaining browse JSON in D1.
CREATE VIEW backup_verified_complete_generation_authority AS
SELECT authority.*
  FROM backup_verified_replica_authority authority
  JOIN backup_vfs_finalizations vfs
    ON vfs.backup_replica_plan_id = authority.backup_replica_plan_id;

CREATE VIEW backup_verified_vfs_generations AS
SELECT COALESCE(backup_set.dataset_id, backup_set.backup_set_id) AS archive_id,
       backup_set.backup_set_id,
       authority.backup_replica_plan_id,
       authority.backup_destination_id,
       authority.destination_generation,
       authority.failure_domain,
       authority.verified_at_ms,
       authority.full_readback_verified,
       vfs.task_id, vfs.attempt, vfs.archive_root_sha256_hex,
       vfs.root_directory_id, vfs.root_directory_manifest_sha256_hex,
       vfs.directory_count, vfs.page_index_count, vfs.entry_page_count,
       vfs.file_count, vfs.total_logical_bytes
  FROM backup_verified_complete_generation_authority authority
  JOIN backup_sets backup_set ON backup_set.backup_set_id = authority.backup_set_id
  JOIN backup_vfs_finalizations vfs
    ON vfs.backup_replica_plan_id = authority.backup_replica_plan_id;

-- Full VFS JSON is a disposable D1 browse projection. The compact immutable
-- finalization above and the cloud-resident logical/replica indexes remain the
-- recovery authority. Keep a deliberately bounded number of full projections
-- per stable archive so high-cardinality datasets cannot grow D1 without
-- bound. A later migration may add a higher revision; existing receipts retain
-- the exact policy that authorized them.
CREATE TABLE backup_vfs_projection_retention_policies (
    policy_revision TEXT PRIMARY KEY,
    browseable_generations INTEGER NOT NULL CHECK (
        browseable_generations BETWEEN 1 AND 1000
    ),
    created_at_ms INTEGER NOT NULL CHECK (created_at_ms > 0)
);
INSERT INTO backup_vfs_projection_retention_policies VALUES (
    'carrack-backup-vfs-projection-retention/v1', 30, 1
);

CREATE TRIGGER backup_vfs_projection_retention_policies_update_forbidden
BEFORE UPDATE ON backup_vfs_projection_retention_policies
BEGIN
    SELECT RAISE(ABORT, 'backup VFS projection retention policies are immutable');
END;

CREATE TRIGGER backup_vfs_projection_retention_policies_delete_forbidden
BEFORE DELETE ON backup_vfs_projection_retention_policies
BEGIN
    SELECT RAISE(ABORT, 'backup VFS projection retention policies are durable');
END;

CREATE VIEW backup_vfs_projection_inventory AS
SELECT COALESCE(backup_set.dataset_id, backup_set.backup_set_id) AS archive_id,
       plan.backup_set_id, vfs.backup_replica_plan_id,
       vfs.task_id, vfs.attempt, vfs.archive_root_sha256_hex,
       vfs.root_directory_id, vfs.root_directory_manifest_sha256_hex,
       vfs.directory_manifest_set_root_hex, vfs.page_index_set_root_hex,
       vfs.entry_page_set_root_hex, vfs.directory_count,
       vfs.page_index_count, vfs.entry_page_count, vfs.file_count,
       vfs.total_logical_bytes, vfs.finalized_at_ms
  FROM backup_vfs_finalizations vfs
  JOIN backup_replica_plans plan
    ON plan.backup_replica_plan_id = vfs.backup_replica_plan_id
  JOIN backup_sets backup_set ON backup_set.backup_set_id = plan.backup_set_id;

-- This immutable receipt authorizes deletion of only the redundant D1 browse
-- projection. It binds the exact retired root/counts and proves that the
-- policy-required number of newer, full-readback-verified projections for the
-- same stable archive existed at authorization time.
CREATE TABLE backup_vfs_projection_retirements (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL CHECK (attempt > 0),
    backup_replica_plan_id TEXT NOT NULL UNIQUE
        REFERENCES backup_replica_plans(backup_replica_plan_id),
    archive_id TEXT NOT NULL,
    archive_root_sha256_hex TEXT NOT NULL CHECK (
        length(archive_root_sha256_hex) = 64
        AND archive_root_sha256_hex NOT GLOB '*[^0-9a-f]*'
    ),
    directory_manifest_set_root_hex TEXT NOT NULL CHECK (
        length(directory_manifest_set_root_hex) = 64
        AND directory_manifest_set_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    page_index_set_root_hex TEXT NOT NULL CHECK (
        length(page_index_set_root_hex) = 64
        AND page_index_set_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    entry_page_set_root_hex TEXT NOT NULL CHECK (
        length(entry_page_set_root_hex) = 64
        AND entry_page_set_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    artifact_count INTEGER NOT NULL CHECK (artifact_count > 0),
    evidence_page_count INTEGER NOT NULL CHECK (evidence_page_count > 0),
    retained_newer_generations INTEGER NOT NULL CHECK (
        retained_newer_generations BETWEEN 1 AND 1000
    ),
    newest_retained_backup_replica_plan_id TEXT NOT NULL
        REFERENCES backup_replica_plans(backup_replica_plan_id),
    policy_revision TEXT NOT NULL
        REFERENCES backup_vfs_projection_retention_policies(policy_revision),
    authorized_at_ms INTEGER NOT NULL CHECK (authorized_at_ms > 0),
    PRIMARY KEY (task_id, attempt),
    FOREIGN KEY (task_id, attempt)
        REFERENCES backup_vfs_finalizations(task_id, attempt)
);
CREATE INDEX backup_vfs_projection_retirements_archive
    ON backup_vfs_projection_retirements(archive_id, authorized_at_ms);

CREATE TRIGGER backup_vfs_projection_retirements_accept_exact_authority
BEFORE INSERT ON backup_vfs_projection_retirements
WHEN NOT EXISTS (
    SELECT 1
      FROM backup_vfs_projection_inventory retired
      JOIN backup_vfs_projection_retention_policies policy
        ON policy.policy_revision = NEW.policy_revision
      JOIN backup_verified_vfs_generations newest
        ON newest.backup_replica_plan_id =
           NEW.newest_retained_backup_replica_plan_id
     WHERE retired.task_id = NEW.task_id
       AND retired.attempt = NEW.attempt
       AND retired.backup_replica_plan_id = NEW.backup_replica_plan_id
       AND retired.archive_id = NEW.archive_id
       AND retired.archive_root_sha256_hex = NEW.archive_root_sha256_hex
       AND retired.directory_manifest_set_root_hex =
           NEW.directory_manifest_set_root_hex
       AND retired.page_index_set_root_hex = NEW.page_index_set_root_hex
       AND retired.entry_page_set_root_hex = NEW.entry_page_set_root_hex
       AND newest.archive_id = retired.archive_id
       AND NOT EXISTS (
           SELECT 1 FROM backup_vfs_projection_retention_policies newer_policy
            WHERE newer_policy.created_at_ms > policy.created_at_ms
       )
       AND (
           newest.verified_at_ms > retired.finalized_at_ms
           OR (
               newest.verified_at_ms = retired.finalized_at_ms
               AND newest.backup_replica_plan_id >
                   retired.backup_replica_plan_id
           )
       )
       AND NEW.retained_newer_generations = policy.browseable_generations
       AND NEW.artifact_count = (
           SELECT COUNT(*) FROM backup_publish_vfs_artifacts artifact
            WHERE artifact.task_id = retired.task_id
              AND artifact.attempt = retired.attempt
       )
       AND NEW.evidence_page_count = (
           SELECT COUNT(*) FROM backup_publish_vfs_evidence_pages page
            WHERE page.task_id = retired.task_id
              AND page.attempt = retired.attempt
       )
       AND (
           SELECT COUNT(*)
             FROM backup_verified_vfs_generations newer
            WHERE newer.archive_id = retired.archive_id
              AND (
                  newer.verified_at_ms > retired.finalized_at_ms
                  OR (
                      newer.verified_at_ms = retired.finalized_at_ms
                      AND newer.backup_replica_plan_id >
                          retired.backup_replica_plan_id
                  )
              )
              AND NOT EXISTS (
                  SELECT 1 FROM backup_vfs_projection_retirements prior
                   WHERE prior.task_id = newer.task_id
                     AND prior.attempt = newer.attempt
              )
       ) >= policy.browseable_generations
)
BEGIN
    SELECT RAISE(ABORT, 'backup VFS retirement lacks exact newer authority');
END;

CREATE TRIGGER backup_vfs_projection_retirements_update_forbidden
BEFORE UPDATE ON backup_vfs_projection_retirements
BEGIN
    SELECT RAISE(ABORT, 'backup VFS projection retirements are immutable');
END;

CREATE TRIGGER backup_vfs_projection_retirements_delete_forbidden
BEFORE DELETE ON backup_vfs_projection_retirements
BEGIN
    SELECT RAISE(ABORT, 'backup VFS projection retirements are durable');
END;

-- Failed staging attempts remain disposable. Finalized projections are
-- deletable only after the exact immutable retirement receipt exists. Artifact
-- rows are deleted before evidence pages, with the foreign key enforcing that
-- ordering across resumable Cron ticks.
CREATE TRIGGER backup_publish_vfs_evidence_pages_finalized_delete_forbidden
BEFORE DELETE ON backup_publish_vfs_evidence_pages
WHEN EXISTS (
    SELECT 1 FROM backup_vfs_finalizations finalization
     WHERE finalization.task_id = OLD.task_id
       AND finalization.attempt = OLD.attempt
)
AND NOT EXISTS (
    SELECT 1 FROM backup_vfs_projection_retirements retirement
     WHERE retirement.task_id = OLD.task_id
       AND retirement.attempt = OLD.attempt
)
BEGIN
    SELECT RAISE(ABORT, 'finalized backup VFS evidence lacks retirement authority');
END;

CREATE TRIGGER backup_publish_vfs_artifacts_finalized_delete_forbidden
BEFORE DELETE ON backup_publish_vfs_artifacts
WHEN EXISTS (
    SELECT 1 FROM backup_vfs_finalizations finalization
     WHERE finalization.task_id = OLD.task_id
       AND finalization.attempt = OLD.attempt
)
AND NOT EXISTS (
    SELECT 1 FROM backup_vfs_projection_retirements retirement
     WHERE retirement.task_id = OLD.task_id
       AND retirement.attempt = OLD.attempt
)
BEGIN
    SELECT RAISE(ABORT, 'finalized backup VFS artifacts lack retirement authority');
END;

CREATE VIEW backup_browseable_vfs_generations AS
SELECT generation.*
  FROM backup_verified_vfs_generations generation
 WHERE NOT EXISTS (
     SELECT 1 FROM backup_vfs_projection_retirements retirement
      WHERE retirement.task_id = generation.task_id
        AND retirement.attempt = generation.attempt
 );
