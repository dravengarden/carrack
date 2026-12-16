-- Admit bounded production publish evidence before the terminal task result,
-- then retain complete content plus replica-index verification authority.
PRAGMA foreign_keys = ON;

-- The production plan must bind the exact sharding policy already accepted for
-- the backup set. The nullable ALTER preserves migration compatibility for any
-- historical prepared rows; every new or newly accepted plan is non-null.
ALTER TABLE backup_replica_plans
    ADD COLUMN logical_index_policy_digest_hex TEXT CHECK (
        logical_index_policy_digest_hex IS NULL
        OR (length(logical_index_policy_digest_hex) = 64
            AND logical_index_policy_digest_hex NOT GLOB '*[^0-9a-f]*')
    );
ALTER TABLE backup_replica_plans
    ADD COLUMN replica_index_reservation_bytes INTEGER CHECK (
        replica_index_reservation_bytes IS NULL
        OR replica_index_reservation_bytes > 0
    );

CREATE TRIGGER backup_replica_plans_require_policy_and_dataset
BEFORE INSERT ON backup_replica_plans
WHEN NEW.logical_index_policy_digest_hex IS NULL
  OR NEW.replica_index_reservation_bytes IS NULL
  OR NOT EXISTS (
    SELECT 1
      FROM backup_set_logical_indexes logical
      JOIN backup_policies policy
        ON policy.backup_policy_id = NEW.backup_policy_id
     WHERE logical.backup_set_id = NEW.backup_set_id
       AND logical.logical_index_policy_digest_hex =
           NEW.logical_index_policy_digest_hex
       AND EXISTS (
           SELECT 1 FROM backup_set_members member
            WHERE member.backup_set_id = NEW.backup_set_id
       )
       AND NOT EXISTS (
           SELECT 1
             FROM backup_set_members member
             LEFT JOIN artifact_datasets binding
               ON binding.artifact_id = member.artifact_id
            WHERE member.backup_set_id = NEW.backup_set_id
              AND (binding.dataset_id IS NULL
                   OR binding.dataset_id != policy.dataset_id)
       )
)
BEGIN
    SELECT RAISE(ABORT, 'replica plan must bind the accepted index policy and dataset');
END;

CREATE TRIGGER backup_replica_plans_accept_policy_and_dataset
BEFORE UPDATE OF state ON backup_replica_plans
WHEN NEW.state = 'accepted' AND (
    NEW.logical_index_policy_digest_hex IS NULL
    OR NEW.replica_index_reservation_bytes IS NULL
    OR NOT EXISTS (
        SELECT 1
          FROM backup_set_logical_indexes logical
          JOIN backup_policies policy
            ON policy.backup_policy_id = NEW.backup_policy_id
         WHERE logical.backup_set_id = NEW.backup_set_id
           AND logical.logical_index_policy_digest_hex =
               NEW.logical_index_policy_digest_hex
           AND policy.status = 'active'
           AND EXISTS (
               SELECT 1 FROM backup_set_members member
                WHERE member.backup_set_id = NEW.backup_set_id
           )
           AND NOT EXISTS (
               SELECT 1
                 FROM backup_set_members member
                 LEFT JOIN artifact_datasets binding
                   ON binding.artifact_id = member.artifact_id
                WHERE member.backup_set_id = NEW.backup_set_id
                  AND (binding.dataset_id IS NULL
                       OR binding.dataset_id != policy.dataset_id)
           )
    )
)
BEGIN
    SELECT RAISE(ABORT, 'replica plan index policy or dataset drifted before acceptance');
END;

DROP TRIGGER backup_replica_plans_immutable_fields;
CREATE TRIGGER backup_replica_plans_immutable_fields
BEFORE UPDATE OF
    contract_schema,
    contract_digest_hex,
    backup_set_id,
    materialization_receipt_id,
    zfs_snapshot_guid,
    backup_policy_id,
    backup_destination_id,
    destination_generation,
    destination_account_identity_digest_hex,
    destination_root_identity_digest_hex,
    destination_capability_digest_hex,
    accepted_member_manifest_digest_hex,
    source_membership_root_hex,
    layout_registry_root_hex,
    logical_index_root_hex,
    logical_manifest_root_hex,
    logical_index_policy_digest_hex,
    replica_index_reservation_bytes,
    physical_plan_digest_hex,
    physical_policy_digest_hex,
    content_manifest_root_hex,
    member_count,
    total_logical_bytes,
    content_object_count,
    total_stored_bytes,
    adapter_kind,
    adapter_version,
    physical_planner_revision,
    packer_revision,
    content_verification_level,
    restore_drill_required,
    verification_policy_revision,
    prepared_by_executor_id,
    prepared_by_executor_generation,
    prepared_at_ms
ON backup_replica_plans
BEGIN
    SELECT RAISE(ABORT, 'replica plan authority fields are immutable');
END;

-- Provider version is part of normalized remote identity. Complete readback
-- evidence must retain the independently observed full-object digest.
ALTER TABLE backup_content_receipts
    ADD COLUMN provider_version TEXT CHECK (
        provider_version IS NULL OR length(provider_version) BETWEEN 1 AND 512
    );
ALTER TABLE backup_verification_receipts
    ADD COLUMN full_readback_sha256_hex TEXT CHECK (
        full_readback_sha256_hex IS NULL
        OR (length(full_readback_sha256_hex) = 64
            AND full_readback_sha256_hex NOT GLOB '*[^0-9a-f]*')
    );

CREATE TRIGGER backup_content_receipts_require_provider_version
BEFORE INSERT ON backup_content_receipts
WHEN NEW.provider_version IS NULL
  OR NEW.provider_version LIKE '%://%'
BEGIN
    SELECT RAISE(ABORT, 'content receipt requires a bounded provider version');
END;

CREATE TRIGGER backup_verification_receipts_require_full_digest
BEFORE INSERT ON backup_verification_receipts
WHEN (
    NEW.verification_level = 'full_readback' AND NOT EXISTS (
        SELECT 1
          FROM backup_content_receipts content
          JOIN backup_replica_plan_objects object
            ON object.backup_replica_plan_id = content.backup_replica_plan_id
           AND object.object_sequence = content.object_sequence
         WHERE content.backup_content_receipt_id = NEW.backup_content_receipt_id
           AND object.content_object_digest_hex = NEW.full_readback_sha256_hex
    )
) OR (
    NEW.verification_level != 'full_readback'
    AND NEW.full_readback_sha256_hex IS NOT NULL
)
BEGIN
    SELECT RAISE(ABORT, 'verification receipt full digest disagrees with planned bytes');
END;

DROP TRIGGER backup_content_receipts_immutable_fields;
CREATE TRIGGER backup_content_receipts_immutable_fields
BEFORE UPDATE OF
    backup_replica_plan_id,
    object_sequence,
    task_id,
    attempt,
    backup_destination_id,
    destination_generation,
    remote_key,
    remote_object_id,
    provider_version,
    remote_identity_digest_hex,
    object_bytes,
    part_size_bytes,
    parts_uploaded,
    ordered_part_receipts_digest_hex,
    created_at_ms
ON backup_content_receipts
BEGIN
    SELECT RAISE(ABORT, 'content receipt authority fields are immutable');
END;

-- Every staging row is tied to the still-live generic attempt and its bearer
-- hash. Exact retries compare request_digest_hex and never mutate a row.
CREATE TABLE backup_publish_content_receipt_pages (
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
    first_object_sequence INTEGER NOT NULL CHECK (first_object_sequence >= 0),
    last_object_sequence INTEGER NOT NULL CHECK (
        last_object_sequence >= first_object_sequence
    ),
    receipt_count INTEGER NOT NULL CHECK (receipt_count BETWEEN 1 AND 64),
    page_sha256_hex TEXT NOT NULL CHECK (
        length(page_sha256_hex) = 64
        AND page_sha256_hex NOT GLOB '*[^0-9a-f]*'
    ),
    page_bytes INTEGER NOT NULL CHECK (page_bytes BETWEEN 1 AND 49152),
    page_json TEXT NOT NULL CHECK (
        json_valid(page_json) AND length(CAST(page_json AS BLOB)) <= 49152
    ),
    request_digest_hex TEXT NOT NULL CHECK (
        length(request_digest_hex) = 64
        AND request_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    staged_at_ms INTEGER NOT NULL,
    PRIMARY KEY (task_id, attempt, page_sequence),
    FOREIGN KEY (task_id, attempt) REFERENCES task_attempts(task_id, attempt)
);

CREATE TABLE backup_publish_replica_index_pages (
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
    page_sha256_hex TEXT NOT NULL CHECK (
        length(page_sha256_hex) = 64
        AND page_sha256_hex NOT GLOB '*[^0-9a-f]*'
    ),
    page_bytes INTEGER NOT NULL CHECK (page_bytes BETWEEN 1 AND 49152),
    shard_count INTEGER NOT NULL CHECK (shard_count BETWEEN 1 AND 1024),
    member_count INTEGER NOT NULL CHECK (member_count > 0),
    total_logical_bytes INTEGER NOT NULL CHECK (total_logical_bytes > 0),
    page_json TEXT NOT NULL CHECK (
        json_valid(page_json) AND length(CAST(page_json AS BLOB)) <= 49152
    ),
    request_digest_hex TEXT NOT NULL CHECK (
        length(request_digest_hex) = 64
        AND request_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    staged_at_ms INTEGER NOT NULL,
    PRIMARY KEY (task_id, attempt, page_sequence),
    FOREIGN KEY (task_id, attempt) REFERENCES task_attempts(task_id, attempt)
);

CREATE TABLE backup_publish_replica_index_receipt_pages (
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
    receipt_count INTEGER NOT NULL CHECK (receipt_count BETWEEN 1 AND 32),
    page_sha256_hex TEXT NOT NULL CHECK (
        length(page_sha256_hex) = 64
        AND page_sha256_hex NOT GLOB '*[^0-9a-f]*'
    ),
    page_bytes INTEGER NOT NULL CHECK (page_bytes BETWEEN 1 AND 49152),
    page_json TEXT NOT NULL CHECK (
        json_valid(page_json) AND length(CAST(page_json AS BLOB)) <= 49152
    ),
    request_digest_hex TEXT NOT NULL CHECK (
        length(request_digest_hex) = 64
        AND request_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    staged_at_ms INTEGER NOT NULL,
    PRIMARY KEY (task_id, attempt, page_sequence),
    FOREIGN KEY (task_id, attempt) REFERENCES task_attempts(task_id, attempt)
);

CREATE TABLE backup_publish_replica_root_shells (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL CHECK (attempt > 0),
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
    page_count INTEGER NOT NULL CHECK (page_count > 0),
    shard_count INTEGER NOT NULL CHECK (shard_count >= page_count),
    shell_json TEXT NOT NULL CHECK (
        json_valid(shell_json) AND length(CAST(shell_json AS BLOB)) <= 49152
    ),
    request_digest_hex TEXT NOT NULL CHECK (
        length(request_digest_hex) = 64
        AND request_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    staged_at_ms INTEGER NOT NULL,
    PRIMARY KEY (task_id, attempt),
    FOREIGN KEY (task_id, attempt) REFERENCES task_attempts(task_id, attempt)
);

-- The same active-lease backstop applies to all four staging relations.
CREATE TRIGGER backup_publish_content_pages_require_active_lease
BEFORE INSERT ON backup_publish_content_receipt_pages
WHEN NOT EXISTS (
    SELECT 1
      FROM task_attempts attempt
      JOIN tasks task USING (task_id)
      JOIN backup_replica_publish_tasks publish USING (task_id)
      JOIN backup_replica_plans plan
        ON plan.backup_replica_plan_id = publish.backup_replica_plan_id
     WHERE attempt.task_id = NEW.task_id
       AND attempt.attempt = NEW.attempt
       AND attempt.executor_id = NEW.executor_id
       AND attempt.executor_generation = NEW.executor_generation
       AND attempt.lease_token_hash_hex = NEW.lease_token_hash_hex
       AND attempt.finished_at_ms IS NULL
       AND attempt.lease_expires_at_ms > NEW.staged_at_ms
       AND task.state IN ('leased', 'running')
       AND task.attempt_count = NEW.attempt
       AND task.deadline_ms > NEW.staged_at_ms
       AND plan.state = 'accepted'
       AND plan.contract_digest_hex = NEW.contract_digest_hex
)
BEGIN
    SELECT RAISE(ABORT, 'content receipt page lacks an active exact publish lease');
END;

CREATE TRIGGER backup_publish_index_pages_require_active_lease
BEFORE INSERT ON backup_publish_replica_index_pages
WHEN NOT EXISTS (
    SELECT 1
      FROM task_attempts attempt
      JOIN tasks task USING (task_id)
      JOIN backup_replica_publish_tasks publish USING (task_id)
      JOIN backup_replica_plans plan
        ON plan.backup_replica_plan_id = publish.backup_replica_plan_id
     WHERE attempt.task_id = NEW.task_id
       AND attempt.attempt = NEW.attempt
       AND attempt.executor_id = NEW.executor_id
       AND attempt.executor_generation = NEW.executor_generation
       AND attempt.lease_token_hash_hex = NEW.lease_token_hash_hex
       AND attempt.finished_at_ms IS NULL
       AND attempt.lease_expires_at_ms > NEW.staged_at_ms
       AND task.state IN ('leased', 'running')
       AND task.attempt_count = NEW.attempt
       AND task.deadline_ms > NEW.staged_at_ms
       AND plan.state = 'accepted'
       AND plan.contract_digest_hex = NEW.contract_digest_hex
)
BEGIN
    SELECT RAISE(ABORT, 'replica index page lacks an active exact publish lease');
END;

CREATE TRIGGER backup_publish_index_receipt_pages_require_active_lease
BEFORE INSERT ON backup_publish_replica_index_receipt_pages
WHEN NOT EXISTS (
    SELECT 1
      FROM task_attempts attempt
      JOIN tasks task USING (task_id)
      JOIN backup_replica_publish_tasks publish USING (task_id)
      JOIN backup_replica_plans plan
        ON plan.backup_replica_plan_id = publish.backup_replica_plan_id
     WHERE attempt.task_id = NEW.task_id
       AND attempt.attempt = NEW.attempt
       AND attempt.executor_id = NEW.executor_id
       AND attempt.executor_generation = NEW.executor_generation
       AND attempt.lease_token_hash_hex = NEW.lease_token_hash_hex
       AND attempt.finished_at_ms IS NULL
       AND attempt.lease_expires_at_ms > NEW.staged_at_ms
       AND task.state IN ('leased', 'running')
       AND task.attempt_count = NEW.attempt
       AND task.deadline_ms > NEW.staged_at_ms
       AND plan.state = 'accepted'
       AND plan.contract_digest_hex = NEW.contract_digest_hex
)
BEGIN
    SELECT RAISE(ABORT, 'replica index receipt page lacks an active exact publish lease');
END;

CREATE TRIGGER backup_publish_root_shells_require_active_lease
BEFORE INSERT ON backup_publish_replica_root_shells
WHEN NOT EXISTS (
    SELECT 1
      FROM task_attempts attempt
      JOIN tasks task USING (task_id)
      JOIN backup_replica_publish_tasks publish USING (task_id)
      JOIN backup_replica_plans plan
        ON plan.backup_replica_plan_id = publish.backup_replica_plan_id
     WHERE attempt.task_id = NEW.task_id
       AND attempt.attempt = NEW.attempt
       AND attempt.executor_id = NEW.executor_id
       AND attempt.executor_generation = NEW.executor_generation
       AND attempt.lease_token_hash_hex = NEW.lease_token_hash_hex
       AND attempt.finished_at_ms IS NULL
       AND attempt.lease_expires_at_ms > NEW.staged_at_ms
       AND task.state IN ('leased', 'running')
       AND task.attempt_count = NEW.attempt
       AND task.deadline_ms > NEW.staged_at_ms
       AND plan.state = 'accepted'
       AND plan.contract_digest_hex = NEW.contract_digest_hex
)
BEGIN
    SELECT RAISE(ABORT, 'replica root shell lacks an active exact publish lease');
END;

CREATE TRIGGER backup_publish_content_pages_update_forbidden
BEFORE UPDATE ON backup_publish_content_receipt_pages
BEGIN SELECT RAISE(ABORT, 'staged content receipt pages are immutable'); END;
CREATE TRIGGER backup_publish_content_pages_delete_forbidden
BEFORE DELETE ON backup_publish_content_receipt_pages
BEGIN SELECT RAISE(ABORT, 'staged content receipt pages are durable'); END;
CREATE TRIGGER backup_publish_index_pages_update_forbidden
BEFORE UPDATE ON backup_publish_replica_index_pages
BEGIN SELECT RAISE(ABORT, 'staged replica index pages are immutable'); END;
CREATE TRIGGER backup_publish_index_pages_delete_forbidden
BEFORE DELETE ON backup_publish_replica_index_pages
BEGIN SELECT RAISE(ABORT, 'staged replica index pages are durable'); END;
CREATE TRIGGER backup_publish_index_receipt_pages_update_forbidden
BEFORE UPDATE ON backup_publish_replica_index_receipt_pages
BEGIN SELECT RAISE(ABORT, 'staged replica index receipt pages are immutable'); END;
CREATE TRIGGER backup_publish_index_receipt_pages_delete_forbidden
BEFORE DELETE ON backup_publish_replica_index_receipt_pages
BEGIN SELECT RAISE(ABORT, 'staged replica index receipt pages are durable'); END;
CREATE TRIGGER backup_publish_root_shells_update_forbidden
BEFORE UPDATE ON backup_publish_replica_root_shells
BEGIN SELECT RAISE(ABORT, 'staged replica root shells are immutable'); END;
CREATE TRIGGER backup_publish_root_shells_delete_forbidden
BEFORE DELETE ON backup_publish_replica_root_shells
BEGIN SELECT RAISE(ABORT, 'staged replica root shells are durable'); END;

-- Post-upload portable index artifacts are first-class verified authority.
CREATE TABLE backup_replica_index_receipts (
    backup_replica_index_receipt_id TEXT PRIMARY KEY,
    backup_replica_plan_id TEXT NOT NULL REFERENCES backup_replica_plans(backup_replica_plan_id),
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL CHECK (attempt > 0),
    index_kind TEXT NOT NULL CHECK (index_kind IN (
        'location_manifest', 'location_list', 'replica_root'
    )),
    plan_identity TEXT NOT NULL CHECK (length(plan_identity) BETWEEN 1 AND 192),
    stored_sha256_hex TEXT NOT NULL CHECK (
        length(stored_sha256_hex) = 64
        AND stored_sha256_hex NOT GLOB '*[^0-9a-f]*'
    ),
    stored_bytes INTEGER NOT NULL CHECK (stored_bytes > 0),
    backup_destination_id TEXT NOT NULL,
    destination_generation TEXT NOT NULL,
    remote_key TEXT NOT NULL CHECK (length(remote_key) BETWEEN 1 AND 1024),
    remote_object_id TEXT NOT NULL CHECK (length(remote_object_id) BETWEEN 1 AND 512),
    provider_version TEXT NOT NULL CHECK (length(provider_version) BETWEEN 1 AND 512),
    remote_identity_digest_hex TEXT NOT NULL CHECK (
        length(remote_identity_digest_hex) = 64
        AND remote_identity_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    part_size_bytes INTEGER CHECK (part_size_bytes IS NULL OR part_size_bytes > 0),
    parts_uploaded INTEGER NOT NULL CHECK (parts_uploaded >= 0),
    ordered_part_receipts_digest_hex TEXT CHECK (
        ordered_part_receipts_digest_hex IS NULL
        OR (length(ordered_part_receipts_digest_hex) = 64
            AND ordered_part_receipts_digest_hex NOT GLOB '*[^0-9a-f]*')
    ),
    verification_level TEXT NOT NULL CHECK (verification_level IN (
        'deterministic_ranges', 'full_readback'
    )),
    verified_bytes INTEGER NOT NULL CHECK (verified_bytes > 0),
    sample_count INTEGER NOT NULL CHECK (sample_count > 0),
    full_readback_sha256_hex TEXT CHECK (
        full_readback_sha256_hex IS NULL
        OR (length(full_readback_sha256_hex) = 64
            AND full_readback_sha256_hex NOT GLOB '*[^0-9a-f]*')
    ),
    evidence_root_hex TEXT NOT NULL CHECK (
        length(evidence_root_hex) = 64
        AND evidence_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    state TEXT NOT NULL CHECK (state IN ('verified', 'rejected')),
    created_at_ms INTEGER NOT NULL,
    UNIQUE (backup_replica_plan_id, index_kind, plan_identity),
    FOREIGN KEY (task_id, attempt) REFERENCES backup_replica_attempts(task_id, attempt),
    FOREIGN KEY (backup_destination_id, destination_generation)
        REFERENCES backup_destinations(backup_destination_id, destination_generation)
);

CREATE INDEX backup_replica_index_receipts_plan_state
    ON backup_replica_index_receipts(
        backup_replica_plan_id, state, index_kind, plan_identity
    );

CREATE TRIGGER backup_replica_index_receipts_require_exact_authority
BEFORE INSERT ON backup_replica_index_receipts
WHEN NEW.state != 'verified' OR NOT EXISTS (
    SELECT 1
      FROM backup_replica_plans plan
      JOIN backup_replica_publish_tasks publish
        ON publish.backup_replica_plan_id = plan.backup_replica_plan_id
      JOIN backup_replica_attempts attempt
        ON attempt.task_id = publish.task_id
       AND attempt.attempt = NEW.attempt
     WHERE plan.backup_replica_plan_id = NEW.backup_replica_plan_id
       AND plan.state = 'accepted'
       AND publish.task_id = NEW.task_id
       AND attempt.outcome = 'succeeded'
       AND plan.backup_destination_id = NEW.backup_destination_id
       AND plan.destination_generation = NEW.destination_generation
       AND NEW.provider_version NOT LIKE '%://%'
       AND NEW.remote_key =
           'Carrack/destinations/' || plan.backup_destination_id || '/' ||
           CASE NEW.index_kind
               WHEN 'location_manifest' THEN
                   'indexes/replica/manifests/' || NEW.stored_sha256_hex || '.jsonl.zst'
               WHEN 'location_list' THEN
                   'indexes/replica/lists/' || NEW.stored_sha256_hex || '.json'
               WHEN 'replica_root' THEN
                   'backup-sets/' || plan.backup_set_id || '/replica-root-' ||
                   NEW.stored_sha256_hex || '.json'
           END
       AND CASE NEW.verification_level
               WHEN 'deterministic_ranges' THEN 2
               WHEN 'full_readback' THEN 3
           END >= CASE plan.content_verification_level
               WHEN 'deterministic_ranges' THEN 2
               WHEN 'full_readback' THEN 3
           END
       AND (
           (NEW.verification_level = 'full_readback'
            AND NEW.verified_bytes = NEW.stored_bytes
            AND NEW.full_readback_sha256_hex = NEW.stored_sha256_hex)
           OR (NEW.verification_level = 'deterministic_ranges'
               AND NEW.verified_bytes <= NEW.stored_bytes
               AND NEW.full_readback_sha256_hex IS NULL)
       )
)
BEGIN
    SELECT RAISE(ABORT, 'replica index receipt lacks exact verified authority');
END;

CREATE TRIGGER backup_replica_index_receipts_remote_identity_continuity
BEFORE INSERT ON backup_replica_index_receipts
WHEN EXISTS (
    SELECT 1 FROM backup_replica_index_receipts prior
     WHERE prior.backup_destination_id = NEW.backup_destination_id
       AND prior.destination_generation = NEW.destination_generation
       AND (
           (prior.remote_key = NEW.remote_key AND (
                prior.remote_object_id != NEW.remote_object_id
                OR prior.provider_version != NEW.provider_version
                OR prior.remote_identity_digest_hex != NEW.remote_identity_digest_hex
                OR prior.stored_bytes != NEW.stored_bytes
           ))
           OR (prior.remote_object_id = NEW.remote_object_id
               AND prior.remote_key != NEW.remote_key)
       )
) OR EXISTS (
    SELECT 1 FROM backup_content_receipts prior
     WHERE prior.backup_destination_id = NEW.backup_destination_id
       AND prior.destination_generation = NEW.destination_generation
       AND prior.remote_object_id = NEW.remote_object_id
       AND prior.remote_key != NEW.remote_key
)
BEGIN
    SELECT RAISE(ABORT, 'replica index remote identity changed or aliases another key');
END;

CREATE TRIGGER backup_replica_index_receipts_immutable_fields
BEFORE UPDATE OF
    backup_replica_plan_id, task_id, attempt, index_kind, plan_identity,
    stored_sha256_hex, stored_bytes, backup_destination_id,
    destination_generation, remote_key, remote_object_id, provider_version,
    remote_identity_digest_hex, part_size_bytes, parts_uploaded,
    ordered_part_receipts_digest_hex, verification_level, verified_bytes,
    sample_count, full_readback_sha256_hex, evidence_root_hex, created_at_ms
ON backup_replica_index_receipts
BEGIN
    SELECT RAISE(ABORT, 'replica index receipt authority fields are immutable');
END;

CREATE TRIGGER backup_replica_index_receipts_state_transition
BEFORE UPDATE OF state ON backup_replica_index_receipts
WHEN NOT (OLD.state = 'verified' AND NEW.state = 'rejected')
BEGIN
    SELECT RAISE(ABORT, 'invalid replica index receipt state transition');
END;

CREATE TRIGGER backup_replica_index_receipts_delete_forbidden
BEFORE DELETE ON backup_replica_index_receipts
BEGIN
    SELECT RAISE(ABORT, 'replica index receipts are durable authority');
END;

DROP TRIGGER backup_content_receipts_remote_identity_continuity;
CREATE TRIGGER backup_content_receipts_remote_identity_continuity
BEFORE INSERT ON backup_content_receipts
WHEN EXISTS (
    SELECT 1
      FROM backup_content_receipts prior
     WHERE prior.backup_destination_id = NEW.backup_destination_id
       AND prior.destination_generation = NEW.destination_generation
       AND (
           (prior.remote_key = NEW.remote_key AND (
                prior.remote_object_id != NEW.remote_object_id
                OR prior.provider_version != NEW.provider_version
                OR prior.remote_identity_digest_hex != NEW.remote_identity_digest_hex
                OR prior.object_bytes != NEW.object_bytes
           ))
           OR (prior.remote_object_id = NEW.remote_object_id
               AND prior.remote_key != NEW.remote_key)
       )
) OR EXISTS (
    SELECT 1 FROM backup_replica_index_receipts prior
     WHERE prior.backup_destination_id = NEW.backup_destination_id
       AND prior.destination_generation = NEW.destination_generation
       AND prior.remote_object_id = NEW.remote_object_id
       AND prior.remote_key != NEW.remote_key
)
BEGIN
    SELECT RAISE(ABORT, 'remote content identity changed or aliases another key');
END;

-- Publication summaries bind all staged page roots without embedding the
-- unbounded evidence in the terminal task result.
ALTER TABLE backup_replica_publications
    ADD COLUMN content_receipt_manifest_root_hex TEXT CHECK (
        content_receipt_manifest_root_hex IS NULL
        OR (length(content_receipt_manifest_root_hex) = 64
            AND content_receipt_manifest_root_hex NOT GLOB '*[^0-9a-f]*')
    );
ALTER TABLE backup_replica_publications
    ADD COLUMN content_receipt_page_count INTEGER CHECK (
        content_receipt_page_count IS NULL OR content_receipt_page_count > 0
    );
ALTER TABLE backup_replica_publications
    ADD COLUMN content_receipt_count INTEGER CHECK (
        content_receipt_count IS NULL OR content_receipt_count > 0
    );
ALTER TABLE backup_replica_publications
    ADD COLUMN replica_index_receipt_manifest_root_hex TEXT CHECK (
        replica_index_receipt_manifest_root_hex IS NULL
        OR (length(replica_index_receipt_manifest_root_hex) = 64
            AND replica_index_receipt_manifest_root_hex NOT GLOB '*[^0-9a-f]*')
    );
ALTER TABLE backup_replica_publications
    ADD COLUMN replica_index_receipt_count INTEGER CHECK (
        replica_index_receipt_count IS NULL OR replica_index_receipt_count > 0
    );

CREATE TRIGGER backup_replica_publications_require_complete_summaries
BEFORE INSERT ON backup_replica_publications
WHEN NEW.content_receipt_manifest_root_hex IS NULL
  OR NEW.content_receipt_page_count IS NULL
  OR NEW.content_receipt_count IS NULL
  OR NEW.replica_index_receipt_manifest_root_hex IS NULL
  OR NEW.replica_index_receipt_count IS NULL
  OR NOT EXISTS (
      SELECT 1 FROM backup_replica_plans plan
       WHERE plan.backup_replica_plan_id = NEW.backup_replica_plan_id
         AND NEW.content_receipt_count = plan.content_object_count
         AND (SELECT COUNT(*) FROM backup_replica_index_receipts receipt
               WHERE receipt.backup_replica_plan_id = plan.backup_replica_plan_id
                 AND receipt.state = 'verified') = NEW.replica_index_receipt_count
  )
BEGIN
    SELECT RAISE(ABORT, 'replica publication summary is incomplete');
END;

DROP TRIGGER backup_replica_publications_immutable_fields;
CREATE TRIGGER backup_replica_publications_immutable_fields
BEFORE UPDATE OF
    backup_replica_plan_id,
    replica_root_hex,
    physical_location_root_hex,
    remote_identity_root_hex,
    receipt_digest_hex,
    content_receipt_manifest_root_hex,
    content_receipt_page_count,
    content_receipt_count,
    replica_index_receipt_manifest_root_hex,
    replica_index_receipt_count,
    reported_at_ms
ON backup_replica_publications
BEGIN
    SELECT RAISE(ABORT, 'replica publication authority fields are immutable');
END;

CREATE TRIGGER backup_replica_publications_verify_complete_index
BEFORE UPDATE OF state ON backup_replica_publications
WHEN NEW.state = 'verified' AND NOT EXISTS (
    SELECT 1 FROM backup_replica_plans plan
     WHERE plan.backup_replica_plan_id = NEW.backup_replica_plan_id
       AND (SELECT COUNT(*) FROM backup_replica_index_receipts receipt
             WHERE receipt.backup_replica_plan_id = plan.backup_replica_plan_id
               AND receipt.state = 'verified') = NEW.replica_index_receipt_count
)
BEGIN
    SELECT RAISE(ABORT, 'replica publication lacks every verified index artifact');
END;

DROP VIEW backup_verified_replica_authority;
CREATE VIEW backup_verified_replica_authority AS
SELECT plan.backup_replica_plan_id,
       plan.backup_set_id,
       plan.backup_destination_id,
       plan.destination_generation,
       destination.failure_domain,
       publication.verified_at_ms,
       CASE WHEN (
           SELECT COUNT(DISTINCT content.backup_content_receipt_id)
             FROM backup_content_receipts content
             JOIN backup_verification_receipts verification
               ON verification.backup_content_receipt_id =
                  content.backup_content_receipt_id
              AND verification.verification_level = 'full_readback'
              AND verification.full_readback_sha256_hex IS NOT NULL
            WHERE content.backup_replica_plan_id = plan.backup_replica_plan_id
              AND content.state = 'verified'
       ) = plan.content_object_count
       AND (
           SELECT COUNT(*) FROM backup_replica_index_receipts receipt
            WHERE receipt.backup_replica_plan_id = plan.backup_replica_plan_id
              AND receipt.state = 'verified'
              AND receipt.verification_level = 'full_readback'
              AND receipt.full_readback_sha256_hex = receipt.stored_sha256_hex
       ) = publication.replica_index_receipt_count
       THEN 1 ELSE 0 END AS full_readback_verified
  FROM backup_replica_plans plan
  JOIN backup_replica_publications publication
    ON publication.backup_replica_plan_id = plan.backup_replica_plan_id
   AND publication.state = 'verified'
  JOIN backup_destinations destination
    ON destination.backup_destination_id = plan.backup_destination_id
   AND destination.destination_generation = plan.destination_generation
   AND destination.status = 'active'
 WHERE plan.state = 'accepted'
   AND publication.content_receipt_count = plan.content_object_count
   AND (SELECT COUNT(*) FROM backup_content_receipts content
         WHERE content.backup_replica_plan_id = plan.backup_replica_plan_id)
       = plan.content_object_count
   AND (SELECT COUNT(*) FROM backup_content_receipts content
         WHERE content.backup_replica_plan_id = plan.backup_replica_plan_id
           AND content.state = 'verified') = plan.content_object_count
   AND (SELECT COUNT(*) FROM backup_replica_index_receipts receipt
         WHERE receipt.backup_replica_plan_id = plan.backup_replica_plan_id
           AND receipt.state = 'verified')
       = publication.replica_index_receipt_count;

-- The Worker cryptographically reconstructs every bounded staged page before
-- inserting this one terminal request. D1 then owns the atomic relational
-- projection: either every immutable receipt, publication, and task authority
-- row is committed together, or none of them is. A retry reads the exact
-- immutable request instead of replaying a partially successful statement
-- batch.
CREATE TABLE backup_publish_finalizations (
    task_id TEXT NOT NULL,
    attempt INTEGER NOT NULL CHECK (attempt > 0),
    backup_replica_plan_id TEXT NOT NULL UNIQUE
        REFERENCES backup_replica_plans(backup_replica_plan_id),
    executor_id TEXT NOT NULL REFERENCES executors(executor_id),
    executor_generation INTEGER NOT NULL CHECK (executor_generation > 0),
    contract_digest_hex TEXT NOT NULL CHECK (
        length(contract_digest_hex) = 64
        AND contract_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    result_receipt_digest_hex TEXT NOT NULL CHECK (
        length(result_receipt_digest_hex) = 64
        AND result_receipt_digest_hex NOT GLOB '*[^0-9a-f]*'
    ),
    replica_root_hex TEXT NOT NULL CHECK (
        length(replica_root_hex) = 64
        AND replica_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    physical_location_root_hex TEXT NOT NULL CHECK (
        length(physical_location_root_hex) = 64
        AND physical_location_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    remote_identity_root_hex TEXT NOT NULL CHECK (
        length(remote_identity_root_hex) = 64
        AND remote_identity_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    content_receipt_manifest_root_hex TEXT NOT NULL CHECK (
        length(content_receipt_manifest_root_hex) = 64
        AND content_receipt_manifest_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    content_receipt_page_count INTEGER NOT NULL CHECK (
        content_receipt_page_count > 0
    ),
    content_receipt_count INTEGER NOT NULL CHECK (content_receipt_count > 0),
    replica_index_receipt_manifest_root_hex TEXT NOT NULL CHECK (
        length(replica_index_receipt_manifest_root_hex) = 64
        AND replica_index_receipt_manifest_root_hex NOT GLOB '*[^0-9a-f]*'
    ),
    replica_index_receipt_count INTEGER NOT NULL CHECK (
        replica_index_receipt_count > 0
    ),
    finalized_at_ms INTEGER NOT NULL,
    PRIMARY KEY (task_id, attempt),
    FOREIGN KEY (task_id, attempt)
        REFERENCES task_attempt_results(task_id, attempt)
);

CREATE TRIGGER backup_publish_finalizations_require_exact_evidence
BEFORE INSERT ON backup_publish_finalizations
WHEN NOT EXISTS (
    SELECT 1
      FROM backup_replica_publish_tasks publish
      JOIN backup_replica_plans plan
        ON plan.backup_replica_plan_id = publish.backup_replica_plan_id
      JOIN tasks task ON task.task_id = publish.task_id
      JOIN task_attempts attempt
        ON attempt.task_id = publish.task_id
       AND attempt.attempt = NEW.attempt
      JOIN task_attempt_results result
        ON result.task_id = attempt.task_id
       AND result.attempt = attempt.attempt
      JOIN backup_publish_replica_root_shells root
        ON root.task_id = attempt.task_id
       AND root.attempt = attempt.attempt
     WHERE publish.task_id = NEW.task_id
       AND plan.backup_replica_plan_id = NEW.backup_replica_plan_id
       AND plan.state = 'accepted'
       AND plan.contract_digest_hex = NEW.contract_digest_hex
       AND plan.content_object_count = NEW.content_receipt_count
       AND task.state = 'output_uploaded'
       AND task.attempt_count = NEW.attempt
       AND attempt.executor_id = NEW.executor_id
       AND attempt.executor_generation = NEW.executor_generation
       AND attempt.finished_at_ms IS NOT NULL
       AND attempt.outcome = 'succeeded'
       AND attempt.receipt_digest_hex = NEW.result_receipt_digest_hex
       AND result.executor_id = NEW.executor_id
       AND result.executor_generation = NEW.executor_generation
       AND result.outcome = 'succeeded'
       AND result.receipt_digest_hex = NEW.result_receipt_digest_hex
       AND result.report_schema =
           'carrack-backup-replica-publish-result/v1'
       AND result.reported_at_ms = NEW.finalized_at_ms
       AND json_extract(result.report_json, '$.schema') =
           'carrack-backup-replica-publish-result/v1'
       AND json_extract(result.report_json, '$.contract_digest') =
           NEW.contract_digest_hex
       AND json_extract(
               result.report_json, '$.content_receipt_manifest_root'
           ) = NEW.content_receipt_manifest_root_hex
       AND json_extract(result.report_json, '$.content_receipt_page_count') =
           NEW.content_receipt_page_count
       AND json_extract(result.report_json, '$.content_receipt_count') =
           NEW.content_receipt_count
       AND json_extract(result.report_json, '$.replica_index_root_sha256') =
           NEW.replica_root_hex
       AND json_extract(
               result.report_json, '$.replica_index_receipt_manifest_root'
           ) = NEW.replica_index_receipt_manifest_root_hex
       AND json_extract(
               result.report_json, '$.replica_index_receipt_count'
           ) = NEW.replica_index_receipt_count
       AND root.executor_id = NEW.executor_id
       AND root.executor_generation = NEW.executor_generation
       AND root.contract_digest_hex = NEW.contract_digest_hex
       AND json_extract(root.shell_json, '$.physical_location_root') =
           NEW.physical_location_root_hex
       AND json_extract(root.shell_json, '$.remote_identity_root') =
           NEW.remote_identity_root_hex
       AND root.page_count = (
           SELECT COUNT(*) FROM backup_publish_replica_index_pages page
            WHERE page.task_id = NEW.task_id AND page.attempt = NEW.attempt
       )
       AND (SELECT COUNT(*)
              FROM backup_publish_content_receipt_pages page
             WHERE page.task_id = NEW.task_id
               AND page.attempt = NEW.attempt) =
           NEW.content_receipt_page_count
       AND (SELECT MIN(page.page_sequence)
              FROM backup_publish_content_receipt_pages page
             WHERE page.task_id = NEW.task_id
               AND page.attempt = NEW.attempt) = 0
       AND (SELECT MAX(page.page_sequence)
              FROM backup_publish_content_receipt_pages page
             WHERE page.task_id = NEW.task_id
               AND page.attempt = NEW.attempt) =
           NEW.content_receipt_page_count - 1
       AND (SELECT SUM(page.receipt_count)
              FROM backup_publish_content_receipt_pages page
             WHERE page.task_id = NEW.task_id
               AND page.attempt = NEW.attempt) = NEW.content_receipt_count
       AND (SELECT MIN(page.first_object_sequence)
              FROM backup_publish_content_receipt_pages page
             WHERE page.task_id = NEW.task_id
               AND page.attempt = NEW.attempt) = 0
       AND (SELECT MAX(page.last_object_sequence)
              FROM backup_publish_content_receipt_pages page
             WHERE page.task_id = NEW.task_id
               AND page.attempt = NEW.attempt) = NEW.content_receipt_count - 1
       AND NOT EXISTS (
           SELECT 1 FROM backup_publish_content_receipt_pages page
            WHERE page.task_id = NEW.task_id AND page.attempt = NEW.attempt
              AND (page.executor_id != NEW.executor_id
                   OR page.executor_generation != NEW.executor_generation
                   OR page.contract_digest_hex != NEW.contract_digest_hex)
       )
       AND (SELECT COUNT(*)
              FROM backup_publish_replica_index_pages page
             WHERE page.task_id = NEW.task_id
               AND page.attempt = NEW.attempt) > 0
       AND (SELECT MIN(page.page_sequence)
              FROM backup_publish_replica_index_pages page
             WHERE page.task_id = NEW.task_id
               AND page.attempt = NEW.attempt) = 0
       AND (SELECT MAX(page.page_sequence)
              FROM backup_publish_replica_index_pages page
             WHERE page.task_id = NEW.task_id
               AND page.attempt = NEW.attempt) = root.page_count - 1
       AND NOT EXISTS (
           SELECT 1 FROM backup_publish_replica_index_pages page
            WHERE page.task_id = NEW.task_id AND page.attempt = NEW.attempt
              AND (page.executor_id != NEW.executor_id
                   OR page.executor_generation != NEW.executor_generation
                   OR page.contract_digest_hex != NEW.contract_digest_hex)
       )
       AND (SELECT COUNT(*)
              FROM backup_publish_replica_index_receipt_pages page
             WHERE page.task_id = NEW.task_id
               AND page.attempt = NEW.attempt) > 0
       AND (SELECT MIN(page.page_sequence)
              FROM backup_publish_replica_index_receipt_pages page
             WHERE page.task_id = NEW.task_id
               AND page.attempt = NEW.attempt) = 0
       AND (SELECT MAX(page.page_sequence)
              FROM backup_publish_replica_index_receipt_pages page
             WHERE page.task_id = NEW.task_id
               AND page.attempt = NEW.attempt) =
           (SELECT COUNT(*)
              FROM backup_publish_replica_index_receipt_pages page
             WHERE page.task_id = NEW.task_id
               AND page.attempt = NEW.attempt) - 1
       AND (SELECT SUM(page.receipt_count)
              FROM backup_publish_replica_index_receipt_pages page
             WHERE page.task_id = NEW.task_id
               AND page.attempt = NEW.attempt) =
           NEW.replica_index_receipt_count
       AND NOT EXISTS (
           SELECT 1 FROM backup_publish_replica_index_receipt_pages page
            WHERE page.task_id = NEW.task_id AND page.attempt = NEW.attempt
              AND (page.executor_id != NEW.executor_id
                   OR page.executor_generation != NEW.executor_generation
                   OR page.contract_digest_hex != NEW.contract_digest_hex)
       )
)
BEGIN
    SELECT RAISE(ABORT, 'publish finalization lacks exact staged authority');
END;

CREATE TRIGGER backup_publish_finalizations_materialize_authority
AFTER INSERT ON backup_publish_finalizations
BEGIN
    INSERT INTO backup_replica_attempts
        (task_id, attempt, hawk_executor_id, hawk_executor_generation,
         claimed_at_ms, lease_expires_at_ms, finished_at_ms, outcome,
         failure_class)
    SELECT attempt.task_id, attempt.attempt, attempt.executor_id,
           attempt.executor_generation, attempt.leased_at_ms,
           attempt.lease_expires_at_ms, attempt.finished_at_ms,
           'succeeded', NULL
      FROM task_attempts attempt
     WHERE attempt.task_id = NEW.task_id
       AND attempt.attempt = NEW.attempt;

    INSERT INTO backup_content_receipts
        (backup_content_receipt_id, backup_replica_plan_id,
         object_sequence, task_id, attempt, backup_destination_id,
         destination_generation, remote_key, remote_object_id,
         remote_identity_digest_hex, object_bytes, part_size_bytes,
         parts_uploaded, ordered_part_receipts_digest_hex, state,
         created_at_ms, provider_version)
    SELECT 'bcr_' || NEW.contract_digest_hex || '_' ||
               printf('%010d', CAST(json_extract(
                   receipt.value, '$.object_sequence') AS INTEGER)),
           NEW.backup_replica_plan_id,
           CAST(json_extract(receipt.value, '$.object_sequence') AS INTEGER),
           NEW.task_id, NEW.attempt, plan.backup_destination_id,
           plan.destination_generation,
           'Carrack/destinations/' || plan.backup_destination_id || '/' ||
               CASE object.storage_kind
                   WHEN 'standalone' THEN
                       'objects/standalone/' || object.content_object_digest_hex
                   WHEN 'extent' THEN
                       'objects/extents/' || object.plan_identity || '-' ||
                       object.content_object_digest_hex
                   WHEN 'pack' THEN
                       'objects/packs/' || object.content_object_digest_hex ||
                       '.carpack'
                   WHEN 'logical_manifest' THEN
                       'indexes/logical/manifests/' ||
                       object.content_object_digest_hex || '.jsonl.zst'
                   WHEN 'logical_list' THEN
                       'indexes/logical/lists/' ||
                       object.content_object_digest_hex || '.json'
                   WHEN 'logical_root' THEN
                       'backup-sets/' || plan.backup_set_id ||
                       '/logical-root-' || object.content_object_digest_hex ||
                       '.json'
                   WHEN 'physical_plan' THEN
                       'plans/physical/' || object.content_object_digest_hex ||
                       '.json'
               END,
           json_extract(receipt.value, '$.remote_object_id'),
           json_extract(receipt.value, '$.remote_identity_digest'),
           CAST(json_extract(receipt.value, '$.object_bytes') AS INTEGER),
           CAST(json_extract(receipt.value, '$.part_size_bytes') AS INTEGER),
           CAST(json_extract(receipt.value, '$.parts_uploaded') AS INTEGER),
           json_extract(receipt.value, '$.ordered_part_receipts_digest'),
           'completed', NEW.finalized_at_ms,
           json_extract(receipt.value, '$.provider_version')
      FROM backup_publish_content_receipt_pages page
      JOIN json_each(page.page_json, '$.receipts') receipt
      JOIN backup_replica_plans plan
        ON plan.backup_replica_plan_id = NEW.backup_replica_plan_id
      JOIN backup_replica_plan_objects object
        ON object.backup_replica_plan_id = NEW.backup_replica_plan_id
       AND object.object_sequence = CAST(json_extract(
           receipt.value, '$.object_sequence') AS INTEGER)
     WHERE page.task_id = NEW.task_id AND page.attempt = NEW.attempt;

    INSERT INTO backup_verification_receipts
        (backup_verification_receipt_id, backup_content_receipt_id,
         task_id, attempt, verifier_executor_id,
         verifier_executor_generation, verification_level, verified_bytes,
         sample_count, evidence_root_hex, accepted_at_ms,
         full_readback_sha256_hex)
    SELECT 'bvr_' || NEW.contract_digest_hex || '_' ||
               printf('%010d', CAST(json_extract(
                   receipt.value, '$.object_sequence') AS INTEGER)),
           content.backup_content_receipt_id, NEW.task_id, NEW.attempt,
           NEW.executor_id, NEW.executor_generation,
           json_extract(receipt.value, '$.verification.level'),
           CAST(json_extract(
               receipt.value, '$.verification.verified_bytes') AS INTEGER),
           CAST(json_extract(
               receipt.value, '$.verification.sample_count') AS INTEGER),
           json_extract(receipt.value, '$.verification.evidence_root'),
           NEW.finalized_at_ms,
           json_extract(
               receipt.value, '$.verification.full_readback_sha256')
      FROM backup_publish_content_receipt_pages page
      JOIN json_each(page.page_json, '$.receipts') receipt
      JOIN backup_content_receipts content
        ON content.backup_replica_plan_id = NEW.backup_replica_plan_id
       AND content.object_sequence = CAST(json_extract(
           receipt.value, '$.object_sequence') AS INTEGER)
     WHERE page.task_id = NEW.task_id AND page.attempt = NEW.attempt;

    UPDATE backup_content_receipts
       SET state = 'verified'
     WHERE backup_replica_plan_id = NEW.backup_replica_plan_id
       AND task_id = NEW.task_id AND attempt = NEW.attempt
       AND state = 'completed';

    INSERT INTO backup_replica_index_receipts
        (backup_replica_index_receipt_id, backup_replica_plan_id,
         task_id, attempt, index_kind, plan_identity, stored_sha256_hex,
         stored_bytes, backup_destination_id, destination_generation,
         remote_key, remote_object_id, provider_version,
         remote_identity_digest_hex, part_size_bytes, parts_uploaded,
         ordered_part_receipts_digest_hex, verification_level,
         verified_bytes, sample_count, full_readback_sha256_hex,
         evidence_root_hex, state, created_at_ms)
    SELECT 'bir_' || NEW.contract_digest_hex || '_' ||
               json_extract(receipt.value, '$.kind') || '_' ||
               json_extract(receipt.value, '$.plan_identity'),
           NEW.backup_replica_plan_id, NEW.task_id, NEW.attempt,
           json_extract(receipt.value, '$.kind'),
           json_extract(receipt.value, '$.plan_identity'),
           json_extract(receipt.value, '$.stored_sha256'),
           CAST(json_extract(receipt.value, '$.stored_bytes') AS INTEGER),
           plan.backup_destination_id, plan.destination_generation,
           'Carrack/destinations/' || plan.backup_destination_id || '/' ||
               CASE json_extract(receipt.value, '$.kind')
                   WHEN 'location_manifest' THEN
                       'indexes/replica/manifests/' ||
                       json_extract(receipt.value, '$.stored_sha256') ||
                       '.jsonl.zst'
                   WHEN 'location_list' THEN
                       'indexes/replica/lists/' ||
                       json_extract(receipt.value, '$.stored_sha256') || '.json'
                   WHEN 'replica_root' THEN
                       'backup-sets/' || plan.backup_set_id ||
                       '/replica-root-' ||
                       json_extract(receipt.value, '$.stored_sha256') || '.json'
               END,
           json_extract(receipt.value, '$.remote_object_id'),
           json_extract(receipt.value, '$.provider_version'),
           json_extract(receipt.value, '$.remote_identity_digest'),
           CAST(json_extract(receipt.value, '$.part_size_bytes') AS INTEGER),
           CAST(json_extract(receipt.value, '$.parts_uploaded') AS INTEGER),
           json_extract(receipt.value, '$.ordered_part_receipts_digest'),
           json_extract(receipt.value, '$.verification.level'),
           CAST(json_extract(
               receipt.value, '$.verification.verified_bytes') AS INTEGER),
           CAST(json_extract(
               receipt.value, '$.verification.sample_count') AS INTEGER),
           json_extract(
               receipt.value, '$.verification.full_readback_sha256'),
           json_extract(receipt.value, '$.verification.evidence_root'),
           'verified', NEW.finalized_at_ms
      FROM backup_publish_replica_index_receipt_pages page
      JOIN json_each(page.page_json, '$.receipts') receipt
      JOIN backup_replica_plans plan
        ON plan.backup_replica_plan_id = NEW.backup_replica_plan_id
     WHERE page.task_id = NEW.task_id AND page.attempt = NEW.attempt;

    INSERT INTO backup_replica_publications
        (backup_replica_publication_id, backup_replica_plan_id,
         replica_root_hex, physical_location_root_hex,
         remote_identity_root_hex, receipt_digest_hex, state,
         reported_at_ms, verified_at_ms,
         content_receipt_manifest_root_hex, content_receipt_page_count,
         content_receipt_count, replica_index_receipt_manifest_root_hex,
         replica_index_receipt_count)
    VALUES (
        'brp_' || NEW.contract_digest_hex, NEW.backup_replica_plan_id,
        NEW.replica_root_hex, NEW.physical_location_root_hex,
        NEW.remote_identity_root_hex, NEW.result_receipt_digest_hex,
        'reported', NEW.finalized_at_ms, NULL,
        NEW.content_receipt_manifest_root_hex,
        NEW.content_receipt_page_count, NEW.content_receipt_count,
        NEW.replica_index_receipt_manifest_root_hex,
        NEW.replica_index_receipt_count
    );

    UPDATE backup_replica_publications
       SET state = 'verified', verified_at_ms = NEW.finalized_at_ms
     WHERE backup_replica_plan_id = NEW.backup_replica_plan_id
       AND state = 'reported';

    UPDATE tasks
       SET state = 'verified', updated_at_ms = NEW.finalized_at_ms
     WHERE task_id = NEW.task_id AND state = 'output_uploaded'
       AND EXISTS (
           SELECT 1 FROM backup_verified_replica_authority authority
            WHERE authority.backup_replica_plan_id =
                  NEW.backup_replica_plan_id
       );

    SELECT CASE WHEN NOT EXISTS (
        SELECT 1
          FROM tasks task
          JOIN backup_verified_replica_authority authority
            ON authority.backup_replica_plan_id =
               NEW.backup_replica_plan_id
         WHERE task.task_id = NEW.task_id AND task.state = 'verified'
    ) THEN RAISE(ABORT, 'publish finalization did not create exact authority') END;
END;

CREATE TRIGGER backup_publish_finalizations_update_forbidden
BEFORE UPDATE ON backup_publish_finalizations
BEGIN SELECT RAISE(ABORT, 'publish finalizations are immutable'); END;

CREATE TRIGGER backup_publish_finalizations_delete_forbidden
BEFORE DELETE ON backup_publish_finalizations
BEGIN SELECT RAISE(ABORT, 'publish finalizations are durable authority'); END;

-- Exact operator admission replay. The canonical contract remains in
-- task_specs; this row binds one external idempotency request to the plan and
-- task produced by the atomic admission transaction.
CREATE TABLE backup_replica_plan_admissions (
    idempotency_key TEXT PRIMARY KEY CHECK (length(idempotency_key) BETWEEN 16 AND 128),
    request_sha256_hex TEXT NOT NULL CHECK (
        length(request_sha256_hex) = 64
        AND request_sha256_hex NOT GLOB '*[^0-9a-f]*'
    ),
    backup_replica_plan_id TEXT NOT NULL UNIQUE
        REFERENCES backup_replica_plans(backup_replica_plan_id),
    task_id TEXT NOT NULL UNIQUE REFERENCES backup_replica_publish_tasks(task_id),
    response_json TEXT NOT NULL CHECK (json_valid(response_json)),
    admitted_at_ms INTEGER NOT NULL
);

CREATE TRIGGER backup_replica_plan_admissions_update_forbidden
BEFORE UPDATE ON backup_replica_plan_admissions
BEGIN SELECT RAISE(ABORT, 'backup replica plan admissions are immutable'); END;

CREATE TRIGGER backup_replica_plan_admissions_delete_forbidden
BEFORE DELETE ON backup_replica_plan_admissions
BEGIN SELECT RAISE(ABORT, 'backup replica plan admissions are durable authority'); END;
