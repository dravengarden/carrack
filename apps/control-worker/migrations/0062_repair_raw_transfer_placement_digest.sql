INSERT INTO audit_events (
    audit_event_id,
    actor,
    action,
    resource_kind,
    resource_id,
    detail_json,
    created_at_ms
)
SELECT
    'audit_repair_raw_transfer_' || substr(task.task_id, 6),
    'cloudflare-migration',
    'repair_catalog_raw_transfer_placement_digest',
    'task',
    task.task_id,
    json_object(
        'schema',
        'carrack-catalog-raw-transfer-placement-digest-repair/v1',
        'placement_plan_id',
        placement.placement_plan_id,
        'placement_plan_digest_hex',
        placement.input_digest_hex,
        'reason',
        'admission_omitted_frozen_placement_digest'
    ),
    task.updated_at_ms
FROM tasks task
JOIN placement_plans placement USING (task_id)
WHERE task.task_kind = 'catalog.raw_transfer'
  AND task.state = 'pending'
  AND task.attempt_count = 0
  AND task.placement_plan_digest_hex IS NULL
  AND placement.decision = 'selected'
  AND placement.selected_executor_id = task.selected_executor_id
  AND placement.selected_executor_generation =
      task.selected_executor_generation
ON CONFLICT(audit_event_id) DO NOTHING;

UPDATE tasks
SET placement_plan_digest_hex = (
    SELECT placement.input_digest_hex
    FROM placement_plans placement
    WHERE placement.task_id = tasks.task_id
      AND placement.decision = 'selected'
      AND placement.selected_executor_id = tasks.selected_executor_id
      AND placement.selected_executor_generation =
          tasks.selected_executor_generation
)
WHERE task_kind = 'catalog.raw_transfer'
  AND state = 'pending'
  AND attempt_count = 0
  AND placement_plan_digest_hex IS NULL
  AND EXISTS (
      SELECT 1
      FROM placement_plans placement
      WHERE placement.task_id = tasks.task_id
        AND placement.decision = 'selected'
        AND placement.selected_executor_id = tasks.selected_executor_id
        AND placement.selected_executor_generation =
            tasks.selected_executor_generation
  );
