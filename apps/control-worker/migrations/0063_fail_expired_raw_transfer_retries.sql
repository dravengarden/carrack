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
    'audit_fail_expired_retry_' || substr(task_id, 6),
    'cloudflare-migration',
    'fail_expired_raw_transfer_retry',
    'task',
    task_id,
    json_object(
        'schema',
        'carrack-expired-raw-transfer-retry-failure/v1',
        'attempt',
        attempt_count,
        'reason',
        'task_deadline_elapsed_after_lease_expiry'
    ),
    deadline_ms
FROM tasks
WHERE task_kind = 'catalog.raw_transfer'
  AND state = 'retry_wait'
  AND attempt_count > 0
  AND deadline_ms <= CAST(strftime('%s', 'now') AS INTEGER) * 1000
ON CONFLICT(audit_event_id) DO NOTHING;

UPDATE tasks
SET state = 'failed',
    updated_at_ms = MAX(
        updated_at_ms,
        deadline_ms
    )
WHERE task_kind = 'catalog.raw_transfer'
  AND state = 'retry_wait'
  AND attempt_count > 0
  AND deadline_ms <= CAST(strftime('%s', 'now') AS INTEGER) * 1000;
