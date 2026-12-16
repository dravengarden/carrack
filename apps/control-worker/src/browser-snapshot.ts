import { authenticateBrowser, browserCanMutate } from "./browser-auth";
import { queryAlertActivity } from "./alerts";
import { error, json } from "./http";
import type { Env } from "./types";

export async function getBrowserSnapshot(request: Request, env: Env): Promise<Response> {
    const identity = await authenticateBrowser(request, env);
    if (identity === null)
        return error("browser_authentication_required", "Cloudflare Access is required", 401);
    const nowMs = Date.now();
    const [
        policy,
        healthPolicy,
        alerts,
        dataCatalogs,
        executorPools,
        executors,
        lifecycles,
        executorHealth,
        tasks,
        taskStateCounts,
        storagePools,
        allowancePools,
        retentionEvidence,
        providerOperations,
        executorIdentities,
        telemetryDeliveries,
        operatorIntents,
        activeAutomationPreset,
        scheduleCursors,
        automationRuns,
        auditEvents,
    ] = await Promise.all([
        env.CONTROL_DB.prepare(
            `SELECT warning_before_ms, critical_before_ms, revision
               FROM lifecycle_monitor_policy WHERE policy_id = 'default'`,
        ).first<Record<string, unknown>>(),
        env.CONTROL_DB.prepare(
            `SELECT observation_warning_ms, observation_critical_ms,
                    spool_warning_percent, spool_critical_percent,
                    receipt_warning_age_ms, receipt_critical_age_ms, revision
               FROM executor_health_monitor_policy WHERE policy_id = 'default'`,
        ).first<Record<string, unknown>>(),
        env.CONTROL_DB.prepare(
            `SELECT alert_id, alert_kind, severity, resource_kind, resource_id,
                    resource_generation, resource_revision, state,
                    first_observed_at_ms, last_observed_at_ms
               FROM control_alerts
              WHERE state IN ('open', 'acknowledged')
              ORDER BY CASE severity WHEN 'critical' THEN 0 ELSE 1 END,
                       last_observed_at_ms DESC
              LIMIT 100`,
        ).all<Record<string, unknown>>(),
        env.CONTROL_DB.prepare(
            `SELECT s.source_id, s.name AS source_name, s.provider_kind,
                    s.status AS source_status,
                    d.dataset_id, d.name AS dataset_name, d.source_region,
                    d.policy_generation, d.status AS dataset_status,
                    c.catalog_id, c.source_bucket, c.active_generation,
                    c.committed_sequence, c.state AS catalog_state,
                    c.updated_at_ms AS catalog_updated_at_ms,
                    (
                      SELECT r.state FROM discovery_runs r
                       WHERE r.catalog_id = c.catalog_id
                       ORDER BY r.started_at_ms DESC, r.discovery_run_id DESC
                       LIMIT 1
                    ) AS latest_discovery_state,
                    (
                      SELECT r.listed_objects FROM discovery_runs r
                       WHERE r.catalog_id = c.catalog_id
                       ORDER BY r.started_at_ms DESC, r.discovery_run_id DESC
                       LIMIT 1
                    ) AS latest_listed_objects,
                    (
                      SELECT ds.state FROM delta_sets ds
                       WHERE ds.dataset_id = d.dataset_id
                       ORDER BY ds.created_at_ms DESC, ds.delta_set_id DESC
                       LIMIT 1
                    ) AS latest_delta_state,
                    (
                      SELECT ds.member_count FROM delta_sets ds
                       WHERE ds.dataset_id = d.dataset_id
                       ORDER BY ds.created_at_ms DESC, ds.delta_set_id DESC
                       LIMIT 1
                    ) AS latest_delta_members,
                    (
                      SELECT ds.source_bytes FROM delta_sets ds
                       WHERE ds.dataset_id = d.dataset_id
                       ORDER BY ds.created_at_ms DESC, ds.delta_set_id DESC
                       LIMIT 1
                    ) AS latest_delta_bytes
               FROM datasets d
               JOIN sources s ON s.source_id = d.source_id
               LEFT JOIN catalogs c ON c.dataset_id = d.dataset_id
              ORDER BY s.name, d.name, c.catalog_id
              LIMIT 100`,
        ).all<Record<string, unknown>>(),
        env.CONTROL_DB.prepare(
            `SELECT p.executor_pool_id, p.name, p.role, p.desired_count,
                    p.minimum_failure_domains, p.state, p.resource_generation,
                    p.updated_at_ms,
                    (
                      SELECT COALESCE(JSON_GROUP_ARRAY(JSON_OBJECT(
                        'provider_id', ordered.provider_id,
                        'preference', ordered.preference
                      )), '[]')
                        FROM (
                          SELECT pp.provider_id, pp.preference
                            FROM executor_pool_providers pp
                           WHERE pp.executor_pool_id = p.executor_pool_id
                           ORDER BY pp.preference, pp.provider_id
                        ) ordered
                    ) AS providers_json,
                    (
                      SELECT COUNT(*) FROM executor_pool_memberships m
                       WHERE m.executor_pool_id = p.executor_pool_id
                         AND m.state = 'planned'
                    ) AS planned_members,
                    (
                      SELECT COUNT(*) FROM executor_pool_memberships m
                       WHERE m.executor_pool_id = p.executor_pool_id
                         AND m.state = 'active'
                    ) AS active_members,
                    (
                      SELECT COUNT(*) FROM executor_pool_memberships m
                       WHERE m.executor_pool_id = p.executor_pool_id
                         AND m.state = 'draining'
                    ) AS draining_members,
                    (
                      SELECT COUNT(DISTINCT e.failure_domain)
                        FROM executor_pool_memberships m
                        JOIN executors e
                          ON e.executor_id = m.executor_id
                         AND e.generation = m.executor_generation
                       WHERE m.executor_pool_id = p.executor_pool_id
                         AND m.state = 'active'
                    ) AS active_failure_domains
               FROM executor_pools p
              ORDER BY
                CASE p.state
                  WHEN 'active' THEN 0
                  WHEN 'paused' THEN 1
                  WHEN 'retiring' THEN 2
                  ELSE 3
                END,
                p.executor_pool_id
              LIMIT 100`,
        ).all<Record<string, unknown>>(),
        env.CONTROL_DB.prepare(
            `SELECT e.executor_id, e.name, e.kind, e.provider, e.source_region,
                    e.failure_domain, e.generation, e.status,
                    e.last_observed_at_ms, e.created_at_ms, e.updated_at_ms,
                    (
                      SELECT GROUP_CONCAT(ordered.work_kind, ',')
                        FROM (
                          SELECT w.work_kind
                            FROM executor_work_kinds w
                           WHERE w.executor_id = e.executor_id
                           ORDER BY w.work_kind
                        ) ordered
                    ) AS work_kinds_csv
               FROM executors e
              ORDER BY
                CASE e.status
                  WHEN 'ready' THEN 0
                  WHEN 'enrolling' THEN 1
                  WHEN 'draining' THEN 2
                  WHEN 'offline' THEN 3
                  ELSE 4
                END,
                e.executor_id
              LIMIT 200`,
        ).all<Record<string, unknown>>(),
        env.CONTROL_DB.prepare(
            `SELECT l.executor_id, l.executor_generation, l.revision,
                    l.delete_at_ms,
                    CASE
                      WHEN d.state = 'dispatched' AND d.lease_expires_at_ms <= ?1
                        THEN 'uncertain'
                      WHEN l.delete_at_ms <= ?1 THEN 'overdue'
                      WHEN p.state IN ('planned', 'approved', 'dispatched')
                        THEN 'renewal_open'
                      ELSE 'armed'
                    END AS lifecycle_state
               FROM executor_provider_lifecycles l
               JOIN executor_provider_resources r
                 ON r.executor_id = l.executor_id
                AND r.executor_generation = l.executor_generation
                AND r.state IN ('active', 'draining')
               LEFT JOIN executor_lifecycle_renewal_plans p
                 ON p.executor_id = l.executor_id
                AND p.executor_generation = l.executor_generation
                AND p.state IN ('planned', 'approved', 'dispatched')
               LEFT JOIN executor_lifecycle_renewal_dispatches d
                 ON d.lifecycle_renewal_plan_id = p.lifecycle_renewal_plan_id
              ORDER BY l.delete_at_ms, l.executor_id
              LIMIT 200`,
        )
            .bind(nowMs)
            .all<Record<string, unknown>>(),
        env.CONTROL_DB.prepare(
            `SELECT e.executor_id, e.generation, e.status, e.created_at_ms,
                    o.local_state, o.role, o.uptime_ms,
                    o.spool_used_bytes, o.spool_limit_bytes,
                    o.receipt_outbox_files, o.oldest_receipt_age_ms,
                    o.observed_at_ms
               FROM executors e
               LEFT JOIN executor_observations_latest o
                 ON o.executor_id = e.executor_id
                AND o.executor_generation = e.generation
              WHERE e.status IN ('ready', 'draining')
              ORDER BY COALESCE(o.observed_at_ms, e.created_at_ms), e.executor_id
              LIMIT 200`,
        ).all<Record<string, unknown>>(),
        env.CONTROL_DB.prepare(
            `SELECT task_id, task_kind, source, dataset, source_region,
                        member_count, source_bytes, state,
                        selected_executor_id, selected_executor_generation,
                        not_before_ms, deadline_ms, lease_expires_at_ms,
                        attempt_count, updated_at_ms
                   FROM tasks
                  ORDER BY
                    CASE state
                      WHEN 'running' THEN 0
                      WHEN 'leased' THEN 1
                      WHEN 'pending' THEN 2
                      WHEN 'retry_wait' THEN 3
                      WHEN 'blocked' THEN 4
                      ELSE 5
                    END,
                    updated_at_ms DESC
                  LIMIT 100`,
        ).all<Record<string, unknown>>(),
        env.CONTROL_DB.prepare(
            `SELECT state, COUNT(*) AS task_count
                   FROM tasks
                  GROUP BY state
                  ORDER BY state`,
        ).all<Record<string, unknown>>(),
        env.CONTROL_DB.prepare(
            `SELECT p.storage_pool_id, p.name, p.bucket_name, p.location_hint,
                    p.jurisdiction, p.failure_domain, p.status, p.write_priority,
                    p.updated_at_ms,
                    (
                      SELECT COALESCE(JSON_GROUP_ARRAY(JSON_OBJECT(
                        'source_region', ordered.source_region,
                        'preference', ordered.preference
                      )), '[]')
                        FROM (
                          SELECT r.source_region, r.preference
                            FROM storage_pool_regions r
                           WHERE r.storage_pool_id = p.storage_pool_id
                           ORDER BY r.preference, r.source_region
                        ) ordered
                    ) AS regions_json,
                    COUNT(c.artifact_copy_id) AS copy_count,
                    COALESCE(SUM(CASE WHEN c.verification_state = 'reported' THEN 1 ELSE 0 END), 0)
                      AS reported_copies,
                    COALESCE(SUM(CASE WHEN c.verification_state = 'verified' THEN 1 ELSE 0 END), 0)
                      AS verified_copies,
                    COALESCE(SUM(CASE WHEN c.verification_state = 'rejected' THEN 1 ELSE 0 END), 0)
                      AS rejected_copies,
                    COALESCE(SUM(CASE WHEN c.verification_state = 'retired' THEN 1 ELSE 0 END), 0)
                      AS retired_copies,
                    COALESCE(SUM(CASE WHEN c.verification_state != 'retired'
                                      THEN c.stored_bytes ELSE 0 END), 0)
                      AS active_stored_bytes,
                    COALESCE(SUM(CASE WHEN c.delete_requested_at_ms IS NOT NULL
                                      AND c.deletion_verified_at_ms IS NULL
                                      THEN 1 ELSE 0 END), 0)
                      AS pending_deletions,
                    COALESCE(SUM(CASE WHEN c.deletion_verified_at_ms IS NOT NULL
                                      THEN 1 ELSE 0 END), 0)
                      AS verified_deletions
               FROM storage_pools p
               LEFT JOIN artifact_copies c ON c.storage_pool_id = p.storage_pool_id
              GROUP BY p.storage_pool_id
              ORDER BY p.write_priority, p.storage_pool_id
              LIMIT 100`,
        ).all<Record<string, unknown>>(),
        env.CONTROL_DB.prepare(
            `SELECT p.allowance_pool_id, p.aws_account_id, p.aws_region,
                    p.bundle_id, p.billing_month, p.included_transfer_bytes,
                    p.per_instance_monthly_transfer_bytes,
                    p.maximum_contributing_instances, p.safety_basis_points,
                    p.safety_reserve_bytes, p.state, p.model_revision,
                    p.updated_at_ms,
                    (
                      SELECT o.source_kind
                        FROM lightsail_network_observations o
                       WHERE o.allowance_pool_id = p.allowance_pool_id
                       ORDER BY o.coverage_end_ms DESC, o.observed_at_ms DESC
                       LIMIT 1
                    ) AS latest_source_kind,
                    (
                      SELECT o.coverage_end_ms
                        FROM lightsail_network_observations o
                       WHERE o.allowance_pool_id = p.allowance_pool_id
                       ORDER BY o.coverage_end_ms DESC, o.observed_at_ms DESC
                       LIMIT 1
                    ) AS latest_coverage_end_ms,
                    (
                      SELECT o.observed_at_ms
                        FROM lightsail_network_observations o
                       WHERE o.allowance_pool_id = p.allowance_pool_id
                       ORDER BY o.coverage_end_ms DESC, o.observed_at_ms DESC
                       LIMIT 1
                    ) AS latest_observed_at_ms,
                    (
                      SELECT o.complete
                        FROM lightsail_network_observations o
                       WHERE o.allowance_pool_id = p.allowance_pool_id
                       ORDER BY o.coverage_end_ms DESC, o.observed_at_ms DESC
                       LIMIT 1
                    ) AS latest_complete,
                    (
                      SELECT o.network_out_bytes
                        FROM lightsail_network_observations o
                       WHERE o.allowance_pool_id = p.allowance_pool_id
                       ORDER BY o.coverage_end_ms DESC, o.observed_at_ms DESC
                       LIMIT 1
                    ) AS latest_network_out_bytes,
                    (
                      SELECT o.contributed_instance_seconds
                        FROM lightsail_network_observations o
                       WHERE o.allowance_pool_id = p.allowance_pool_id
                       ORDER BY o.coverage_end_ms DESC, o.observed_at_ms DESC
                       LIMIT 1
                    ) AS latest_contributed_instance_seconds,
                    (
                      SELECT o.billed_overage_microusd
                        FROM lightsail_network_observations o
                       WHERE o.allowance_pool_id = p.allowance_pool_id
                       ORDER BY o.coverage_end_ms DESC, o.observed_at_ms DESC
                       LIMIT 1
                    ) AS latest_billed_overage_microusd,
                    COALESCE(SUM(CASE WHEN r.state = 'active'
                                      THEN r.reserved_network_bytes ELSE 0 END), 0)
                      AS active_reserved_bytes,
                    COALESCE(SUM(CASE WHEN r.state = 'active' THEN 1 ELSE 0 END), 0)
                      AS active_reservations,
                    COALESCE(SUM(CASE WHEN r.state = 'frozen' THEN 1 ELSE 0 END), 0)
                      AS frozen_reservations
               FROM lightsail_allowance_pools p
               LEFT JOIN allowance_reservations r
                 ON r.allowance_pool_id = p.allowance_pool_id
              GROUP BY p.allowance_pool_id
              ORDER BY p.billing_month DESC, p.aws_region, p.bundle_id
              LIMIT 100`,
        ).all<Record<string, unknown>>(),
        env.CONTROL_DB.prepare(
            `SELECT c.artifact_copy_id, c.artifact_id, ad.dataset_id,
                    d.name AS dataset_name, c.storage_pool_id, c.stored_bytes,
                    c.verification_state, c.staging_verified_at_ms,
                    c.delete_requested_at_ms, c.deletion_verified_at_ms,
                    p.policy_generation, p.required_replicas,
                    p.required_failure_domains, p.require_remote_readback,
                    p.safety_delay_ms,
                    EXISTS (
                      SELECT 1 FROM hawk_materialization_receipts h
                       WHERE h.artifact_copy_id = c.artifact_copy_id
                         AND h.state = 'accepted'
                    ) AS hawk_receipt_accepted,
                    (
                      SELECT COUNT(DISTINCT replica.backup_replica_plan_id)
                        FROM backup_set_members m
                        JOIN backup_sets s
                          ON s.backup_set_id = m.backup_set_id
                         AND s.state = 'verified'
                        JOIN backup_verified_replica_authority replica
                          ON replica.backup_set_id = s.backup_set_id
                       WHERE m.artifact_id = c.artifact_id
                    ) AS verified_backup_replicas,
                    (
                      SELECT COUNT(DISTINCT replica.failure_domain)
                        FROM backup_set_members m
                        JOIN backup_sets s
                          ON s.backup_set_id = m.backup_set_id
                         AND s.state = 'verified'
                        JOIN backup_verified_replica_authority replica
                          ON replica.backup_set_id = s.backup_set_id
                       WHERE m.artifact_id = c.artifact_id
                    ) AS verified_failure_domains,
                    (
                      SELECT COUNT(DISTINCT replica.backup_replica_plan_id)
                        FROM backup_set_members m
                        JOIN backup_sets s
                          ON s.backup_set_id = m.backup_set_id
                         AND s.state = 'verified'
                        JOIN backup_verified_replica_authority replica
                          ON replica.backup_set_id = s.backup_set_id
                         AND replica.full_readback_verified = 1
                       WHERE m.artifact_id = c.artifact_id
                    ) AS readback_replicas,
                    (
                      SELECT COUNT(*) FROM artifact_copy_leases l
                       WHERE l.artifact_copy_id = c.artifact_copy_id
                         AND l.released_at_ms IS NULL
                         AND l.lease_expires_at_ms > ?1
                    ) AS active_copy_leases,
                    rd.decision AS latest_decision,
                    rd.explanation_json AS latest_explanation_json,
                    rd.evaluated_at_ms AS latest_evaluated_at_ms,
                    rd.delete_not_before_ms
               FROM artifact_copies c
               JOIN artifact_datasets ad ON ad.artifact_id = c.artifact_id
               JOIN datasets d ON d.dataset_id = ad.dataset_id
               LEFT JOIN backup_policies p
                 ON p.dataset_id = ad.dataset_id
                AND p.policy_purpose = 'retention'
                AND p.status = 'active'
               LEFT JOIN retirement_decisions rd
                 ON rd.retirement_decision_id = (
                   SELECT candidate.retirement_decision_id
                     FROM retirement_decisions candidate
                    WHERE candidate.artifact_copy_id = c.artifact_copy_id
                    ORDER BY candidate.evaluated_at_ms DESC,
                             candidate.retirement_decision_id DESC
                    LIMIT 1
                 )
              WHERE c.verification_state != 'retired'
                 OR c.deletion_verified_at_ms IS NULL
              ORDER BY
                CASE COALESCE(rd.decision, 'unevaluated')
                  WHEN 'delete_requested' THEN 0
                  WHEN 'eligible' THEN 1
                  WHEN 'blocked' THEN 2
                  WHEN 'unevaluated' THEN 3
                  ELSE 4
                END,
                c.created_at_ms
              LIMIT 100`,
        )
            .bind(nowMs)
            .all<Record<string, unknown>>(),
        env.CONTROL_DB.prepare(
            `SELECT operation_id, operation_class, provider_id, operation_kind,
                    target_id, target_generation,
                    estimated_maximum_cost_microusd, plan_state,
                    created_at_ms, plan_expires_at_ms,
                    approved_maximum_cost_microusd, approval_expires_at_ms,
                    claimed_by, dispatch_lease_expires_at_ms, dispatch_state,
                    completed_at_ms
               FROM (
                 SELECT p.provider_operation_plan_id AS operation_id,
                        'executor_provider' AS operation_class,
                        p.provider_id, p.operation_kind,
                        COALESCE(json_extract(p.operation_json, '$.executor_id'),
                                 p.reconciliation_plan_id) AS target_id,
                        json_extract(p.operation_json, '$.executor_generation')
                          AS target_generation,
                        p.estimated_maximum_cost_microusd, p.state AS plan_state,
                        p.created_at_ms, p.expires_at_ms AS plan_expires_at_ms,
                        a.maximum_cost_microusd AS approved_maximum_cost_microusd,
                        a.expires_at_ms AS approval_expires_at_ms,
                        x.claimed_by,
                        x.lease_expires_at_ms AS dispatch_lease_expires_at_ms,
                        x.state AS dispatch_state, x.completed_at_ms
                   FROM executor_provider_operation_plans p
                   LEFT JOIN executor_provider_operation_approvals a
                     ON a.provider_operation_plan_id = p.provider_operation_plan_id
                   LEFT JOIN executor_provider_operation_dispatches x
                     ON x.provider_operation_plan_id = p.provider_operation_plan_id
                 UNION ALL
                 SELECT p.lifecycle_renewal_plan_id AS operation_id,
                        'lifecycle_renewal' AS operation_class,
                        p.provider_id, 'renew' AS operation_kind,
                        p.executor_id AS target_id,
                        p.executor_generation AS target_generation,
                        p.estimated_maximum_cost_microusd, p.state AS plan_state,
                        p.created_at_ms, p.expires_at_ms AS plan_expires_at_ms,
                        a.maximum_cost_microusd AS approved_maximum_cost_microusd,
                        a.expires_at_ms AS approval_expires_at_ms,
                        x.claimed_by,
                        x.lease_expires_at_ms AS dispatch_lease_expires_at_ms,
                        x.state AS dispatch_state, x.completed_at_ms
                   FROM executor_lifecycle_renewal_plans p
                   LEFT JOIN executor_lifecycle_renewal_approvals a
                     ON a.lifecycle_renewal_plan_id = p.lifecycle_renewal_plan_id
                   LEFT JOIN executor_lifecycle_renewal_dispatches x
                     ON x.lifecycle_renewal_plan_id = p.lifecycle_renewal_plan_id
               )
              ORDER BY
                CASE plan_state
                  WHEN 'dispatched' THEN 0
                  WHEN 'approved' THEN 1
                  WHEN 'planned' THEN 2
                  WHEN 'failed' THEN 3
                  ELSE 4
                END,
                created_at_ms DESC, operation_id
              LIMIT 100`,
        ).all<Record<string, unknown>>(),
        env.CONTROL_DB.prepare(
            `SELECT e.executor_id, e.generation, e.status,
                    n.enrollment_id, n.state AS enrollment_state,
                    n.created_at_ms AS enrollment_created_at_ms,
                    n.expires_at_ms AS enrollment_expires_at_ms,
                    n.consumed_at_ms, n.revoked_at_ms AS enrollment_revoked_at_ms,
                    k.state AS key_state, k.enrolled_at_ms,
                    k.revoked_at_ms AS key_revoked_at_ms,
                    r.revocation_id, r.decided_at_ms AS identity_revoked_at_ms,
                    (
                      SELECT COUNT(*) FROM executor_connections c
                       WHERE c.executor_id = e.executor_id
                         AND c.executor_generation = e.generation
                         AND c.disconnected_at_ms IS NULL
                    ) AS active_connections,
                    (
                      SELECT MAX(c.last_observed_at_ms) FROM executor_connections c
                       WHERE c.executor_id = e.executor_id
                         AND c.executor_generation = e.generation
                    ) AS latest_connection_observed_at_ms
               FROM executors e
               LEFT JOIN executor_enrollments n
                 ON n.enrollment_id = (
                   SELECT candidate.enrollment_id
                     FROM executor_enrollments candidate
                    WHERE candidate.executor_id = e.executor_id
                      AND candidate.executor_generation = e.generation
                    ORDER BY candidate.created_at_ms DESC, candidate.enrollment_id DESC
                    LIMIT 1
                 )
               LEFT JOIN executor_keys k
                 ON k.executor_id = e.executor_id
                AND k.executor_generation = e.generation
               LEFT JOIN executor_identity_revocations r
                 ON r.executor_id = e.executor_id
                AND r.executor_generation = e.generation
              ORDER BY
                CASE e.status
                  WHEN 'enrolling' THEN 0
                  WHEN 'ready' THEN 1
                  WHEN 'draining' THEN 2
                  WHEN 'offline' THEN 3
                  ELSE 4
                END,
                e.executor_id, e.generation DESC
              LIMIT 200`,
        ).all<Record<string, unknown>>(),
        env.CONTROL_DB.prepare(
            `SELECT p.telemetry_pool_id, p.name, p.bucket_name, p.location_hint,
                    p.jurisdiction, p.state AS pool_state, signals.signal_kind,
                    COUNT(r.telemetry_batch_id) AS batch_count,
                    COALESCE(SUM(r.stored_bytes), 0) AS stored_bytes,
                    MIN(r.sample_started_at_ms) AS first_sample_started_at_ms,
                    MAX(r.sample_ended_at_ms) AS latest_sample_ended_at_ms,
                    MAX(r.reported_at_ms) AS latest_reported_at_ms,
                    MAX(r.sequence_end) AS latest_sequence_end,
                    w.telemetry_batch_id AS watermark_batch_id,
                    w.imported_at_ms AS watermark_imported_at_ms,
                    w.importer_generation AS watermark_importer_generation,
                    wr.sample_ended_at_ms AS watermark_sample_ended_at_ms,
                    COALESCE(SUM(CASE
                      WHEN r.telemetry_batch_id IS NULL THEN 0
                      WHEN w.telemetry_batch_id IS NULL THEN 1
                      WHEN r.sample_ended_at_ms > wr.sample_ended_at_ms THEN 1
                      WHEN r.sample_ended_at_ms = wr.sample_ended_at_ms
                       AND r.telemetry_batch_id > w.telemetry_batch_id THEN 1
                      ELSE 0
                    END), 0) AS pending_batches
               FROM telemetry_storage_pools p
               CROSS JOIN (
                 SELECT 'metrics' AS signal_kind
                 UNION ALL SELECT 'logs'
               ) signals
               LEFT JOIN telemetry_batch_receipts r
                 ON r.telemetry_pool_id = p.telemetry_pool_id
                AND r.signal_kind = signals.signal_kind
               LEFT JOIN hawk_telemetry_watermarks w
                 ON w.telemetry_pool_id = p.telemetry_pool_id
                AND w.signal_kind = signals.signal_kind
               LEFT JOIN telemetry_batch_receipts wr
                 ON wr.telemetry_batch_id = w.telemetry_batch_id
              GROUP BY p.telemetry_pool_id, signals.signal_kind
              ORDER BY p.telemetry_pool_id, signals.signal_kind
              LIMIT 200`,
        ).all<Record<string, unknown>>(),
        env.CONTROL_DB.prepare(
            `SELECT operator_intent_id, intent_kind, intent_schema, state,
                    submitted_by, audit_reason, created_at_ms, decided_at_ms
               FROM operator_intents
              ORDER BY
                CASE state
                  WHEN 'submitted' THEN 0
                  WHEN 'validated' THEN 1
                  WHEN 'planned' THEN 2
                  WHEN 'rejected' THEN 3
                  ELSE 4
                END,
                created_at_ms DESC, operator_intent_id
              LIMIT 100`,
        ).all<Record<string, unknown>>(),
        env.CONTROL_DB.prepare(
            `SELECT preset_id, revision, activation_sequence, activated_by,
                    audit_reason, activated_at_ms
               FROM automation_active_preset WHERE singleton_id = 'active'`,
        ).first<Record<string, unknown>>(),
        env.CONTROL_DB.prepare(
            `SELECT c.preset_id, c.preset_revision, c.schedule_id,
                    c.program_kind, c.interval_seconds, c.last_due_at_ms,
                    c.last_started_at_ms, c.next_due_at_ms, c.revision,
                    c.updated_at_ms
               FROM schedule_cursors c
               JOIN automation_active_preset a
                 ON a.singleton_id = 'active'
                AND a.preset_id = c.preset_id
                AND a.revision = c.preset_revision
              ORDER BY c.next_due_at_ms, c.schedule_id
              LIMIT 100`,
        ).all<Record<string, unknown>>(),
        env.CONTROL_DB.prepare(
            `SELECT run_id, preset_id, preset_revision, schedule_id,
                    program_kind, trigger_kind, cursor_due_at_ms, state,
                    started_at_ms, completed_at_ms, blocker, created_at_ms
               FROM automation_runs
              ORDER BY created_at_ms DESC, run_id
              LIMIT 100`,
        ).all<Record<string, unknown>>(),
        queryAlertActivity(env.CONTROL_DB, 30),
    ]);
    if (policy === null)
        return error("lifecycle_monitor_policy_missing", "Monitor policy is missing", 500);
    if (healthPolicy === null)
        return error(
            "executor_health_monitor_policy_missing",
            "Executor health monitor policy is missing",
            500,
        );
    return json({
        actor: { subject: identity.subject, email: identity.email },
        can_mutate: browserCanMutate(identity, env),
        observed_at_ms: nowMs,
        policy,
        health_policy: healthPolicy,
        alerts: alerts.results,
        lifecycles: lifecycles.results,
        executor_health: executorHealth.results,
        data_catalogs: dataCatalogs.results,
        executors: executors.results,
        executor_pools: executorPools.results,
        tasks: tasks.results,
        task_state_counts: taskStateCounts.results,
        storage_pools: storagePools.results,
        allowance_pools: allowancePools.results,
        retention_evidence: retentionEvidence.results,
        provider_operations: providerOperations.results,
        executor_identities: executorIdentities.results,
        telemetry_deliveries: telemetryDeliveries.results,
        operator_intents: operatorIntents.results,
        active_automation_preset: activeAutomationPreset,
        schedule_cursors: scheduleCursors.results,
        automation_runs: automationRuns.results,
        audit_events: auditEvents,
    });
}
