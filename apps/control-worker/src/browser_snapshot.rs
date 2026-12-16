//! Bounded read-only projections for the browser control snapshot.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Env, Request, Response, Result};

use crate::http::{error_response, no_store_headers};
use crate::{browser_auth, browser_session};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct BrowserProjectionIdentity {
    pub(crate) subject: String,
    pub(crate) email: Option<String>,
    pub(crate) can_mutate: bool,
    pub(crate) session_id: Option<String>,
}

async fn rows(database: &D1Database, sql: &str) -> Result<Vec<Value>> {
    database.prepare(sql).all().await?.results::<Value>()
}

async fn rows_at(database: &D1Database, sql: &str, now_ms: u64) -> Result<Vec<Value>> {
    let now = now_ms
        .to_string()
        .parse::<f64>()
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    database
        .prepare(sql)
        .bind(&[JsValue::from_f64(now)])?
        .all()
        .await?
        .results::<Value>()
}

async fn one(database: &D1Database, sql: &str) -> Result<Option<Value>> {
    database.prepare(sql).first::<Value>(None).await
}

const LIFECYCLE_POLICY_SQL: &str = "SELECT warning_before_ms, critical_before_ms, revision
   FROM lifecycle_monitor_policy WHERE policy_id = 'default'";
const HEALTH_POLICY_SQL: &str = "SELECT observation_warning_ms, observation_critical_ms,
        spool_warning_percent, spool_critical_percent,
        receipt_warning_age_ms, receipt_critical_age_ms, revision
   FROM executor_health_monitor_policy WHERE policy_id = 'default'";
const DATA_CATALOGS_SQL: &str = "SELECT s.source_id, s.name AS source_name, s.provider_kind,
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
  LIMIT 100";

const EXECUTOR_POOLS_SQL: &str = "SELECT p.executor_pool_id, p.name, p.role, p.desired_count,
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
  LIMIT 100";

const STORAGE_POOLS_SQL: &str = "SELECT p.storage_pool_id, p.name, p.bucket_name, p.location_hint,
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
  LIMIT 100";
const RECENT_TASKS_SQL: &str = "SELECT task_id, task_kind, source, dataset, source_region,
        member_count, source_bytes, state,
        selected_executor_id, selected_executor_generation,
        not_before_ms, deadline_ms, lease_expires_at_ms,
        attempt_count, updated_at_ms
   FROM (
     SELECT * FROM (
       SELECT CASE state
                WHEN 'running' THEN 0
                WHEN 'leased' THEN 1
                WHEN 'pending' THEN 2
                ELSE 3
              END AS priority,
              task_id, task_kind, source, dataset, source_region,
              member_count, source_bytes, state,
              selected_executor_id, selected_executor_generation,
              not_before_ms, deadline_ms, lease_expires_at_ms,
              attempt_count, updated_at_ms
         FROM tasks
        WHERE state IN ('running', 'leased', 'pending', 'retry_wait')
        ORDER BY priority, updated_at_ms DESC
        LIMIT 100
     )
     UNION ALL
     SELECT * FROM (
       SELECT 4 AS priority,
              task_id, task_kind, source, dataset, source_region,
              member_count, source_bytes, state,
              selected_executor_id, selected_executor_generation,
              not_before_ms, deadline_ms, lease_expires_at_ms,
              attempt_count, updated_at_ms
         FROM tasks
        WHERE state = 'blocked'
        ORDER BY updated_at_ms DESC
        LIMIT 100
     )
     UNION ALL
     SELECT * FROM (
       SELECT 5 AS priority,
              task_id, task_kind, source, dataset, source_region,
              member_count, source_bytes, state,
              selected_executor_id, selected_executor_generation,
              not_before_ms, deadline_ms, lease_expires_at_ms,
              attempt_count, updated_at_ms
         FROM tasks
        WHERE state NOT IN ('running', 'leased', 'pending', 'retry_wait', 'blocked')
        ORDER BY updated_at_ms DESC
        LIMIT 100
     )
   )
  ORDER BY priority, updated_at_ms DESC
  LIMIT 100";

const TASK_STATE_COUNTS_SQL: &str =
    "SELECT state, task_count FROM task_state_counts WHERE task_count > 0 ORDER BY state";

const HYPERLIQUID_CATALOG_SQL: &str = "SELECT s.source_id, s.name AS source_name, s.provider_kind,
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
          SELECT r.listed_source_bytes FROM discovery_runs r
           WHERE r.catalog_id = c.catalog_id
           ORDER BY r.started_at_ms DESC, r.discovery_run_id DESC
           LIMIT 1
        ) AS latest_listed_source_bytes,
        (
          SELECT r.started_at_ms FROM discovery_runs r
           WHERE r.catalog_id = c.catalog_id
           ORDER BY r.started_at_ms DESC, r.discovery_run_id DESC
           LIMIT 1
        ) AS latest_discovery_started_at_ms,
        (
          SELECT r.completed_at_ms FROM discovery_runs r
           WHERE r.catalog_id = c.catalog_id
           ORDER BY r.started_at_ms DESC, r.discovery_run_id DESC
           LIMIT 1
        ) AS latest_discovery_completed_at_ms,
        (
          SELECT v.state FROM catalog_versions v
           WHERE v.catalog_id = c.catalog_id
           ORDER BY v.generation DESC, v.sequence DESC
           LIMIT 1
        ) AS latest_version_state,
        (
          SELECT v.object_count FROM catalog_versions v
           WHERE v.catalog_id = c.catalog_id
           ORDER BY v.generation DESC, v.sequence DESC
           LIMIT 1
        ) AS latest_version_object_count,
        (
          SELECT v.total_source_bytes FROM catalog_versions v
           WHERE v.catalog_id = c.catalog_id
           ORDER BY v.generation DESC, v.sequence DESC
           LIMIT 1
        ) AS latest_version_total_source_bytes,
        (
          SELECT v.added_count FROM catalog_versions v
           WHERE v.catalog_id = c.catalog_id
           ORDER BY v.generation DESC, v.sequence DESC
           LIMIT 1
        ) AS latest_version_added_count,
        (
          SELECT v.updated_count FROM catalog_versions v
           WHERE v.catalog_id = c.catalog_id
           ORDER BY v.generation DESC, v.sequence DESC
           LIMIT 1
        ) AS latest_version_updated_count,
        (
          SELECT v.deleted_count FROM catalog_versions v
           WHERE v.catalog_id = c.catalog_id
           ORDER BY v.generation DESC, v.sequence DESC
           LIMIT 1
        ) AS latest_version_deleted_count,
        (
          SELECT v.observed_at_ms FROM catalog_versions v
           WHERE v.catalog_id = c.catalog_id
           ORDER BY v.generation DESC, v.sequence DESC
           LIMIT 1
        ) AS latest_version_observed_at_ms,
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
        ) AS latest_delta_bytes,
        (
          SELECT ds.created_at_ms FROM delta_sets ds
           WHERE ds.dataset_id = d.dataset_id
           ORDER BY ds.created_at_ms DESC, ds.delta_set_id DESC
           LIMIT 1
        ) AS latest_delta_created_at_ms
   FROM datasets d
   JOIN sources s ON s.source_id = d.source_id
   LEFT JOIN catalogs c ON c.dataset_id = d.dataset_id
  WHERE s.source_id = 'hyperliquid'
    AND d.dataset_id = 'hyperliquid-archive'
  ORDER BY CASE c.state
             WHEN 'active' THEN 0
             WHEN 'blocked' THEN 1
             WHEN 'paused' THEN 2
             ELSE 3
           END,
           c.updated_at_ms DESC,
           c.catalog_id
  LIMIT 1";

const HYPERLIQUID_TASK_STATES_SQL: &str = "SELECT state,
        COUNT(*) AS task_count,
        COALESCE(SUM(member_count), 0) AS member_count,
        COALESCE(SUM(source_bytes), 0) AS source_bytes,
        COALESCE(SUM(network_bytes_limit), 0) AS network_bytes_limit,
        MAX(updated_at_ms) AS latest_updated_at_ms
   FROM tasks
  WHERE source = 'hyperliquid'
    AND task_kind = 'catalog.raw_transfer'
  GROUP BY state
  ORDER BY state
  LIMIT 20";

const HYPERLIQUID_EXECUTOR_POOLS_SQL: &str = "SELECT p.executor_pool_id, p.name, p.role,
        p.desired_count, p.state, p.updated_at_ms,
        COUNT(DISTINCT CASE WHEN m.state = 'planned'
                            THEN m.executor_id || ':' || m.executor_generation END)
          AS planned_members,
        COUNT(DISTINCT CASE WHEN m.state = 'active'
                            THEN m.executor_id || ':' || m.executor_generation END)
          AS active_members,
        COUNT(DISTINCT CASE WHEN m.state = 'draining'
                            THEN m.executor_id || ':' || m.executor_generation END)
          AS draining_members,
        COUNT(DISTINCT CASE WHEN m.state = 'active' AND e.status = 'ready'
                            THEN m.executor_id || ':' || m.executor_generation END)
          AS ready_members,
        COUNT(DISTINCT CASE WHEN m.state = 'active' AND e.status = 'ready'
                              AND o.local_state = 'active'
                            THEN m.executor_id || ':' || m.executor_generation END)
          AS healthy_members,
        MAX(CASE WHEN m.state = 'active' THEN o.observed_at_ms END)
          AS latest_observed_at_ms
   FROM executor_pools p
   LEFT JOIN executor_pool_memberships m
     ON m.executor_pool_id = p.executor_pool_id
   LEFT JOIN executors e
     ON e.executor_id = m.executor_id
    AND e.generation = m.executor_generation
   LEFT JOIN executor_observations_latest o
     ON o.executor_id = e.executor_id
    AND o.executor_generation = e.generation
  WHERE p.role IN ('historical-transfer', 'realtime-recorder')
  GROUP BY p.executor_pool_id
  ORDER BY CASE p.role
             WHEN 'realtime-recorder' THEN 0
             ELSE 1
           END,
           p.executor_pool_id
  LIMIT 20";

const HYPERLIQUID_ALLOWANCE_POOLS_SQL: &str = "SELECT p.allowance_pool_id,
        p.aws_region, p.bundle_id, p.billing_month, p.included_transfer_bytes,
        p.safety_reserve_bytes, p.state, p.model_revision, p.updated_at_ms,
        (
          SELECT o.source_kind FROM lightsail_network_observations o
           WHERE o.allowance_pool_id = p.allowance_pool_id
           ORDER BY o.coverage_end_ms DESC, o.observed_at_ms DESC
           LIMIT 1
        ) AS latest_source_kind,
        (
          SELECT o.coverage_end_ms FROM lightsail_network_observations o
           WHERE o.allowance_pool_id = p.allowance_pool_id
           ORDER BY o.coverage_end_ms DESC, o.observed_at_ms DESC
           LIMIT 1
        ) AS latest_coverage_end_ms,
        (
          SELECT o.observed_at_ms FROM lightsail_network_observations o
           WHERE o.allowance_pool_id = p.allowance_pool_id
           ORDER BY o.coverage_end_ms DESC, o.observed_at_ms DESC
           LIMIT 1
        ) AS latest_observed_at_ms,
        (
          SELECT o.complete FROM lightsail_network_observations o
           WHERE o.allowance_pool_id = p.allowance_pool_id
           ORDER BY o.coverage_end_ms DESC, o.observed_at_ms DESC
           LIMIT 1
        ) AS latest_complete,
        (
          SELECT o.network_in_bytes FROM lightsail_network_observations o
           WHERE o.allowance_pool_id = p.allowance_pool_id
           ORDER BY o.coverage_end_ms DESC, o.observed_at_ms DESC
           LIMIT 1
        ) AS latest_network_in_bytes,
        (
          SELECT o.network_out_bytes FROM lightsail_network_observations o
           WHERE o.allowance_pool_id = p.allowance_pool_id
           ORDER BY o.coverage_end_ms DESC, o.observed_at_ms DESC
           LIMIT 1
        ) AS latest_network_out_bytes,
        (
          SELECT o.earned_allowance_bytes FROM lightsail_network_observations o
           WHERE o.allowance_pool_id = p.allowance_pool_id
           ORDER BY o.coverage_end_ms DESC, o.observed_at_ms DESC
           LIMIT 1
        ) AS latest_earned_allowance_bytes,
        (
          SELECT o.safe_allowance_bytes FROM lightsail_network_observations o
           WHERE o.allowance_pool_id = p.allowance_pool_id
           ORDER BY o.coverage_end_ms DESC, o.observed_at_ms DESC
           LIMIT 1
        ) AS latest_safe_allowance_bytes,
        (
          SELECT o.billed_overage_microusd FROM lightsail_network_observations o
           WHERE o.allowance_pool_id = p.allowance_pool_id
           ORDER BY o.coverage_end_ms DESC, o.observed_at_ms DESC
           LIMIT 1
        ) AS latest_billed_overage_microusd,
        COALESCE(SUM(CASE WHEN r.state = 'active'
                          THEN r.reserved_network_bytes ELSE 0 END), 0)
          AS active_reserved_bytes,
        COALESCE(SUM(CASE WHEN r.state = 'active' THEN 1 ELSE 0 END), 0)
          AS active_reservations,
        COALESCE((
          SELECT SUM(te.maximum_total_network_bytes)
            FROM transfer_estimates te
            JOIN tasks t ON t.task_id = te.task_id
           WHERE te.allowance_pool_id = p.allowance_pool_id
             AND t.source = 'hyperliquid'
             AND t.task_kind = 'catalog.raw_transfer'
             AND t.state IN ('blocked', 'pending', 'leased', 'running', 'retry_wait')
        ), 0) AS hyperliquid_planned_network_bytes,
        COALESCE((
          SELECT SUM(r2.reserved_network_bytes)
            FROM allowance_reservations r2
            JOIN tasks t2 ON t2.task_id = r2.task_id
           WHERE r2.allowance_pool_id = p.allowance_pool_id
             AND r2.state = 'active'
             AND t2.source = 'hyperliquid'
             AND t2.task_kind = 'catalog.raw_transfer'
        ), 0) AS hyperliquid_reserved_network_bytes
   FROM lightsail_allowance_pools p
   LEFT JOIN allowance_reservations r
     ON r.allowance_pool_id = p.allowance_pool_id
  WHERE p.aws_region = (
          SELECT REPLACE(d.source_region, 'aws:', '')
            FROM datasets d
            JOIN sources s ON s.source_id = d.source_id
           WHERE s.source_id = 'hyperliquid'
             AND d.dataset_id = 'hyperliquid-archive'
           LIMIT 1
        )
     OR EXISTS (
          SELECT 1
            FROM allowance_reservations r3
            JOIN tasks t3 ON t3.task_id = r3.task_id
           WHERE r3.allowance_pool_id = p.allowance_pool_id
             AND t3.source = 'hyperliquid'
             AND t3.task_kind = 'catalog.raw_transfer'
        )
  GROUP BY p.allowance_pool_id
  ORDER BY p.billing_month DESC, p.aws_region, p.bundle_id
  LIMIT 20";

const ALLOWANCE_POOLS_SQL: &str = "SELECT p.allowance_pool_id, p.aws_account_id, p.aws_region,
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
  LIMIT 100";

const RETENTION_EVIDENCE_SQL: &str = "SELECT c.artifact_copy_id, c.artifact_id, ad.dataset_id,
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
  LIMIT 100";

const PROVIDER_OPERATIONS_SQL: &str = "SELECT operation_id, operation_class, provider_id,
        operation_kind, target_id, target_generation,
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
  LIMIT 100";

const EXECUTOR_IDENTITIES_SQL: &str = "SELECT e.executor_id, e.generation, e.status,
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
  LIMIT 200";

const CREDENTIAL_HEALTH_SQL: &str = "SELECT e.executor_id, e.generation, e.status,
        COALESCE(h.issued_count, 0) AS issued_count,
        COALESCE(h.rejected_count, 0) AS rejected_count,
        COALESCE(h.receipt_replay_count, 0) AS receipt_replay_count,
        COALESCE(h.consecutive_rejections, 0) AS consecutive_rejections,
        h.last_issued_at_ms, h.last_rejected_at_ms,
        h.last_receipt_replay_at_ms, h.last_rejection_code,
        (
          SELECT COUNT(*) FROM task_materialization_claims c
           WHERE c.hawk_executor_id = e.executor_id
             AND c.hawk_executor_generation = e.generation
             AND c.state = 'claimed'
             AND c.finished_at_ms IS NULL
             AND c.expires_at_ms > ?1
        ) AS active_claims,
        (
          SELECT MIN(c.expires_at_ms) FROM task_materialization_claims c
           WHERE c.hawk_executor_id = e.executor_id
             AND c.hawk_executor_generation = e.generation
             AND c.state = 'claimed'
             AND c.finished_at_ms IS NULL
             AND c.expires_at_ms > ?1
        ) AS earliest_claim_expires_at_ms
   FROM executors e
   LEFT JOIN materialization_credential_health h
     ON h.executor_id = e.executor_id
    AND h.executor_generation = e.generation
  WHERE e.kind = 'hawk'
  ORDER BY e.executor_id, e.generation DESC
  LIMIT 200";

const TELEMETRY_DELIVERIES_SQL: &str = "SELECT p.telemetry_pool_id, p.name, p.bucket_name,
        p.location_hint, p.jurisdiction, p.state AS pool_state,
        signals.signal_kind,
        COALESCE(t.batch_count, 0) AS batch_count,
        COALESCE(t.stored_bytes, 0) AS stored_bytes,
        t.first_sample_started_at_ms,
        (
          SELECT r.sample_ended_at_ms
            FROM telemetry_batch_receipts r
           WHERE r.telemetry_pool_id = p.telemetry_pool_id
             AND r.signal_kind = signals.signal_kind
           ORDER BY r.sample_ended_at_ms DESC, r.telemetry_batch_id DESC
           LIMIT 1
        ) AS latest_sample_ended_at_ms,
        (
          SELECT r.reported_at_ms
            FROM telemetry_batch_receipts r
           WHERE r.telemetry_pool_id = p.telemetry_pool_id
             AND r.signal_kind = signals.signal_kind
           ORDER BY r.reported_at_ms DESC, r.telemetry_batch_id DESC
           LIMIT 1
        ) AS latest_reported_at_ms,
        t.latest_sequence_end,
        w.telemetry_batch_id AS watermark_batch_id,
        w.imported_at_ms AS watermark_imported_at_ms,
        w.importer_generation AS watermark_importer_generation,
        wr.sample_ended_at_ms AS watermark_sample_ended_at_ms,
        CASE
          WHEN w.telemetry_batch_id IS NULL THEN COALESCE(t.batch_count, 0)
          ELSE (
            SELECT COUNT(*)
              FROM telemetry_batch_receipts r
             WHERE r.telemetry_pool_id = p.telemetry_pool_id
               AND r.signal_kind = signals.signal_kind
               AND r.reported_at_ms > wr.reported_at_ms
          ) + (
            SELECT COUNT(*)
              FROM telemetry_batch_receipts r
             WHERE r.telemetry_pool_id = p.telemetry_pool_id
               AND r.signal_kind = signals.signal_kind
               AND r.reported_at_ms = wr.reported_at_ms
               AND r.telemetry_batch_id > wr.telemetry_batch_id
          )
        END AS pending_batches
   FROM telemetry_storage_pools p
   CROSS JOIN (
     SELECT 'metrics' AS signal_kind
     UNION ALL SELECT 'logs'
   ) signals
   LEFT JOIN telemetry_pool_signal_totals t
     ON t.telemetry_pool_id = p.telemetry_pool_id
    AND t.signal_kind = signals.signal_kind
   LEFT JOIN hawk_telemetry_watermarks w
     ON w.telemetry_pool_id = p.telemetry_pool_id
    AND w.signal_kind = signals.signal_kind
   LEFT JOIN telemetry_batch_receipts wr
     ON wr.telemetry_batch_id = w.telemetry_batch_id
  ORDER BY p.telemetry_pool_id, signals.signal_kind
  LIMIT 200";

const OPERATOR_INTENTS_SQL: &str = "SELECT operator_intent_id, intent_kind, intent_schema, state,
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
  LIMIT 100";

const ACTIVE_AUTOMATION_PRESET_SQL: &str =
    "SELECT preset_id, revision, activation_sequence, activated_by,
            audit_reason, activated_at_ms
       FROM automation_active_preset WHERE singleton_id = 'active'";

const SCHEDULE_CURSORS_SQL: &str = "SELECT c.preset_id, c.preset_revision, c.schedule_id,
        c.program_kind, c.interval_seconds, c.last_due_at_ms,
        c.last_started_at_ms, c.next_due_at_ms, c.revision,
        c.updated_at_ms
   FROM schedule_cursors c
   JOIN automation_active_preset a
     ON a.singleton_id = 'active'
    AND a.preset_id = c.preset_id
    AND a.revision = c.preset_revision
  ORDER BY c.next_due_at_ms, c.schedule_id
  LIMIT 100";

const AUTOMATION_RUNS_SQL: &str = "SELECT run_id, preset_id, preset_revision, schedule_id,
        program_kind, trigger_kind, cursor_due_at_ms, state,
        started_at_ms, completed_at_ms, blocker, created_at_ms
   FROM automation_runs
  ORDER BY created_at_ms DESC, run_id
  LIMIT 100";

const ALERT_ACTIVITY_SQL: &str = "SELECT audit_event_id, actor, action, resource_kind, resource_id,
        json_extract(detail_json, '$.audit_reason') AS audit_reason,
        created_at_ms
   FROM audit_events
  WHERE action IN (
        'acknowledge_alert',
        'update_monitor_policy',
        'update_executor_health_monitor_policy'
  )
  ORDER BY created_at_ms DESC, audit_event_id DESC
  LIMIT 30";

struct ExecutorEvidence {
    lifecycles: Vec<Value>,
    health: Vec<Value>,
}

async fn load_executor_evidence(database: &D1Database, now_ms: u64) -> Result<ExecutorEvidence> {
    let lifecycles = rows_at(
        database,
        "SELECT l.executor_id, l.executor_generation, l.revision,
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
          LIMIT 200",
        now_ms,
    )
    .await?;
    let health = rows(
        database,
        "SELECT e.executor_id, e.generation, e.status, e.created_at_ms,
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
          LIMIT 200",
    )
    .await?;
    Ok(ExecutorEvidence { lifecycles, health })
}

struct OperationalEvidence {
    allowance_pools: Vec<Value>,
    retention: Vec<Value>,
    provider_operations: Vec<Value>,
    executor_identities: Vec<Value>,
    credential_health: Vec<Value>,
    telemetry_deliveries: Vec<Value>,
}

async fn load_operational_evidence(
    database: &D1Database,
    now_ms: u64,
) -> Result<OperationalEvidence> {
    Ok(OperationalEvidence {
        allowance_pools: rows(database, ALLOWANCE_POOLS_SQL).await?,
        retention: rows_at(database, RETENTION_EVIDENCE_SQL, now_ms).await?,
        provider_operations: rows(database, PROVIDER_OPERATIONS_SQL).await?,
        executor_identities: rows(database, EXECUTOR_IDENTITIES_SQL).await?,
        credential_health: rows_at(database, CREDENTIAL_HEALTH_SQL, now_ms).await?,
        telemetry_deliveries: rows(database, TELEMETRY_DELIVERIES_SQL).await?,
    })
}

struct HyperliquidEvidence {
    catalog: Option<Value>,
    task_states: Vec<Value>,
    executor_pools: Vec<Value>,
    allowance_pools: Vec<Value>,
}

async fn load_hyperliquid_evidence(database: &D1Database) -> Result<HyperliquidEvidence> {
    Ok(HyperliquidEvidence {
        catalog: one(database, HYPERLIQUID_CATALOG_SQL).await?,
        task_states: rows(database, HYPERLIQUID_TASK_STATES_SQL).await?,
        executor_pools: rows(database, HYPERLIQUID_EXECUTOR_POOLS_SQL).await?,
        allowance_pools: rows(database, HYPERLIQUID_ALLOWANCE_POOLS_SQL).await?,
    })
}

fn hyperliquid_snapshot(evidence: &HyperliquidEvidence) -> Value {
    json!({
        "catalog": evidence.catalog,
        "task_states": evidence.task_states,
        "executor_pools": evidence.executor_pools,
        "allowance_pools": evidence.allowance_pools
    })
}

struct StrategicEvidence {
    operator_intents: Vec<Value>,
    active_automation_preset: Option<Value>,
    schedule_cursors: Vec<Value>,
    automation_runs: Vec<Value>,
    audit_events: Vec<Value>,
}

async fn load_strategic_evidence(database: &D1Database) -> Result<StrategicEvidence> {
    Ok(StrategicEvidence {
        operator_intents: rows(database, OPERATOR_INTENTS_SQL).await?,
        active_automation_preset: one(database, ACTIVE_AUTOMATION_PRESET_SQL).await?,
        schedule_cursors: rows(database, SCHEDULE_CURSORS_SQL).await?,
        automation_runs: rows(database, AUTOMATION_RUNS_SQL).await?,
        audit_events: rows(database, ALERT_ACTIVITY_SQL).await?,
    })
}

/// Load the first, safety-critical browser snapshot projection group.
///
/// This function performs no mutation and returns no payload, object key,
/// credential, connection path, or deletion binding.
///
/// # Errors
///
/// Returns a Workers runtime error when a bounded D1 projection fails.
pub async fn load_core(database: &D1Database, now_ms: u64) -> Result<Value> {
    let policy = one(database, LIFECYCLE_POLICY_SQL).await?;
    let health_policy = one(database, HEALTH_POLICY_SQL).await?;
    let alerts = rows(
        database,
        "SELECT alert_id, alert_kind, severity, resource_kind, resource_id,
                resource_generation, resource_revision, state,
                first_observed_at_ms, last_observed_at_ms
           FROM control_alerts
          WHERE state IN ('open', 'acknowledged')
          ORDER BY CASE severity WHEN 'critical' THEN 0 ELSE 1 END,
                   last_observed_at_ms DESC
          LIMIT 100",
    )
    .await?;
    let data_catalogs = rows(database, DATA_CATALOGS_SQL).await?;
    let executor_pools = rows(database, EXECUTOR_POOLS_SQL).await?;
    let executors = rows(
        database,
        "SELECT e.executor_id, e.name, e.kind, e.provider, e.source_region,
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
          LIMIT 200",
    )
    .await?;
    let evidence = load_executor_evidence(database, now_ms).await?;
    let tasks = rows(database, RECENT_TASKS_SQL).await?;
    let task_state_counts = rows(database, TASK_STATE_COUNTS_SQL).await?;
    let storage_pools = rows(database, STORAGE_POOLS_SQL).await?;
    let operational = load_operational_evidence(database, now_ms).await?;
    let hyperliquid = load_hyperliquid_evidence(database).await?;
    let strategic = load_strategic_evidence(database).await?;
    Ok(json!({
        "observed_at_ms": now_ms,
        "policy": policy,
        "health_policy": health_policy,
        "alerts": alerts,
        "data_catalogs": data_catalogs,
        "executor_pools": executor_pools,
        "executors": executors,
        "lifecycles": evidence.lifecycles,
        "executor_health": evidence.health,
        "tasks": tasks,
        "task_state_counts": task_state_counts,
        "storage_pools": storage_pools,
        "allowance_pools": operational.allowance_pools,
        "retention_evidence": operational.retention,
        "provider_operations": operational.provider_operations,
        "executor_identities": operational.executor_identities,
        "credential_health": operational.credential_health,
        "telemetry_deliveries": operational.telemetry_deliveries,
        "hyperliquid": hyperliquid_snapshot(&hyperliquid),
        "operator_intents": strategic.operator_intents,
        "active_automation_preset": strategic.active_automation_preset,
        "schedule_cursors": strategic.schedule_cursors,
        "automation_runs": strategic.automation_runs,
        "audit_events": strategic.audit_events
    }))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SnapshotFinalizationError {
    NotObject,
    MissingLifecyclePolicy,
    MissingHealthPolicy,
}

fn finalize_snapshot(
    mut snapshot: Value,
    subject: &str,
    email: Option<&str>,
    can_mutate: bool,
) -> std::result::Result<Value, SnapshotFinalizationError> {
    let Some(document) = snapshot.as_object_mut() else {
        return Err(SnapshotFinalizationError::NotObject);
    };
    if document.get("policy").is_none_or(Value::is_null) {
        return Err(SnapshotFinalizationError::MissingLifecyclePolicy);
    }
    if document.get("health_policy").is_none_or(Value::is_null) {
        return Err(SnapshotFinalizationError::MissingHealthPolicy);
    }
    document.insert(
        "actor".to_owned(),
        json!({ "subject": subject, "email": email }),
    );
    document.insert("can_mutate".to_owned(), Value::Bool(can_mutate));
    Ok(snapshot)
}

pub(crate) async fn authenticate_identity(
    request: &Request,
    env: &Env,
    database: &D1Database,
    now_ms: u64,
) -> Result<Option<BrowserProjectionIdentity>> {
    let session = browser_session::identity(request, env, database, now_ms).await?;
    let session_presented = browser_session::is_presented(request)?;
    let access = if session.is_none() && !session_presented {
        browser_auth::authenticate(request, env).await?
    } else {
        None
    };
    Ok(if let Some(identity) = session {
        Some(BrowserProjectionIdentity {
            subject: identity.identity.subject,
            email: identity.identity.email,
            can_mutate: identity.identity.role == "operator",
            session_id: Some(identity.id),
        })
    } else {
        access.map(|identity| BrowserProjectionIdentity {
            can_mutate: browser_auth::can_mutate(&identity, env),
            subject: identity.subject,
            email: Some(identity.email),
            session_id: None,
        })
    })
}

#[cfg_attr(
    not(target_arch = "wasm32"),
    expect(
        dead_code,
        reason = "the browser stream Durable Object is instantiated only by the Workers runtime"
    )
)]
pub(crate) fn finalize_for_identity(
    snapshot: Value,
    identity: &BrowserProjectionIdentity,
) -> Result<Value> {
    finalize_snapshot(
        snapshot,
        &identity.subject,
        identity.email.as_deref(),
        identity.can_mutate,
    )
    .map_err(|error| {
        worker::Error::RustError(format!("browser snapshot finalization failed: {error:?}"))
    })
}

/// Authenticate and return the complete read-only browser snapshot.
///
/// # Errors
///
/// Returns a Workers runtime error for Access, D1, or response failures.
pub async fn handle(
    request: &Request,
    env: &Env,
    database: &D1Database,
    now_ms: u64,
) -> Result<Response> {
    let Some(identity) = authenticate_identity(request, env, database, now_ms).await? else {
        return error_response(
            "browser_authentication_required",
            "Carrack session or Cloudflare Access is required",
            401,
        );
    };
    let snapshot = load_core(database, now_ms).await?;
    let snapshot = match finalize_snapshot(
        snapshot,
        &identity.subject,
        identity.email.as_deref(),
        identity.can_mutate,
    ) {
        Ok(snapshot) => snapshot,
        Err(SnapshotFinalizationError::MissingLifecyclePolicy) => {
            return error_response(
                "lifecycle_monitor_policy_missing",
                "Monitor policy is missing",
                500,
            );
        }
        Err(SnapshotFinalizationError::MissingHealthPolicy) => {
            return error_response(
                "executor_health_monitor_policy_missing",
                "Executor health monitor policy is missing",
                500,
            );
        }
        Err(SnapshotFinalizationError::NotObject) => {
            return Err(worker::Error::RustError(
                "browser snapshot was not an object".to_owned(),
            ));
        }
    };
    Ok(Response::from_json(&snapshot)?.with_headers(no_store_headers()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_projection_has_only_bounded_evidence_fields() {
        let document = json!({
            "observed_at_ms": 1,
            "policy": null,
            "health_policy": null,
            "alerts": [],
            "data_catalogs": [],
            "executor_pools": [],
            "executors": [],
            "lifecycles": [],
            "executor_health": [],
            "tasks": [],
            "task_state_counts": [],
            "storage_pools": [],
            "allowance_pools": [],
            "retention_evidence": [],
            "provider_operations": [],
            "executor_identities": [],
            "credential_health": [],
            "telemetry_deliveries": [],
            "hyperliquid": {
                "catalog": null,
                "task_states": [],
                "executor_pools": [],
                "allowance_pools": []
            },
            "operator_intents": [],
            "active_automation_preset": null,
            "schedule_cursors": [],
            "automation_runs": [],
            "audit_events": []
        });
        let fields = document
            .as_object()
            .expect("object")
            .keys()
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(
            fields,
            [
                "active_automation_preset",
                "alerts",
                "allowance_pools",
                "audit_events",
                "automation_runs",
                "credential_health",
                "data_catalogs",
                "executor_health",
                "executor_identities",
                "executor_pools",
                "executors",
                "health_policy",
                "hyperliquid",
                "lifecycles",
                "observed_at_ms",
                "operator_intents",
                "policy",
                "provider_operations",
                "retention_evidence",
                "schedule_cursors",
                "storage_pools",
                "task_state_counts",
                "tasks",
                "telemetry_deliveries"
            ]
        );
    }

    #[test]
    fn hyperliquid_projections_are_bounded_and_source_scoped() {
        for query in [
            HYPERLIQUID_CATALOG_SQL,
            HYPERLIQUID_TASK_STATES_SQL,
            HYPERLIQUID_EXECUTOR_POOLS_SQL,
            HYPERLIQUID_ALLOWANCE_POOLS_SQL,
        ] {
            assert!(query.contains("LIMIT "));
            assert!(!query.contains("object_key"));
            assert!(!query.contains("credential"));
        }
        assert!(HYPERLIQUID_CATALOG_SQL.contains("s.source_id = 'hyperliquid'"));
        assert!(HYPERLIQUID_CATALOG_SQL.contains("d.dataset_id = 'hyperliquid-archive'"));
        assert!(HYPERLIQUID_TASK_STATES_SQL.contains("source = 'hyperliquid'"));
        assert!(HYPERLIQUID_TASK_STATES_SQL.contains("task_kind = 'catalog.raw_transfer'"));
    }

    #[test]
    fn operational_projections_are_bounded_and_omit_sensitive_storage_fields() {
        for query in [
            ALLOWANCE_POOLS_SQL,
            RETENTION_EVIDENCE_SQL,
            PROVIDER_OPERATIONS_SQL,
            EXECUTOR_IDENTITIES_SQL,
            CREDENTIAL_HEALTH_SQL,
            TELEMETRY_DELIVERIES_SQL,
        ] {
            assert!(query.contains("LIMIT "));
            for forbidden in [
                "object_key",
                "public_key",
                "credential_digest",
                "bootstrap_secret",
                "otlp_body",
            ] {
                assert!(!query.contains(forbidden));
            }
        }
        assert!(RETENTION_EVIDENCE_SQL.contains("lease_expires_at_ms > ?1"));
        assert!(RETENTION_EVIDENCE_SQL.contains("backup_verified_replica_authority"));
    }

    #[test]
    fn strategic_projections_are_bounded_and_hide_payloads() {
        for query in [
            OPERATOR_INTENTS_SQL,
            SCHEDULE_CURSORS_SQL,
            AUTOMATION_RUNS_SQL,
            ALERT_ACTIVITY_SQL,
        ] {
            assert!(query.contains("LIMIT "));
        }
        assert!(!OPERATOR_INTENTS_SQL.contains("payload_json"));
        assert!(!OPERATOR_INTENTS_SQL.contains("decision_json"));
        assert!(!ALERT_ACTIVITY_SQL.contains("resource_id,\n        detail_json,"));
        assert!(ALERT_ACTIVITY_SQL.contains("AS audit_reason"));
    }

    #[test]
    fn final_snapshot_matches_the_shared_browser_contract() {
        let expected =
            serde_json::from_str::<Value>(include_str!("../testdata/browser-snapshot-parity.json"))
                .expect("shared parity fixture");
        let mut core = expected.clone();
        let document = core.as_object_mut().expect("fixture object");
        document.remove("actor");
        document.remove("can_mutate");
        assert_eq!(
            finalize_snapshot(core, "subject-1", Some("operator@example.com"), true),
            Ok(expected.clone())
        );

        let mut missing_policy = expected;
        missing_policy
            .as_object_mut()
            .expect("fixture object")
            .insert("policy".to_owned(), Value::Null);
        assert_eq!(
            finalize_snapshot(missing_policy, "subject-1", None, false),
            Err(SnapshotFinalizationError::MissingLifecyclePolicy)
        );
    }
}
