//! Deterministic scheduled alert classification and persistence.

use futures_util::future::{Either, select};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest as _, Sha256};
use worker::d1::{D1Database, D1PreparedStatement};
use worker::wasm_bindgen::JsValue;
use worker::{Delay, Env, Result};

const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Deserialize)]
struct LifecyclePolicy {
    warning_before_ms: u64,
    critical_before_ms: u64,
}

#[derive(Deserialize)]
struct LifecycleRow {
    executor_id: String,
    executor_generation: u64,
    revision: u64,
    actual_resource_arn: String,
    delete_at_ms: u64,
    dispatch_state: Option<String>,
    dispatch_lease_expires_at_ms: Option<u64>,
}

#[derive(Deserialize)]
struct HealthPolicy {
    observation_warning_ms: u64,
    observation_critical_ms: u64,
    spool_warning_percent: u64,
    spool_critical_percent: u64,
    receipt_warning_age_ms: u64,
    receipt_critical_age_ms: u64,
    revision: u64,
}

#[derive(Deserialize)]
struct HealthRow {
    executor_id: String,
    generation: u64,
    status: String,
    created_at_ms: u64,
    local_state: Option<String>,
    spool_used_bytes: Option<u64>,
    spool_limit_bytes: Option<u64>,
    receipt_outbox_files: Option<u64>,
    oldest_receipt_age_ms: Option<u64>,
    observed_at_ms: Option<u64>,
}

#[derive(Deserialize)]
struct RetirementPolicy {
    ambiguous_dispatch_grace_ms: u64,
    inventory_warning_ms: u64,
    inventory_critical_ms: u64,
    revision: u64,
}

#[derive(Deserialize)]
struct RetirementRow {
    retirement_plan_id: String,
    executor_generation: u64,
    state: String,
    dispatch_lease_expires_at_ms: Option<u64>,
    result_outcome: Option<String>,
    result_reported_at_ms: Option<u64>,
    observation_id: Option<String>,
    observation_digest_hex: Option<String>,
    observation_observed_at_ms: Option<u64>,
    instance_absent: Option<u64>,
    remaining_disks: Option<u64>,
    remaining_snapshots: Option<u64>,
    remaining_static_ips: Option<u64>,
    remaining_add_ons: Option<u64>,
    complete_absence: Option<u64>,
}

#[derive(Deserialize)]
struct RecoveryRow {
    recovery_plan_id: String,
    retirement_plan_id: String,
    executor_generation: u64,
    recovery_sequence: u64,
    recovery_action: String,
    state: String,
    expires_at_ms: u64,
    dispatch_id: Option<String>,
    dispatch_lease_expires_at_ms: Option<u64>,
}

#[derive(Deserialize)]
struct RawTransferFailureRow {
    task_id: String,
    policy_generation: u64,
    selected_executor_id: String,
    selected_executor_generation: u64,
    selected_executor_status: String,
    attempt_count: u64,
    updated_at_ms: u64,
}

#[derive(Deserialize)]
struct TelemetryPolicy {
    release_grace_ms: u64,
    receipt_warning_ms: u64,
    receipt_critical_ms: u64,
    revision: u64,
}

#[derive(Deserialize)]
struct TelemetryRow {
    executor_id: String,
    generation: u64,
    created_at_ms: u64,
    release_reported_at_ms: Option<u64>,
    telemetry_pool_id: Option<String>,
    metrics_sample_ended_at_ms: Option<u64>,
    logs_sample_ended_at_ms: Option<u64>,
}

#[derive(Deserialize)]
struct PoolHealthRow {
    executor_pool_id: String,
    resource_generation: u64,
    desired_count: u64,
    minimum_failure_domains: u64,
    policy_json: String,
    lightsail_enabled: u64,
    serviceable_members: u64,
    serviceable_failure_domains: u64,
}

const RETIREMENT_SWEEP_SQL: &str = "
    SELECT p.retirement_plan_id, p.executor_generation, p.state,
           d.lease_expires_at_ms AS dispatch_lease_expires_at_ms,
           COALESCE((
               SELECT rr.outcome
                 FROM executor_retirement_recovery_results rr
                 JOIN executor_retirement_recovery_plans rp
                   ON rp.recovery_plan_id = rr.recovery_plan_id
                WHERE rp.retirement_plan_id = p.retirement_plan_id
                  AND rp.recovery_action = 'retry_delete'
                ORDER BY rp.recovery_sequence DESC
                LIMIT 1
           ), r.outcome) AS result_outcome,
           COALESCE((
               SELECT rr.reported_at_ms
                 FROM executor_retirement_recovery_results rr
                 JOIN executor_retirement_recovery_plans rp
                   ON rp.recovery_plan_id = rr.recovery_plan_id
                WHERE rp.retirement_plan_id = p.retirement_plan_id
                  AND rp.recovery_action = 'retry_delete'
                ORDER BY rp.recovery_sequence DESC
                LIMIT 1
           ), r.reported_at_ms) AS result_reported_at_ms,
           o.observation_id, o.observation_digest_hex,
           o.observed_at_ms AS observation_observed_at_ms,
           o.instance_absent,
           json_array_length(o.remaining_disks_json) AS remaining_disks,
           json_array_length(o.remaining_snapshots_json) AS remaining_snapshots,
           json_array_length(o.remaining_static_ips_json) AS remaining_static_ips,
           json_array_length(o.remaining_add_ons_json) AS remaining_add_ons,
           o.complete_absence
      FROM executor_retirement_plans p
      LEFT JOIN executor_retirement_dispatches d
        ON d.retirement_plan_id = p.retirement_plan_id
      LEFT JOIN executor_retirement_results r
        ON r.retirement_plan_id = p.retirement_plan_id
      LEFT JOIN executor_retirement_inventory_observations o
        ON o.observation_id = (
           SELECT latest.observation_id
             FROM executor_retirement_inventory_observations latest
            WHERE latest.retirement_plan_id = p.retirement_plan_id
            ORDER BY latest.observed_at_ms DESC, latest.observation_id DESC
            LIMIT 1
        )
     WHERE p.state IN ('dispatched', 'deleted', 'failed')";

// One index probe per signal (telemetry_receipts_executor_signal) instead
// of aggregating every receipt the executor ever reported.
const TELEMETRY_SWEEP_SQL: &str = "
    SELECT executor.executor_id, executor.generation,
           executor.created_at_ms,
           release.reported_at_ms AS release_reported_at_ms,
           json_extract(intent.decision_json,
             '$.deployment.artifacts.telemetry_pool_id') AS telemetry_pool_id,
           (SELECT MAX(receipt.sample_ended_at_ms)
              FROM telemetry_batch_receipts receipt
             WHERE receipt.executor_id = executor.executor_id
               AND receipt.executor_generation = executor.generation
               AND receipt.telemetry_pool_id = json_extract(
                   intent.decision_json,
                   '$.deployment.artifacts.telemetry_pool_id')
               AND receipt.signal_kind = 'metrics')
             AS metrics_sample_ended_at_ms,
           (SELECT MAX(receipt.sample_ended_at_ms)
              FROM telemetry_batch_receipts receipt
             WHERE receipt.executor_id = executor.executor_id
               AND receipt.executor_generation = executor.generation
               AND receipt.telemetry_pool_id = json_extract(
                   intent.decision_json,
                   '$.deployment.artifacts.telemetry_pool_id')
               AND receipt.signal_kind = 'logs')
             AS logs_sample_ended_at_ms
      FROM executors executor
      LEFT JOIN release_deployment_results release
        ON release.intent_id = (
           SELECT candidate.intent_id
             FROM release_deployment_results candidate
             JOIN operator_intents candidate_intent
               ON candidate_intent.operator_intent_id = candidate.intent_id
            WHERE candidate.outcome = 'succeeded'
              AND json_extract(candidate_intent.decision_json,
                  '$.deployment.unit') = 'telemetry'
              AND json_extract(candidate_intent.decision_json,
                  '$.deployment.target_executor.executor_id') = executor.executor_id
              AND json_extract(candidate_intent.decision_json,
                  '$.deployment.target_executor.executor_generation') = executor.generation
            ORDER BY candidate.reported_at_ms DESC, candidate.intent_id DESC
            LIMIT 1
        )
      LEFT JOIN operator_intents intent
        ON intent.operator_intent_id = release.intent_id
     WHERE executor.status = 'ready'
       AND executor.kind = 'lightsail'
       AND executor.provider = 'aws-lightsail'";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Classification {
    kind: &'static str,
    severity: &'static str,
}

/// Aggregate results from one alert sweep.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SweepSummary {
    /// Lifecycle conditions observed during this sweep.
    pub lifecycle: u64,
    /// Executor-health conditions observed during this sweep.
    pub health: u64,
    /// Provider-resource retirement conditions observed during this sweep.
    pub retirement: u64,
    /// Expired latest retirement-recovery attempts observed during this sweep.
    pub recovery: u64,
    /// Failed leaf transfers that have no accepted successor yet.
    pub raw_transfer: u64,
    /// Ready Lightsail generations without current end-to-end telemetry.
    pub telemetry: u64,
    /// Active executor pools with invalid policy or insufficient serviceable capacity.
    pub pools: u64,
}

const RAW_RETENTION_WARNING_STALE_MS: u64 = 30 * 60 * 1_000;
const RAW_RETENTION_CRITICAL_STALE_MS: u64 = 60 * 60 * 1_000;

#[derive(Deserialize)]
struct RawRetentionWorkerRow {
    worker_id: String,
    lease_expires_at_ms: u64,
    last_started_at_ms: Option<u64>,
    last_completed_at_ms: Option<u64>,
    last_report_json: Option<String>,
    overdue_unsettled: u64,
}

fn raw_retention_classifications(row: &RawRetentionWorkerRow, now_ms: u64) -> Vec<Classification> {
    let mut classifications = Vec::with_capacity(2);
    if let Some(started) = row.last_started_at_ms {
        let incomplete = row
            .last_completed_at_ms
            .is_none_or(|completed| started > completed);
        let reference = row.last_completed_at_ms.unwrap_or(started);
        let stale_ms = now_ms.saturating_sub(reference);
        if (incomplete && stale_ms >= RAW_RETENTION_CRITICAL_STALE_MS)
            || stale_ms >= RAW_RETENTION_CRITICAL_STALE_MS.saturating_mul(2)
        {
            classifications.push(Classification {
                kind: "raw_retention_worker_stalled_critical",
                severity: "critical",
            });
        } else if stale_ms >= RAW_RETENTION_WARNING_STALE_MS {
            classifications.push(Classification {
                kind: "raw_retention_worker_stalled_warning",
                severity: "warning",
            });
        }
    } else if row.last_completed_at_ms.is_none() && row.overdue_unsettled > 0 {
        classifications.push(Classification {
            kind: "raw_retention_worker_stalled_critical",
            severity: "critical",
        });
    }
    if let Some(report_json) = row.last_report_json.as_deref()
        && let Ok(report) = serde_json::from_str::<serde_json::Value>(report_json)
    {
        let has_error = report
            .get("error_code")
            .is_some_and(|value| !value.is_null());
        let failed = report
            .get("summary")
            .and_then(|summary| summary.get("failed"))
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);
        if has_error || failed > 0 {
            classifications.push(Classification {
                kind: "raw_retention_worker_error_warning",
                severity: "warning",
            });
        }
    }
    classifications
}

fn value_u64(value: u64) -> Result<JsValue> {
    if value > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(
            "integer exceeds the D1 JavaScript safe-integer range".to_owned(),
        ));
    }
    let number = value
        .to_string()
        .parse::<f64>()
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(JsValue::from_f64(number))
}

fn lifecycle_classification(
    row: &LifecycleRow,
    policy: &LifecyclePolicy,
    now_ms: u64,
) -> Option<Classification> {
    if row.dispatch_state.as_deref() == Some("dispatched")
        && row
            .dispatch_lease_expires_at_ms
            .is_some_and(|expiry| expiry <= now_ms)
    {
        return Some(Classification {
            kind: "lifecycle_uncertain",
            severity: "critical",
        });
    }
    if row.delete_at_ms <= now_ms {
        return Some(Classification {
            kind: "lifecycle_overdue",
            severity: "critical",
        });
    }
    if row.delete_at_ms <= now_ms.saturating_add(policy.critical_before_ms) {
        return Some(Classification {
            kind: "lifecycle_critical",
            severity: "critical",
        });
    }
    (row.delete_at_ms <= now_ms.saturating_add(policy.warning_before_ms)).then_some(
        Classification {
            kind: "lifecycle_warning",
            severity: "warning",
        },
    )
}

fn health_classifications(
    row: &HealthRow,
    policy: &HealthPolicy,
    now_ms: u64,
) -> Vec<Classification> {
    if row.status == "offline" {
        return vec![Classification {
            kind: "executor_offline",
            severity: "critical",
        }];
    }
    let observed_at_ms = row.observed_at_ms.unwrap_or(row.created_at_ms);
    let age = now_ms.saturating_sub(observed_at_ms);
    let mut classifications = Vec::with_capacity(4);
    if age >= policy.observation_critical_ms {
        classifications.push(Classification {
            kind: "executor_observation_stale_critical",
            severity: "critical",
        });
    } else if age >= policy.observation_warning_ms {
        classifications.push(Classification {
            kind: "executor_observation_stale_warning",
            severity: "warning",
        });
    }
    let used = row.spool_used_bytes.unwrap_or(0);
    let limit = row.spool_limit_bytes.unwrap_or(1);
    let spool_percent = u128::from(used) * 100 / u128::from(limit);
    if spool_percent >= u128::from(policy.spool_critical_percent) {
        classifications.push(Classification {
            kind: "executor_spool_critical",
            severity: "critical",
        });
    } else if spool_percent >= u128::from(policy.spool_warning_percent) {
        classifications.push(Classification {
            kind: "executor_spool_warning",
            severity: "warning",
        });
    }
    let outbox_files = row.receipt_outbox_files.unwrap_or(0);
    let receipt_age = row.oldest_receipt_age_ms.unwrap_or(0);
    if outbox_files > 0 && receipt_age >= policy.receipt_critical_age_ms {
        classifications.push(Classification {
            kind: "executor_receipt_backlog_critical",
            severity: "critical",
        });
    } else if outbox_files > 0 && receipt_age >= policy.receipt_warning_age_ms {
        classifications.push(Classification {
            kind: "executor_receipt_backlog_warning",
            severity: "warning",
        });
    }
    if row.local_state.as_deref() == Some("degraded") {
        classifications.push(Classification {
            kind: "executor_degraded",
            severity: "critical",
        });
    }
    classifications
}

fn retirement_classification(
    row: &RetirementRow,
    policy: &RetirementPolicy,
    now_ms: u64,
) -> Option<Classification> {
    if row.state == "failed" || row.result_outcome.as_deref() == Some("failed") {
        return Some(Classification {
            kind: "executor_retirement_delete_failed",
            severity: "critical",
        });
    }
    if row.complete_absence == Some(0) {
        return Some(Classification {
            kind: "executor_retirement_resources_remaining",
            severity: "critical",
        });
    }
    if row.state == "dispatched"
        && row.dispatch_lease_expires_at_ms.is_some_and(|expiry| {
            expiry.saturating_add(policy.ambiguous_dispatch_grace_ms) <= now_ms
        })
    {
        return Some(Classification {
            kind: "executor_retirement_dispatch_ambiguous",
            severity: "critical",
        });
    }
    if row.state != "deleted" {
        return None;
    }
    let age = now_ms.saturating_sub(row.result_reported_at_ms.unwrap_or(now_ms));
    if age >= policy.inventory_critical_ms {
        Some(Classification {
            kind: "executor_retirement_inventory_overdue_critical",
            severity: "critical",
        })
    } else if age >= policy.inventory_warning_ms {
        Some(Classification {
            kind: "executor_retirement_inventory_overdue_warning",
            severity: "warning",
        })
    } else {
        None
    }
}

fn recovery_classification(row: &RecoveryRow) -> Option<Classification> {
    (row.state == "expired").then_some(Classification {
        kind: "executor_retirement_recovery_expired",
        severity: "critical",
    })
}

fn telemetry_classification(
    row: &TelemetryRow,
    policy: &TelemetryPolicy,
    now_ms: u64,
) -> Option<Classification> {
    let Some(release_at) = row.release_reported_at_ms else {
        return (now_ms.saturating_sub(row.created_at_ms) >= policy.release_grace_ms).then_some(
            Classification {
                kind: "executor_telemetry_release_missing",
                severity: "critical",
            },
        );
    };
    if row.metrics_sample_ended_at_ms.is_none() || row.logs_sample_ended_at_ms.is_none() {
        return (now_ms.saturating_sub(release_at) >= policy.release_grace_ms).then_some(
            Classification {
                kind: "executor_telemetry_receipt_missing",
                severity: "critical",
            },
        );
    }
    let oldest_signal = row
        .metrics_sample_ended_at_ms
        .expect("metrics timestamp checked")
        .min(row.logs_sample_ended_at_ms.expect("logs timestamp checked"));
    let age = now_ms.saturating_sub(oldest_signal);
    if age >= policy.receipt_critical_ms {
        Some(Classification {
            kind: "executor_telemetry_stale_critical",
            severity: "critical",
        })
    } else if age >= policy.receipt_warning_ms {
        Some(Classification {
            kind: "executor_telemetry_stale_warning",
            severity: "warning",
        })
    } else {
        None
    }
}

fn pool_classifications(row: &PoolHealthRow) -> Vec<Classification> {
    let lifecycle_class = serde_json::from_str::<serde_json::Value>(&row.policy_json)
        .ok()
        .and_then(|policy| {
            policy
                .get("lifecycle_class")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        });
    let mut classifications = Vec::with_capacity(3);
    if row.lightsail_enabled != 0
        && !matches!(lifecycle_class.as_deref(), Some("ephemeral" | "persistent"))
    {
        classifications.push(Classification {
            kind: "executor_pool_lifecycle_policy_missing",
            severity: "critical",
        });
    }
    if row.serviceable_members < row.desired_count {
        classifications.push(Classification {
            kind: "executor_pool_capacity_deficit",
            severity: "critical",
        });
    } else if row.serviceable_failure_domains < row.minimum_failure_domains {
        classifications.push(Classification {
            kind: "executor_pool_failure_domain_deficit",
            severity: "critical",
        });
    }
    classifications
}

struct AlertRecord<'a> {
    resource_kind: &'a str,
    resource_id: &'a str,
    generation: u64,
    revision: u64,
    classification: Classification,
    detail: &'a str,
    now_ms: u64,
}

fn alert_identity(dedupe_key: &str) -> String {
    format!(
        "alert_{}",
        &hex::encode(Sha256::digest(dedupe_key.as_bytes()))[..40]
    )
}

fn alert_statement(database: &D1Database, record: &AlertRecord<'_>) -> Result<D1PreparedStatement> {
    let dedupe_key = format!(
        "{resource_kind}:{resource_id}:{generation}:{revision}:{}",
        record.classification.kind,
        resource_kind = record.resource_kind,
        resource_id = record.resource_id,
        generation = record.generation,
        revision = record.revision
    );
    let alert_id = alert_identity(&dedupe_key);
    database
        .prepare(
            "INSERT INTO control_alerts
                (alert_id, alert_kind, severity, resource_kind, resource_id,
                 resource_generation, resource_revision, dedupe_key, state,
                 detail_json, first_observed_at_ms, last_observed_at_ms,
                 resolved_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'open', ?9, ?10, ?10, NULL)
             ON CONFLICT(dedupe_key) DO UPDATE SET
                 state = CASE WHEN control_alerts.state = 'acknowledged'
                              THEN 'acknowledged' ELSE 'open' END,
                 severity = excluded.severity,
                 detail_json = excluded.detail_json,
                 last_observed_at_ms = excluded.last_observed_at_ms,
                 resolved_at_ms = NULL",
        )
        .bind(&[
            JsValue::from_str(&alert_id),
            JsValue::from_str(record.classification.kind),
            JsValue::from_str(record.classification.severity),
            JsValue::from_str(record.resource_kind),
            JsValue::from_str(record.resource_id),
            value_u64(record.generation)?,
            value_u64(record.revision)?,
            JsValue::from_str(&dedupe_key),
            JsValue::from_str(record.detail),
            value_u64(record.now_ms)?,
        ])
}

fn resolution_statement(
    database: &D1Database,
    resource_kind: &str,
    now_ms: u64,
) -> Result<D1PreparedStatement> {
    database
        .prepare(
            "UPDATE control_alerts
                SET state = 'resolved', resolved_at_ms = ?1,
                    acknowledged_at_ms = NULL, acknowledged_by = NULL,
                    acknowledgement_reason = NULL
              WHERE resource_kind = ?2
                AND state IN ('open', 'acknowledged')
                AND last_observed_at_ms < ?1",
        )
        .bind(&[value_u64(now_ms)?, JsValue::from_str(resource_kind)])
}

pub(crate) async fn record_d1_maintenance_health(
    database: &D1Database,
    failed: bool,
    now_ms: u64,
) -> Result<()> {
    const RESOURCE_KIND: &str = "d1_maintenance";
    let statement = if failed {
        alert_statement(
            database,
            &AlertRecord {
                resource_kind: RESOURCE_KIND,
                resource_id: "control",
                generation: 0,
                revision: 0,
                classification: Classification {
                    kind: "d1_maintenance_failed",
                    severity: "critical",
                },
                detail: r#"{"error_code":"d1_cleanup_failed"}"#,
                now_ms,
            },
        )?
    } else {
        resolution_statement(database, RESOURCE_KIND, now_ms)?
    };
    statement.run().await?;
    Ok(())
}

fn raw_transfer_resolution_statement(
    database: &D1Database,
    now_ms: u64,
) -> Result<D1PreparedStatement> {
    database
        .prepare(
            "UPDATE control_alerts
                SET state = 'resolved', resolved_at_ms = ?1,
                    acknowledged_at_ms = NULL, acknowledged_by = NULL,
                    acknowledgement_reason = NULL
              WHERE resource_kind = 'raw_transfer_task'
                AND state IN ('open', 'acknowledged')
                AND NOT EXISTS (
                    SELECT 1
                      FROM tasks task
                      JOIN task_specs spec USING (task_id)
                      JOIN catalog_raw_transfer_plans plan
                        ON plan.plan_id =
                           json_extract(spec.spec_json, '$.plan_id')
                      JOIN catalog_raw_transfer_policies policy
                        ON policy.catalog_id = plan.catalog_id
                       AND policy.policy_generation = plan.policy_generation
                       AND (policy.state = 'active' OR policy.drain_existing = 1)
                     WHERE task.task_id = control_alerts.resource_id
                       AND task.task_kind = 'catalog.raw_transfer'
                       AND task.state = 'failed'
                       AND NOT EXISTS (
                           SELECT 1
                             FROM catalog_raw_transfer_task_successors successor
                            WHERE successor.source_task_id = task.task_id
                       )
                )",
        )
        .bind(&[value_u64(now_ms)?])
}

async fn sweep_lifecycles(database: &D1Database, now_ms: u64) -> Result<u64> {
    let policy = database
        .prepare(
            "SELECT warning_before_ms, critical_before_ms
               FROM lifecycle_monitor_policy WHERE policy_id = 'default'",
        )
        .first::<LifecyclePolicy>(None)
        .await?
        .ok_or_else(|| {
            worker::Error::RustError("lifecycle monitor policy is missing".to_owned())
        })?;
    let rows = database
        .prepare(
            "SELECT l.executor_id, l.executor_generation, l.revision,
                    l.actual_resource_arn, l.delete_at_ms,
                    d.state AS dispatch_state,
                    d.lease_expires_at_ms AS dispatch_lease_expires_at_ms
               FROM executor_provider_lifecycles l
               JOIN executor_provider_resources r
                 ON r.executor_id = l.executor_id
                AND r.executor_generation = l.executor_generation
                AND r.state IN ('active', 'draining')
               LEFT JOIN executor_lifecycle_renewal_plans p
                 ON p.executor_id = l.executor_id
                AND p.executor_generation = l.executor_generation
                AND p.state = 'dispatched'
               LEFT JOIN executor_lifecycle_renewal_dispatches d
                 ON d.lifecycle_renewal_plan_id = p.lifecycle_renewal_plan_id",
        )
        .all()
        .await?
        .results::<LifecycleRow>()?;
    let mut statements = Vec::new();
    for row in &rows {
        let Some(classification) = lifecycle_classification(row, &policy, now_ms) else {
            continue;
        };
        let detail = json!({
            "actual_resource_arn": row.actual_resource_arn,
            "delete_at_ms": row.delete_at_ms,
            "dispatch_lease_expires_at_ms": row.dispatch_lease_expires_at_ms
        })
        .to_string();
        statements.push(alert_statement(
            database,
            &AlertRecord {
                resource_kind: "executor_lifecycle",
                resource_id: &row.executor_id,
                generation: row.executor_generation,
                revision: row.revision,
                classification,
                detail: &detail,
                now_ms,
            },
        )?);
    }
    let count = statements.len() as u64;
    statements.push(resolution_statement(
        database,
        "executor_lifecycle",
        now_ms,
    )?);
    database.batch(statements).await?;
    Ok(count)
}

async fn sweep_health(database: &D1Database, now_ms: u64) -> Result<u64> {
    let policy = database
        .prepare(
            "SELECT observation_warning_ms, observation_critical_ms,
                    spool_warning_percent, spool_critical_percent,
                    receipt_warning_age_ms, receipt_critical_age_ms, revision
               FROM executor_health_monitor_policy WHERE policy_id = 'default'",
        )
        .first::<HealthPolicy>(None)
        .await?
        .ok_or_else(|| {
            worker::Error::RustError("executor health monitor policy is missing".to_owned())
        })?;
    let rows = database
        .prepare(
            "SELECT e.executor_id, e.generation, e.status, e.created_at_ms,
                    o.local_state, o.spool_used_bytes, o.spool_limit_bytes,
                    o.receipt_outbox_files, o.oldest_receipt_age_ms,
                    o.observed_at_ms
               FROM executors e
               LEFT JOIN executor_observations_latest o
                 ON o.executor_id = e.executor_id
                AND o.executor_generation = e.generation
              WHERE e.status IN ('ready', 'draining', 'offline')",
        )
        .all()
        .await?
        .results::<HealthRow>()?;
    let mut statements = Vec::new();
    for row in &rows {
        let observed_at_ms = row.observed_at_ms.unwrap_or(row.created_at_ms);
        let detail = json!({
            "executor_status": row.status,
            "observation_age_ms": now_ms.saturating_sub(observed_at_ms),
            "local_state": row.local_state,
            "spool_used_bytes": row.spool_used_bytes.unwrap_or(0),
            "spool_limit_bytes": row.spool_limit_bytes.unwrap_or(1),
            "receipt_outbox_files": row.receipt_outbox_files.unwrap_or(0),
            "oldest_receipt_age_ms": row.oldest_receipt_age_ms.unwrap_or(0)
        })
        .to_string();
        for classification in health_classifications(row, &policy, now_ms) {
            statements.push(alert_statement(
                database,
                &AlertRecord {
                    resource_kind: "executor_health",
                    resource_id: &row.executor_id,
                    generation: row.generation,
                    revision: policy.revision,
                    classification,
                    detail: &detail,
                    now_ms,
                },
            )?);
        }
    }
    let count = statements.len() as u64;
    statements.push(resolution_statement(database, "executor_health", now_ms)?);
    database.batch(statements).await?;
    Ok(count)
}

async fn sweep_retirements(database: &D1Database, now_ms: u64) -> Result<u64> {
    let policy = database
        .prepare(
            "SELECT ambiguous_dispatch_grace_ms, inventory_warning_ms,
                    inventory_critical_ms, revision
               FROM executor_retirement_alert_policy WHERE policy_id = 'default'",
        )
        .first::<RetirementPolicy>(None)
        .await?
        .ok_or_else(|| {
            worker::Error::RustError("executor retirement alert policy is missing".to_owned())
        })?;
    let rows = database
        .prepare(RETIREMENT_SWEEP_SQL)
        .all()
        .await?
        .results::<RetirementRow>()?;
    let mut statements = Vec::new();
    for row in &rows {
        let Some(classification) = retirement_classification(row, &policy, now_ms) else {
            continue;
        };
        let detail = json!({
            "plan_state": row.state,
            "dispatch_lease_expires_at_ms": row.dispatch_lease_expires_at_ms,
            "result_outcome": row.result_outcome,
            "result_reported_at_ms": row.result_reported_at_ms,
            "observation_id": row.observation_id,
            "observation_digest_hex": row.observation_digest_hex,
            "observation_observed_at_ms": row.observation_observed_at_ms,
            "instance_absent": row.instance_absent == Some(1),
            "remaining_disks": row.remaining_disks.unwrap_or(0),
            "remaining_snapshots": row.remaining_snapshots.unwrap_or(0),
            "remaining_static_ips": row.remaining_static_ips.unwrap_or(0),
            "remaining_add_ons": row.remaining_add_ons.unwrap_or(0)
        })
        .to_string();
        statements.push(alert_statement(
            database,
            &AlertRecord {
                resource_kind: "executor_retirement",
                resource_id: &row.retirement_plan_id,
                generation: row.executor_generation,
                revision: policy.revision,
                classification,
                detail: &detail,
                now_ms,
            },
        )?);
    }
    let count = statements.len() as u64;
    statements.push(resolution_statement(
        database,
        "executor_retirement",
        now_ms,
    )?);
    database.batch(statements).await?;
    Ok(count)
}

async fn sweep_retirement_recoveries(database: &D1Database, now_ms: u64) -> Result<u64> {
    let policy = database
        .prepare(
            "SELECT ambiguous_dispatch_grace_ms, inventory_warning_ms,
                    inventory_critical_ms, revision
               FROM executor_retirement_alert_policy WHERE policy_id = 'default'",
        )
        .first::<RetirementPolicy>(None)
        .await?
        .ok_or_else(|| {
            worker::Error::RustError("executor retirement alert policy is missing".to_owned())
        })?;
    let rows = database
        .prepare(
            "SELECT r.recovery_plan_id, r.retirement_plan_id,
                    p.executor_generation, r.recovery_sequence,
                    r.recovery_action, r.state, r.expires_at_ms,
                    d.dispatch_id,
                    d.lease_expires_at_ms AS dispatch_lease_expires_at_ms
               FROM executor_retirement_recovery_plans r
               JOIN executor_retirement_plans p
                 ON p.retirement_plan_id = r.retirement_plan_id
               LEFT JOIN executor_retirement_recovery_dispatches d
                 ON d.recovery_plan_id = r.recovery_plan_id
              WHERE r.recovery_sequence = (
                    SELECT MAX(latest.recovery_sequence)
                      FROM executor_retirement_recovery_plans latest
                     WHERE latest.retirement_plan_id = r.retirement_plan_id
              )",
        )
        .all()
        .await?
        .results::<RecoveryRow>()?;
    let mut statements = Vec::new();
    for row in &rows {
        let Some(classification) = recovery_classification(row) else {
            continue;
        };
        let detail = json!({
            "retirement_plan_id": row.retirement_plan_id,
            "recovery_sequence": row.recovery_sequence,
            "recovery_action": row.recovery_action,
            "plan_state": row.state,
            "expires_at_ms": row.expires_at_ms,
            "dispatch_id": row.dispatch_id,
            "dispatch_lease_expires_at_ms": row.dispatch_lease_expires_at_ms,
            "next_action": "create_new_control_plane_recovery_decision"
        })
        .to_string();
        statements.push(alert_statement(
            database,
            &AlertRecord {
                resource_kind: "executor_retirement_recovery",
                resource_id: &row.recovery_plan_id,
                generation: row.executor_generation,
                revision: policy.revision,
                classification,
                detail: &detail,
                now_ms,
            },
        )?);
    }
    let count = statements.len() as u64;
    statements.push(resolution_statement(
        database,
        "executor_retirement_recovery",
        now_ms,
    )?);
    database.batch(statements).await?;
    Ok(count)
}

async fn sweep_raw_transfer_failures(database: &D1Database, now_ms: u64) -> Result<u64> {
    let rows = database
        .prepare(
            "SELECT task.task_id, policy.policy_generation,
                    task.selected_executor_id,
                    task.selected_executor_generation,
                    executor.status selected_executor_status,
                    task.attempt_count, task.updated_at_ms
               FROM tasks task
               JOIN task_specs spec USING (task_id)
               JOIN catalog_raw_transfer_plans plan
                 ON plan.plan_id = json_extract(spec.spec_json, '$.plan_id')
               JOIN catalog_raw_transfer_policies policy
                 ON policy.catalog_id = plan.catalog_id
                AND policy.policy_generation = plan.policy_generation
                AND (policy.state = 'active' OR policy.drain_existing = 1)
               JOIN executors executor
                 ON executor.executor_id = task.selected_executor_id
                AND executor.generation = task.selected_executor_generation
              WHERE task.task_kind = 'catalog.raw_transfer'
                AND task.state = 'failed'
                AND task.selected_executor_id IS NOT NULL
                AND task.selected_executor_generation IS NOT NULL
                AND NOT EXISTS (
                    SELECT 1 FROM catalog_raw_transfer_task_successors successor
                     WHERE successor.source_task_id = task.task_id
                )
              ORDER BY task.updated_at_ms, task.task_id
              LIMIT 32",
        )
        .all()
        .await?
        .results::<RawTransferFailureRow>()?;
    let mut statements = Vec::new();
    for row in &rows {
        let detail = json!({
            "selected_executor_id": row.selected_executor_id,
            "selected_executor_generation": row.selected_executor_generation,
            "selected_executor_status": row.selected_executor_status,
            "attempt_count": row.attempt_count,
            "failed_age_ms": now_ms.saturating_sub(row.updated_at_ms),
            "next_action": "repair_or_reassign_failed_raw_transfer"
        })
        .to_string();
        statements.push(alert_statement(
            database,
            &AlertRecord {
                resource_kind: "raw_transfer_task",
                resource_id: &row.task_id,
                generation: row.selected_executor_generation,
                revision: row.policy_generation,
                classification: Classification {
                    kind: "raw_transfer_failed_without_successor",
                    severity: "critical",
                },
                detail: &detail,
                now_ms,
            },
        )?);
    }
    let count = statements.len() as u64;
    statements.push(raw_transfer_resolution_statement(database, now_ms)?);
    database.batch(statements).await?;
    Ok(count)
}

async fn sweep_telemetry(database: &D1Database, now_ms: u64) -> Result<u64> {
    let policy = database
        .prepare(
            "SELECT release_grace_ms, receipt_warning_ms,
                    receipt_critical_ms, revision
               FROM executor_telemetry_monitor_policy
              WHERE policy_id = 'default'",
        )
        .first::<TelemetryPolicy>(None)
        .await?
        .ok_or_else(|| {
            worker::Error::RustError("executor telemetry monitor policy is missing".to_owned())
        })?;
    let rows = database
        .prepare(TELEMETRY_SWEEP_SQL)
        .all()
        .await?
        .results::<TelemetryRow>()?;
    let mut statements = Vec::new();
    for row in &rows {
        let Some(classification) = telemetry_classification(row, &policy, now_ms) else {
            continue;
        };
        let detail = json!({
            "release_present": row.release_reported_at_ms.is_some(),
            "release_age_ms": row.release_reported_at_ms
                .map(|reported| now_ms.saturating_sub(reported)),
            "telemetry_pool_id": row.telemetry_pool_id,
            "metrics_age_ms": row.metrics_sample_ended_at_ms
                .map(|sample| now_ms.saturating_sub(sample)),
            "logs_age_ms": row.logs_sample_ended_at_ms
                .map(|sample| now_ms.saturating_sub(sample)),
            "next_action": "deploy_or_repair_executor_telemetry"
        })
        .to_string();
        statements.push(alert_statement(
            database,
            &AlertRecord {
                resource_kind: "executor_telemetry",
                resource_id: &row.executor_id,
                generation: row.generation,
                revision: policy.revision,
                classification,
                detail: &detail,
                now_ms,
            },
        )?);
    }
    let count = statements.len() as u64;
    statements.push(resolution_statement(
        database,
        "executor_telemetry",
        now_ms,
    )?);
    database.batch(statements).await?;
    Ok(count)
}

async fn sweep_pools(database: &D1Database, now_ms: u64) -> Result<u64> {
    let rows = database
        .prepare(
            "SELECT pool.executor_pool_id, pool.resource_generation,
                    pool.desired_count, pool.minimum_failure_domains,
                    pool.policy_json,
                    EXISTS (
                      SELECT 1
                        FROM executor_pool_providers choice
                        JOIN executor_providers provider USING (provider_id)
                       WHERE choice.executor_pool_id = pool.executor_pool_id
                         AND choice.provider_id = 'aws-lightsail'
                         AND provider.state = 'enabled'
                    ) AS lightsail_enabled,
                    (
                      SELECT COUNT(*)
                        FROM executor_pool_memberships member
                        JOIN executors executor USING (executor_id)
                       WHERE member.executor_pool_id = pool.executor_pool_id
                         AND member.executor_generation = executor.generation
                         AND member.state IN ('planned', 'active')
                         AND executor.status IN ('enrolling', 'ready')
                    ) AS serviceable_members,
                    (
                      SELECT COUNT(DISTINCT executor.failure_domain)
                        FROM executor_pool_memberships member
                        JOIN executors executor USING (executor_id)
                       WHERE member.executor_pool_id = pool.executor_pool_id
                         AND member.executor_generation = executor.generation
                         AND member.state IN ('planned', 'active')
                         AND executor.status IN ('enrolling', 'ready')
                    ) AS serviceable_failure_domains
               FROM executor_pools pool
              WHERE pool.state = 'active'",
        )
        .all()
        .await?
        .results::<PoolHealthRow>()?;
    let mut statements = Vec::new();
    for row in &rows {
        let detail = json!({
            "desired_count": row.desired_count,
            "serviceable_members": row.serviceable_members,
            "minimum_failure_domains": row.minimum_failure_domains,
            "serviceable_failure_domains": row.serviceable_failure_domains,
            "lightsail_enabled": row.lightsail_enabled != 0,
            "next_action": "repair_executor_pool_policy_or_capacity"
        })
        .to_string();
        for classification in pool_classifications(row) {
            statements.push(alert_statement(
                database,
                &AlertRecord {
                    resource_kind: "executor_pool",
                    resource_id: &row.executor_pool_id,
                    generation: row.resource_generation,
                    revision: 1,
                    classification,
                    detail: &detail,
                    now_ms,
                },
            )?);
        }
    }
    let count = statements.len() as u64;
    statements.push(resolution_statement(database, "executor_pool", now_ms)?);
    database.batch(statements).await?;
    Ok(count)
}

/// Sweep raw-retention worker stall and failure alerts in its own error boundary.
///
/// Running independently of the seven earlier alert domains ensures an error in
/// an unrelated domain can never suppress raw-retention stall detection.
///
/// # Errors
///
/// Returns a D1 or serialization error if `task_raw_retention_worker` or
/// `control_alerts` cannot be queried or updated.
pub async fn sweep_raw_retention(database: &D1Database, now_ms: u64) -> Result<u64> {
    let rows = database
        .prepare(
            "SELECT w.worker_id, w.lease_expires_at_ms, w.last_started_at_ms,
                    w.last_completed_at_ms, w.last_report_json,
                    EXISTS (
                        SELECT 1
                          FROM task_materialization_receipts m
                          JOIN task_raw_retention_policies p ON p.status = 'active'
                         WHERE m.raw_retention_settled = 0
                           AND m.accepted_at_ms + p.safety_delay_ms + ?1 <= ?2
                    ) AS overdue_unsettled
               FROM task_raw_retention_worker w",
        )
        .bind(&[
            value_u64(RAW_RETENTION_CRITICAL_STALE_MS)?,
            value_u64(now_ms)?,
        ])?
        .all()
        .await?
        .results::<RawRetentionWorkerRow>()?;
    let mut statements = Vec::new();
    for row in &rows {
        let classifications = raw_retention_classifications(row, now_ms);
        if classifications.is_empty() {
            continue;
        }
        let detail = json!({
            "lease_expires_at_ms": row.lease_expires_at_ms,
            "last_started_at_ms": row.last_started_at_ms,
            "last_completed_at_ms": row.last_completed_at_ms,
            "completion_age_ms": row.last_completed_at_ms
                .map(|completed| now_ms.saturating_sub(completed)),
            "next_action": "inspect_raw_retention_worker_and_d1_errors"
        })
        .to_string();
        for classification in classifications {
            statements.push(alert_statement(
                database,
                &AlertRecord {
                    resource_kind: "raw_retention_worker",
                    resource_id: &row.worker_id,
                    generation: 1,
                    revision: 1,
                    classification,
                    detail: &detail,
                    now_ms,
                },
            )?);
        }
    }
    let count = statements.len() as u64;
    statements.push(resolution_statement(
        database,
        "raw_retention_worker",
        now_ms,
    )?);
    database.batch(statements).await?;
    Ok(count)
}

#[derive(Deserialize)]
struct OffsiteStatus {
    schema: String,
    alerts: Vec<OffsiteAlert>,
}

#[derive(Deserialize)]
struct OffsiteAlert {
    kind: String,
    detail: String,
}

/// Asks the Offsite Worker for its status. `None` means the Worker is not bound
/// to this Control deployment.
async fn offsite_status(env: &Env) -> Option<std::result::Result<OffsiteStatus, String>> {
    let service = env.service("OFFSITE").ok()?;
    let read = async {
        let mut response = service
            .fetch("https://offsite.internal/status", None)
            .await
            .map_err(|error| error.to_string())?;
        if response.status_code() != 200 {
            return Err(format!("status {}", response.status_code()));
        }
        response
            .json::<OffsiteStatus>()
            .await
            .map_err(|error| error.to_string())
    };
    let timeout = Delay::from(std::time::Duration::from_secs(15));
    Some(match select(Box::pin(read), Box::pin(timeout)).await {
        Either::Left((result, _)) => result,
        Either::Right(_) => Err("no answer".to_owned()),
    })
}

/// Maps a status report to alerts with their details. A Worker that does not
/// answer or answers something unknown counts as stalled.
fn offsite_classifications(
    status: std::result::Result<OffsiteStatus, String>,
) -> Vec<(Classification, Vec<String>)> {
    const KINDS: [Classification; 4] = [
        Classification {
            kind: "offsite_worker_stalled",
            severity: "critical",
        },
        Classification {
            kind: "offsite_backup_overdue",
            severity: "critical",
        },
        Classification {
            kind: "offsite_verification_failed",
            severity: "warning",
        },
        Classification {
            kind: "offsite_google_unavailable",
            severity: "critical",
        },
    ];
    let alerts = match status {
        Ok(status) if status.schema == "carrack-offsite-status/v1" => status.alerts,
        Ok(_) => vec![OffsiteAlert {
            kind: KINDS[0].kind.to_owned(),
            detail: "unknown status format".to_owned(),
        }],
        Err(error) => vec![OffsiteAlert {
            kind: KINDS[0].kind.to_owned(),
            detail: format!("status is not available: {error}"),
        }],
    };
    let mut found: Vec<(Classification, Vec<String>)> = Vec::new();
    for alert in alerts {
        let classification = KINDS
            .into_iter()
            .find(|known| known.kind == alert.kind)
            .unwrap_or(KINDS[0]);
        if let Some((_, details)) = found.iter_mut().find(|(known, _)| *known == classification) {
            details.push(alert.detail);
        } else {
            found.push((classification, vec![alert.detail]));
        }
    }
    found
}

/// Raises and resolves the alerts of the Offsite Worker.
///
/// # Errors
///
/// Returns a D1 or serialization error if `control_alerts` cannot be updated.
pub async fn sweep_offsite(env: &Env, database: &D1Database, now_ms: u64) -> Result<u64> {
    let Some(mut status) = offsite_status(env).await else {
        return Ok(0);
    };
    if status.is_err() {
        // One failed call is not worth an alert.
        status = offsite_status(env).await.unwrap_or(status);
    }
    let mut statements = Vec::new();
    for (classification, details) in offsite_classifications(status) {
        statements.push(alert_statement(
            database,
            &AlertRecord {
                resource_kind: "offsite_backup",
                resource_id: "offsite-worker",
                generation: 1,
                revision: 1,
                classification,
                detail: &json!({
                    "conditions": details,
                    "next_action": "see_offsite_backup_runbook"
                })
                .to_string(),
                now_ms,
            },
        )?);
    }
    let count = statements.len() as u64;
    statements.push(resolution_statement(database, "offsite_backup", now_ms)?);
    database.batch(statements).await?;
    Ok(count)
}

/// Sweep all alert domains at one shared observation time.
///
/// # Errors
///
/// Returns a D1 or serialization error. Each domain is committed independently,
/// matching the existing scheduled control contract.
pub async fn sweep(database: &D1Database, now_ms: u64) -> Result<SweepSummary> {
    Ok(SweepSummary {
        lifecycle: sweep_lifecycles(database, now_ms).await?,
        health: sweep_health(database, now_ms).await?,
        retirement: sweep_retirements(database, now_ms).await?,
        recovery: sweep_retirement_recoveries(database, now_ms).await?,
        raw_transfer: sweep_raw_transfer_failures(database, now_ms).await?,
        telemetry: sweep_telemetry(database, now_ms).await?,
        pools: sweep_pools(database, now_ms).await?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telemetry_sweep_reads_the_newest_sample_per_signal_through_its_index() {
        use rusqlite::Connection;
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE executors(executor_id TEXT, generation INTEGER,
               created_at_ms INTEGER, status TEXT, kind TEXT, provider TEXT);
             CREATE TABLE release_deployment_results(intent_id TEXT, outcome TEXT,
               reported_at_ms INTEGER);
             CREATE TABLE operator_intents(operator_intent_id TEXT, decision_json TEXT);
             CREATE TABLE telemetry_batch_receipts(telemetry_batch_id TEXT PRIMARY KEY,
               executor_id TEXT, executor_generation INTEGER, telemetry_pool_id TEXT,
               signal_kind TEXT, sample_ended_at_ms INTEGER);
             INSERT INTO executors VALUES
               ('a',1,5,'ready','lightsail','aws-lightsail'),
               ('b',1,6,'ready','lightsail','aws-lightsail'),
               ('c',1,7,'draining','lightsail','aws-lightsail');
             INSERT INTO operator_intents VALUES
               ('i1','{\"deployment\":{\"unit\":\"telemetry\",\"artifacts\":{\"telemetry_pool_id\":\"tokyo\"},\"target_executor\":{\"executor_id\":\"a\",\"executor_generation\":1}}}');
             INSERT INTO release_deployment_results VALUES ('i1','succeeded',50);
             INSERT INTO telemetry_batch_receipts VALUES
               ('m1','a',1,'tokyo','metrics',100),('m2','a',1,'tokyo','metrics',300),
               ('l1','a',1,'tokyo','logs',200),('x1','a',1,'virginia','metrics',900),
               ('x2','a',2,'tokyo','logs',900),('x3','b',1,'tokyo','metrics',900);",
        )
        .unwrap();
        db.execute_batch(include_str!(
            "../migrations/0105_telemetry_receipts_executor_signal.sql"
        ))
        .unwrap();
        let rows = db
            .prepare(TELEMETRY_SWEEP_SQL)
            .unwrap()
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<i64>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<i64>>(5)?,
                    r.get::<_, Option<i64>>(6)?,
                ))
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        // Only the deployed pool and generation count; an executor without a
        // telemetry release has no pool and therefore no samples.
        assert_eq!(
            rows,
            [
                (
                    "a".to_owned(),
                    Some(50),
                    Some("tokyo".to_owned()),
                    Some(300),
                    Some(200)
                ),
                ("b".to_owned(), None, None, None, None),
            ]
        );
        let plan = db
            .prepare(&format!("EXPLAIN QUERY PLAN {TELEMETRY_SWEEP_SQL}"))
            .unwrap()
            .query_map([], |r| r.get::<_, String>(3))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(
            plan.iter().all(|step| !step.starts_with("SCAN receipt")),
            "{plan:?}"
        );
        assert!(
            plan.iter()
                .any(|step| step.contains("telemetry_receipts_executor_signal")),
            "{plan:?}"
        );
    }

    #[test]
    fn lifecycle_priority_and_health_thresholds_match_wire_kinds() {
        let lifecycle = LifecycleRow {
            executor_id: "runtime".to_owned(),
            executor_generation: 1,
            revision: 1,
            actual_resource_arn: "arn:runtime".to_owned(),
            delete_at_ms: 1,
            dispatch_state: Some("dispatched".to_owned()),
            dispatch_lease_expires_at_ms: Some(2),
        };
        assert_eq!(
            lifecycle_classification(
                &lifecycle,
                &LifecyclePolicy {
                    warning_before_ms: 100,
                    critical_before_ms: 10
                },
                2
            ),
            Some(Classification {
                kind: "lifecycle_uncertain",
                severity: "critical"
            })
        );
        let health = HealthRow {
            executor_id: "runtime".to_owned(),
            generation: 1,
            status: "ready".to_owned(),
            created_at_ms: 0,
            local_state: Some("degraded".to_owned()),
            spool_used_bytes: Some(90),
            spool_limit_bytes: Some(100),
            receipt_outbox_files: Some(1),
            oldest_receipt_age_ms: Some(60),
            observed_at_ms: Some(0),
        };
        let kinds = health_classifications(
            &health,
            &HealthPolicy {
                observation_warning_ms: 10,
                observation_critical_ms: 30,
                spool_warning_percent: 70,
                spool_critical_percent: 90,
                receipt_warning_age_ms: 20,
                receipt_critical_age_ms: 60,
                revision: 1,
            },
            30,
        )
        .into_iter()
        .map(|item| item.kind)
        .collect::<Vec<_>>();
        assert_eq!(
            kinds,
            [
                "executor_observation_stale_critical",
                "executor_spool_critical",
                "executor_receipt_backlog_critical",
                "executor_degraded"
            ]
        );
    }

    #[test]
    fn retirement_residuals_override_timeout_classification() {
        let row = RetirementRow {
            retirement_plan_id: "retire_runtime".to_owned(),
            executor_generation: 1,
            state: "dispatched".to_owned(),
            dispatch_lease_expires_at_ms: Some(1),
            result_outcome: None,
            result_reported_at_ms: None,
            observation_id: Some("observation".to_owned()),
            observation_digest_hex: Some("1".repeat(64)),
            observation_observed_at_ms: Some(2),
            instance_absent: Some(1),
            remaining_disks: Some(1),
            remaining_snapshots: Some(0),
            remaining_static_ips: Some(0),
            remaining_add_ons: Some(0),
            complete_absence: Some(0),
        };
        assert_eq!(
            retirement_classification(
                &row,
                &RetirementPolicy {
                    ambiguous_dispatch_grace_ms: 10,
                    inventory_warning_ms: 20,
                    inventory_critical_ms: 30,
                    revision: 1,
                },
                100,
            ),
            Some(Classification {
                kind: "executor_retirement_resources_remaining",
                severity: "critical",
            })
        );
    }

    #[test]
    fn only_expired_recovery_requires_a_new_control_decision() {
        let mut row = RecoveryRow {
            recovery_plan_id: "retire_recovery_runtime".to_owned(),
            retirement_plan_id: "retire_runtime".to_owned(),
            executor_generation: 1,
            recovery_sequence: 2,
            recovery_action: "retry_delete".to_owned(),
            state: "expired".to_owned(),
            expires_at_ms: 10,
            dispatch_id: Some("retire_recovery_dispatch_runtime".to_owned()),
            dispatch_lease_expires_at_ms: Some(10),
        };
        assert_eq!(
            recovery_classification(&row),
            Some(Classification {
                kind: "executor_retirement_recovery_expired",
                severity: "critical",
            })
        );
        row.state = "planned".to_owned();
        assert_eq!(recovery_classification(&row), None);
    }

    #[test]
    fn alert_identity_is_fixed_length_and_binds_complete_dedupe_key() {
        let identity = alert_identity(&format!("recovery:{}", "a".repeat(512)));
        assert_eq!(identity.len(), 46);
        assert!(identity.starts_with("alert_"));
        assert_ne!(identity, alert_identity("recovery:other"));
    }

    #[test]
    fn telemetry_requires_release_and_both_current_signals() {
        let policy = TelemetryPolicy {
            release_grace_ms: 10,
            receipt_warning_ms: 20,
            receipt_critical_ms: 30,
            revision: 1,
        };
        let mut row = TelemetryRow {
            executor_id: "executor".to_owned(),
            generation: 1,
            created_at_ms: 0,
            release_reported_at_ms: None,
            telemetry_pool_id: None,
            metrics_sample_ended_at_ms: None,
            logs_sample_ended_at_ms: None,
        };
        assert_eq!(
            telemetry_classification(&row, &policy, 10),
            Some(Classification {
                kind: "executor_telemetry_release_missing",
                severity: "critical",
            })
        );
        row.release_reported_at_ms = Some(10);
        row.telemetry_pool_id = Some("pool".to_owned());
        row.metrics_sample_ended_at_ms = Some(15);
        assert_eq!(
            telemetry_classification(&row, &policy, 20),
            Some(Classification {
                kind: "executor_telemetry_receipt_missing",
                severity: "critical",
            })
        );
        row.logs_sample_ended_at_ms = Some(15);
        assert_eq!(telemetry_classification(&row, &policy, 34), None);
        assert_eq!(
            telemetry_classification(&row, &policy, 35),
            Some(Classification {
                kind: "executor_telemetry_stale_warning",
                severity: "warning",
            })
        );
        assert_eq!(
            telemetry_classification(&row, &policy, 45),
            Some(Classification {
                kind: "executor_telemetry_stale_critical",
                severity: "critical",
            })
        );
    }

    #[test]
    fn pool_alerts_expose_policy_capacity_and_failure_domain_drift() {
        let mut row = PoolHealthRow {
            executor_pool_id: "tokyo-realtime-recorders".to_owned(),
            resource_generation: 2,
            desired_count: 2,
            minimum_failure_domains: 2,
            policy_json: r#"{"source_region":"ap-northeast-1"}"#.to_owned(),
            lightsail_enabled: 1,
            serviceable_members: 0,
            serviceable_failure_domains: 0,
        };
        assert_eq!(
            pool_classifications(&row),
            [
                Classification {
                    kind: "executor_pool_lifecycle_policy_missing",
                    severity: "critical",
                },
                Classification {
                    kind: "executor_pool_capacity_deficit",
                    severity: "critical",
                },
            ]
        );
        row.policy_json = r#"{"lifecycle_class":"persistent"}"#.to_owned();
        row.serviceable_members = 2;
        row.serviceable_failure_domains = 1;
        assert_eq!(
            pool_classifications(&row),
            [Classification {
                kind: "executor_pool_failure_domain_deficit",
                severity: "critical",
            }]
        );
        row.serviceable_failure_domains = 2;
        assert!(pool_classifications(&row).is_empty());
    }

    #[test]
    fn offsite_status_maps_to_one_alert_per_kind_and_fails_closed() {
        let parse = |alerts: serde_json::Value| {
            offsite_classifications(Ok(serde_json::from_value(json!({
                "schema": "carrack-offsite-status/v1",
                "enabled": true,
                "alerts": alerts
            }))
            .unwrap()))
        };
        let kinds = |found: Vec<(Classification, Vec<String>)>| {
            found
                .into_iter()
                .map(|(classification, details)| (classification.kind, details.len()))
                .collect::<Vec<_>>()
        };
        assert!(parse(json!([])).is_empty());
        assert_eq!(
            kinds(parse(json!([
                {"kind": "offsite_backup_overdue", "detail": "a"},
                {"kind": "offsite_google_unavailable", "detail": "b"},
                {"kind": "offsite_verification_failed", "detail": "c"},
                {"kind": "offsite_backup_overdue", "detail": "d"},
                {"kind": "offsite_added_later", "detail": "e"}
            ]))),
            [
                ("offsite_backup_overdue", 2),
                ("offsite_google_unavailable", 1),
                ("offsite_verification_failed", 1),
                ("offsite_worker_stalled", 1)
            ]
        );
        assert_eq!(
            kinds(offsite_classifications(Err("status 503".to_owned()))),
            [("offsite_worker_stalled", 1)]
        );
        assert_eq!(
            kinds(offsite_classifications(Ok(OffsiteStatus {
                schema: "other".to_owned(),
                alerts: Vec::new()
            }))),
            [("offsite_worker_stalled", 1)]
        );
    }

    #[test]
    fn raw_retention_worker_alerts_detect_silent_stall_and_errors() {
        let mut row = RawRetentionWorkerRow {
            worker_id: "raw-retention".to_owned(),
            lease_expires_at_ms: 0,
            last_started_at_ms: None,
            last_completed_at_ms: None,
            last_report_json: None,
            overdue_unsettled: 0,
        };
        assert!(raw_retention_classifications(&row, 10_000_000).is_empty());

        // Never acquired a first lease while overdue unsettled work exists.
        row.overdue_unsettled = 1;
        assert_eq!(
            raw_retention_classifications(&row, 10_000_000),
            [Classification {
                kind: "raw_retention_worker_stalled_critical",
                severity: "critical",
            }]
        );
        row.overdue_unsettled = 0;

        let now = 100_000_000;
        row.last_started_at_ms = Some(now - 60_000);
        row.last_completed_at_ms = Some(now - 50_000);
        assert!(raw_retention_classifications(&row, now).is_empty());

        // Started and failing repeatedly without completing (exact >4 GiB outage shape).
        row.last_started_at_ms = Some(now - 5 * 60_000);
        row.last_completed_at_ms = Some(now - RAW_RETENTION_CRITICAL_STALE_MS - 1);
        assert_eq!(
            raw_retention_classifications(&row, now),
            [Classification {
                kind: "raw_retention_worker_stalled_critical",
                severity: "critical",
            }]
        );

        // Completed recently, but reported an error.
        row.last_started_at_ms = Some(now - 2 * 60_000);
        row.last_completed_at_ms = Some(now - 60_000);
        row.last_report_json =
            Some(r#"{"error_code":"retention_pass_failed","summary":{"failed":1}}"#.to_owned());
        assert_eq!(
            raw_retention_classifications(&row, now),
            [Classification {
                kind: "raw_retention_worker_error_warning",
                severity: "warning",
            }]
        );
    }
}
