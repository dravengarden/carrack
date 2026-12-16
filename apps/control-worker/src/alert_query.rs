//! Read-only alert and monitor-policy projections.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use worker::d1::D1Database;
use worker::{Request, Response, Result};

use crate::http::{error_response, no_store_headers};

#[derive(Deserialize)]
struct AlertRow {
    alert_id: String,
    alert_kind: String,
    severity: String,
    resource_kind: String,
    resource_id: String,
    resource_generation: Option<u64>,
    resource_revision: Option<u64>,
    state: String,
    detail_json: String,
    first_observed_at_ms: u64,
    last_observed_at_ms: u64,
    acknowledged_at_ms: Option<u64>,
    acknowledged_by: Option<String>,
    acknowledgement_reason: Option<String>,
    resolved_at_ms: Option<u64>,
}

#[derive(Serialize)]
struct ControlAlert {
    alert_id: String,
    alert_kind: String,
    severity: String,
    resource_kind: String,
    resource_id: String,
    resource_generation: Option<u64>,
    resource_revision: Option<u64>,
    state: String,
    detail: Value,
    first_observed_at_ms: u64,
    last_observed_at_ms: u64,
    acknowledged_at_ms: Option<u64>,
    acknowledged_by: Option<String>,
    acknowledgement_reason: Option<String>,
    resolved_at_ms: Option<u64>,
}

impl TryFrom<AlertRow> for ControlAlert {
    type Error = worker::Error;

    fn try_from(row: AlertRow) -> Result<Self> {
        let detail = serde_json::from_str(&row.detail_json)
            .map_err(|error| worker::Error::RustError(error.to_string()))?;
        Ok(Self {
            alert_id: row.alert_id,
            alert_kind: row.alert_kind,
            severity: row.severity,
            resource_kind: row.resource_kind,
            resource_id: row.resource_id,
            resource_generation: row.resource_generation,
            resource_revision: row.resource_revision,
            state: row.state,
            detail,
            first_observed_at_ms: row.first_observed_at_ms,
            last_observed_at_ms: row.last_observed_at_ms,
            acknowledged_at_ms: row.acknowledged_at_ms,
            acknowledged_by: row.acknowledged_by,
            acknowledgement_reason: row.acknowledgement_reason,
            resolved_at_ms: row.resolved_at_ms,
        })
    }
}

#[derive(Deserialize, Serialize)]
struct AlertActivityRow {
    audit_event_id: String,
    actor: String,
    action: String,
    resource_kind: String,
    resource_id: String,
    audit_reason: Option<String>,
    created_at_ms: u64,
}

#[derive(Deserialize, Serialize)]
struct LifecycleMonitorPolicy {
    policy_id: String,
    warning_before_ms: u64,
    critical_before_ms: u64,
    revision: u64,
    updated_at_ms: u64,
}

#[derive(Deserialize, Serialize)]
struct ExecutorHealthMonitorPolicy {
    policy_id: String,
    observation_warning_ms: u64,
    observation_critical_ms: u64,
    spool_warning_percent: u64,
    spool_critical_percent: u64,
    receipt_warning_age_ms: u64,
    receipt_critical_age_ms: u64,
    revision: u64,
    updated_at_ms: u64,
}

fn query_parameter(request: &Request, name: &str) -> Result<Option<String>> {
    Ok(request
        .url()?
        .query_pairs()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned()))
}

fn alert_query(request: &Request) -> Result<Option<(String, u16)>> {
    let state = query_parameter(request, "state")?.unwrap_or_else(|| "open".to_owned());
    let limit = query_parameter(request, "limit")?.unwrap_or_else(|| "50".to_owned());
    let Ok(limit) = limit.parse::<u16>() else {
        return Ok(None);
    };
    Ok((matches!(
        state.as_str(),
        "open" | "acknowledged" | "resolved" | "active" | "all"
    ) && (1..=200).contains(&limit))
    .then_some((state, limit)))
}

fn activity_limit(request: &Request) -> Result<Option<u8>> {
    let limit = query_parameter(request, "limit")?.unwrap_or_else(|| "30".to_owned());
    Ok(limit
        .parse::<u8>()
        .ok()
        .filter(|limit| (1..=100).contains(limit)))
}

/// List bounded alerts in severity and observation order.
///
/// # Errors
///
/// Returns a Workers runtime error for URL, D1, JSON, or response failures.
pub async fn list(request: &Request, database: &D1Database) -> Result<Response> {
    let Some((state, limit)) = alert_query(request)? else {
        return error_response("invalid_alert_query", "Alert query is invalid", 400);
    };
    let rows = database
        .prepare(
            "SELECT alert_id, alert_kind, severity, resource_kind, resource_id,
                    resource_generation, resource_revision, state, detail_json,
                    first_observed_at_ms, last_observed_at_ms,
                    acknowledged_at_ms, acknowledged_by, acknowledgement_reason,
                    resolved_at_ms
               FROM control_alerts
              WHERE (?1 = 'all'
                     OR (?1 = 'active' AND state IN ('open', 'acknowledged'))
                     OR state = ?1)
              ORDER BY CASE severity WHEN 'critical' THEN 0 ELSE 1 END,
                       last_observed_at_ms DESC
              LIMIT ?2",
        )
        .bind(&[
            worker::wasm_bindgen::JsValue::from_str(&state),
            worker::wasm_bindgen::JsValue::from_f64(f64::from(limit)),
        ])?
        .all()
        .await?
        .results::<AlertRow>()?;
    let alerts = rows
        .into_iter()
        .map(ControlAlert::try_from)
        .collect::<Result<Vec<_>>>()?;
    Ok(Response::from_json(&json!({ "alerts": alerts }))?.with_headers(no_store_headers()?))
}

/// Read one exact alert without exposing its stored JSON representation.
pub async fn get(database: &D1Database, alert_id: &str) -> Result<Response> {
    let row = database
        .prepare(
            "SELECT alert_id, alert_kind, severity, resource_kind, resource_id,
                    resource_generation, resource_revision, state, detail_json,
                    first_observed_at_ms, last_observed_at_ms,
                    acknowledged_at_ms, acknowledged_by, acknowledgement_reason,
                    resolved_at_ms
               FROM control_alerts
              WHERE alert_id = ?1",
        )
        .bind(&[worker::wasm_bindgen::JsValue::from_str(alert_id)])?
        .first::<AlertRow>(None)
        .await?;
    let Some(row) = row else {
        return error_response("alert_not_found", "No such alert", 404);
    };
    let alert = ControlAlert::try_from(row)?;
    Ok(Response::from_json(&json!({ "alert": alert }))?.with_headers(no_store_headers()?))
}

/// List the bounded audit projection relevant to alert operation.
///
/// # Errors
///
/// Returns a Workers runtime error for URL, D1, or response failures.
pub async fn activity(request: &Request, database: &D1Database) -> Result<Response> {
    let Some(limit) = activity_limit(request)? else {
        return error_response(
            "invalid_alert_activity_query",
            "Activity query is invalid",
            400,
        );
    };
    let events = database
        .prepare(
            "SELECT audit_event_id, actor, action, resource_kind, resource_id,
                    json_extract(detail_json, '$.audit_reason') AS audit_reason,
                    created_at_ms
               FROM audit_events
              WHERE action IN (
                    'acknowledge_alert',
                    'update_monitor_policy',
                    'update_executor_health_monitor_policy'
              )
              ORDER BY created_at_ms DESC, audit_event_id DESC
              LIMIT ?1",
        )
        .bind(&[worker::wasm_bindgen::JsValue::from_f64(f64::from(limit))])?
        .all()
        .await?
        .results::<AlertActivityRow>()?;
    Ok(Response::from_json(&json!({ "audit_events": events }))?.with_headers(no_store_headers()?))
}

/// Read the lifecycle monitor policy.
///
/// # Errors
///
/// Returns a Workers runtime error for D1 or response failures.
pub async fn lifecycle_policy(database: &D1Database) -> Result<Response> {
    let policy = database
        .prepare(
            "SELECT policy_id, warning_before_ms, critical_before_ms,
                    revision, updated_at_ms
               FROM lifecycle_monitor_policy WHERE policy_id = 'default'",
        )
        .first::<LifecycleMonitorPolicy>(None)
        .await?;
    let Some(policy) = policy else {
        return error_response("lifecycle_monitor_policy_missing", "Policy is missing", 500);
    };
    Ok(
        Response::from_json(&json!({ "lifecycle_monitor_policy": policy }))?
            .with_headers(no_store_headers()?),
    )
}

/// Read the executor-health monitor policy.
///
/// # Errors
///
/// Returns a Workers runtime error for D1 or response failures.
pub async fn health_policy(database: &D1Database) -> Result<Response> {
    let policy = database
        .prepare(
            "SELECT policy_id, observation_warning_ms, observation_critical_ms,
                    spool_warning_percent, spool_critical_percent,
                    receipt_warning_age_ms, receipt_critical_age_ms,
                    revision, updated_at_ms
               FROM executor_health_monitor_policy WHERE policy_id = 'default'",
        )
        .first::<ExecutorHealthMonitorPolicy>(None)
        .await?;
    let Some(policy) = policy else {
        return error_response(
            "executor_health_monitor_policy_missing",
            "Policy is missing",
            500,
        );
    };
    Ok(
        Response::from_json(&json!({ "executor_health_monitor_policy": policy }))?
            .with_headers(no_store_headers()?),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alert_row_decodes_detail_without_exposing_storage_json() {
        let alert = ControlAlert::try_from(AlertRow {
            alert_id: "alert_runtime".to_owned(),
            alert_kind: "executor_degraded".to_owned(),
            severity: "critical".to_owned(),
            resource_kind: "executor_health".to_owned(),
            resource_id: "runtime-executor".to_owned(),
            resource_generation: Some(1),
            resource_revision: Some(1),
            state: "open".to_owned(),
            detail_json: r#"{"local_state":"degraded"}"#.to_owned(),
            first_observed_at_ms: 1,
            last_observed_at_ms: 2,
            acknowledged_at_ms: None,
            acknowledged_by: None,
            acknowledgement_reason: None,
            resolved_at_ms: None,
        })
        .expect("valid detail");
        assert_eq!(alert.detail["local_state"], "degraded");
    }
}
