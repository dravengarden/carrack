//! Read-only executor lifecycle and renewal-plan projections.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

use crate::http::{error_response, no_store_headers};

const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Deserialize, Serialize)]
struct LifecycleRow {
    executor_id: String,
    executor_generation: u64,
    provider_id: String,
    provider_resource_identity: String,
    actual_resource_arn: String,
    active_slot: String,
    delete_at_ms: u64,
    credential_expires_at_ms: u64,
    absolute_delete_deadline_ms: u64,
    revision: u64,
    updated_at_ms: u64,
    open_renewal_plan_id: Option<String>,
    open_renewal_state: Option<String>,
    open_dispatch_id: Option<String>,
    dispatch_lease_expires_at_ms: Option<u64>,
    lifecycle_state: String,
}

#[derive(Deserialize)]
struct RenewalRow {
    lifecycle_renewal_plan_id: String,
    operation_json: String,
    operation_digest_hex: String,
    estimated_maximum_cost_microusd: u64,
    state: String,
    expires_at_ms: u64,
    approval_ref: Option<String>,
    approved_maximum_cost_microusd: Option<u64>,
    dispatch_id: Option<String>,
    claimed_by: Option<String>,
    lease_expires_at_ms: Option<u64>,
    dispatch_state: Option<String>,
    result_summary: Option<String>,
    new_slot: Option<String>,
    credential_expires_at_ms: Option<u64>,
    completed_at_ms: Option<u64>,
}

#[derive(Serialize)]
struct RenewalResponse {
    lifecycle_renewal_plan_id: String,
    operation: Value,
    operation_digest_hex: String,
    estimated_maximum_cost_microusd: u64,
    state: String,
    expires_at_ms: u64,
    approval_ref: Option<String>,
    approved_maximum_cost_microusd: Option<u64>,
    dispatch_id: Option<String>,
    claimed_by: Option<String>,
    lease_expires_at_ms: Option<u64>,
    dispatch_state: Option<String>,
    result_summary: Option<String>,
    new_slot: Option<String>,
    credential_expires_at_ms: Option<u64>,
    completed_at_ms: Option<u64>,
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

fn parse_list_query(request: &Request) -> Result<Option<(Option<u64>, u16)>> {
    let url = request.url()?;
    let parameter = |name: &str| {
        url.query_pairs()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
    };
    let due_before = match parameter("due_before_ms") {
        Some(value)
            if !value.is_empty()
                && value.len() <= 16
                && value.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            let Ok(value) = value.parse::<u64>() else {
                return Ok(None);
            };
            if value > MAX_D1_SAFE_INTEGER {
                return Ok(None);
            }
            Some(value)
        }
        Some(_) => return Ok(None),
        None => None,
    };
    let limit = parameter("limit").unwrap_or_else(|| "50".to_owned());
    let Ok(limit) = limit.parse::<u16>() else {
        return Ok(None);
    };
    Ok((1..=200).contains(&limit).then_some((due_before, limit)))
}

/// List bounded lifecycle authority and open-renewal evidence.
///
/// # Errors
///
/// Returns a Workers runtime error for URL, D1, or response failures.
pub async fn list(request: &Request, database: &D1Database, now_ms: u64) -> Result<Response> {
    let Some((due_before, limit)) = parse_list_query(request)? else {
        return error_response("invalid_lifecycle_query", "Lifecycle query is invalid", 400);
    };
    let due_before = due_before.map_or(JsValue::NULL, |value| {
        value_u64(value).expect("validated D1-safe integer")
    });
    let lifecycles = database
        .prepare(
            "SELECT l.executor_id, l.executor_generation, l.provider_id,
                    l.provider_resource_identity, l.actual_resource_arn,
                    l.active_slot, l.delete_at_ms, l.credential_expires_at_ms,
                    l.absolute_delete_deadline_ms, l.revision, l.updated_at_ms,
                    p.lifecycle_renewal_plan_id AS open_renewal_plan_id,
                    p.state AS open_renewal_state,
                    d.dispatch_id AS open_dispatch_id,
                    d.lease_expires_at_ms AS dispatch_lease_expires_at_ms,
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
              WHERE (?2 IS NULL OR l.delete_at_ms <= ?2)
              ORDER BY l.delete_at_ms, l.executor_id
              LIMIT ?3",
        )
        .bind(&[
            value_u64(now_ms)?,
            due_before,
            JsValue::from_f64(f64::from(limit)),
        ])?
        .all()
        .await?
        .results::<LifecycleRow>()?;
    Ok(Response::from_json(&json!({
        "checked_at_ms": now_ms,
        "lifecycles": lifecycles
    }))?
    .with_headers(no_store_headers()?))
}

/// Read one immutable renewal plan plus approval and dispatch evidence.
///
/// # Errors
///
/// Returns a Workers runtime error for D1, stored JSON, or response failures.
pub async fn get(database: &D1Database, plan_id: &str) -> Result<Response> {
    let row = database
        .prepare(
            "SELECT p.lifecycle_renewal_plan_id, p.operation_json,
                    p.operation_digest_hex, p.estimated_maximum_cost_microusd,
                    p.state, p.expires_at_ms, a.approval_ref,
                    a.maximum_cost_microusd AS approved_maximum_cost_microusd,
                    d.dispatch_id, d.claimed_by, d.lease_expires_at_ms,
                    d.state AS dispatch_state, d.result_summary, d.new_slot,
                    d.credential_expires_at_ms, d.completed_at_ms
               FROM executor_lifecycle_renewal_plans p
               LEFT JOIN executor_lifecycle_renewal_approvals a
                 ON a.lifecycle_renewal_plan_id = p.lifecycle_renewal_plan_id
               LEFT JOIN executor_lifecycle_renewal_dispatches d
                 ON d.lifecycle_renewal_plan_id = p.lifecycle_renewal_plan_id
              WHERE p.lifecycle_renewal_plan_id = ?1",
        )
        .bind(&[JsValue::from_str(plan_id)])?
        .first::<RenewalRow>(None)
        .await?;
    let Some(row) = row else {
        return error_response("lifecycle_renewal_not_found", "No such plan", 404);
    };
    let operation = serde_json::from_str(&row.operation_json)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(Response::from_json(&json!({
        "lifecycle_renewal_plan": RenewalResponse {
            lifecycle_renewal_plan_id: row.lifecycle_renewal_plan_id,
            operation,
            operation_digest_hex: row.operation_digest_hex,
            estimated_maximum_cost_microusd: row.estimated_maximum_cost_microusd,
            state: row.state,
            expires_at_ms: row.expires_at_ms,
            approval_ref: row.approval_ref,
            approved_maximum_cost_microusd: row.approved_maximum_cost_microusd,
            dispatch_id: row.dispatch_id,
            claimed_by: row.claimed_by,
            lease_expires_at_ms: row.lease_expires_at_ms,
            dispatch_state: row.dispatch_state,
            result_summary: row.result_summary,
            new_slot: row.new_slot,
            credential_expires_at_ms: row.credential_expires_at_ms,
            completed_at_ms: row.completed_at_ms,
        }
    }))?
    .with_headers(no_store_headers()?))
}

#[cfg(test)]
mod tests {
    #[test]
    fn plan_identifier_is_enforced_by_http_router() {
        assert_eq!(
            crate::http::parse_lifecycle_renewal_path(
                "/api/v1/executor-lifecycle-renewals/elr_0123456789abcdef0123456789abcdef01234567"
            ),
            Some("elr_0123456789abcdef0123456789abcdef01234567")
        );
    }
}
