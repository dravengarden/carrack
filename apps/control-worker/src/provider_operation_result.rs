//! Executor provider-operation result acceptance.

use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use worker::d1::{D1Database, D1PreparedStatement};
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

use crate::http::{error_response, no_store_headers};

const MAX_BODY_BYTES: usize = 16 * 1024;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LifecycleEvidence {
    actual_resource_arn: String,
    active_slot: String,
    delete_at_ms: u64,
    credential_expires_at_ms: u64,
    absolute_delete_deadline_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetentionEvidence {
    actual_resource_arn: String,
    lifecycle_class: String,
    deletion_policy: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResultInput {
    dispatch_id: String,
    operation_digest_hex: String,
    state: String,
    summary: String,
    lifecycle: Option<LifecycleEvidence>,
    retention: Option<RetentionEvidence>,
}

#[derive(Deserialize)]
struct ResultPlan {
    adapter_schema: u8,
    operation_kind: String,
    operation_json: String,
}

fn sha256_hex(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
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

fn valid_idempotency_key(value: &str) -> bool {
    (16..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn valid_result(input: &ResultInput) -> bool {
    let dispatch = input
        .dispatch_id
        .strip_prefix("epd_")
        .is_some_and(|digest| {
            digest.len() == 40
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        });
    let digest = input.operation_digest_hex.len() == 64
        && input
            .operation_digest_hex
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase());
    let summary = (1..=1024).contains(&input.summary.len())
        && input.summary.chars().all(|character| {
            let code = character as u32;
            code >= 32 || matches!(code, 9 | 10 | 13)
        });
    let state = matches!(input.state.as_str(), "succeeded" | "failed");
    let lifecycle = input.lifecycle.as_ref().is_none_or(|evidence| {
        evidence.actual_resource_arn.len() <= 256
            && evidence.active_slot.len() == 24
            && evidence
                .active_slot
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            && evidence.delete_at_ms <= MAX_D1_SAFE_INTEGER
            && evidence.credential_expires_at_ms >= evidence.delete_at_ms + 600_000
            && evidence.absolute_delete_deadline_ms >= evidence.delete_at_ms
            && evidence.absolute_delete_deadline_ms <= MAX_D1_SAFE_INTEGER
    });
    let retention = input.retention.as_ref().is_none_or(|evidence| {
        evidence.actual_resource_arn.len() <= 256
            && matches!(
                evidence.lifecycle_class.as_str(),
                "ephemeral" | "persistent"
            )
            && matches!(
                evidence.deletion_policy.as_str(),
                "approved_deadline" | "operator_approval"
            )
    });
    dispatch && digest && summary && state && lifecycle && retention
}

async fn admit(request: &mut Request) -> Result<Result<(String, String, ResultInput), Response>> {
    let key = request
        .headers()
        .get("idempotency-key")?
        .unwrap_or_default();
    if !valid_idempotency_key(&key) {
        return Ok(Err(error_response(
            "invalid_idempotency_key",
            "A valid Idempotency-Key is required",
            400,
        )?));
    }
    let body = request.text().await?;
    if body.len() > MAX_BODY_BYTES {
        return Ok(Err(error_response(
            "request_too_large",
            "Request is limited to 16 KiB",
            413,
        )?));
    }
    let input = match serde_json::from_str::<ResultInput>(&body) {
        Ok(input) => input,
        Err(error) if error.is_syntax() || error.is_eof() => {
            return Ok(Err(error_response(
                "invalid_json",
                "Request body must be valid JSON",
                400,
            )?));
        }
        Err(_) => {
            return Ok(Err(error_response(
                "invalid_dispatch_result",
                "Dispatch result is invalid",
                400,
            )?));
        }
    };
    if !valid_result(&input) {
        return Ok(Err(error_response(
            "invalid_dispatch_result",
            "Dispatch result is invalid",
            400,
        )?));
    }
    Ok(Ok((key, body, input)))
}

fn lifecycle_matches(
    input: &ResultInput,
    plan: &ResultPlan,
    now_ms: u64,
) -> Result<Result<(), Response>> {
    let provisions = input.state == "succeeded"
        && matches!(
            plan.operation_kind.as_str(),
            "provision" | "adopt" | "replace"
        );
    if (provisions && plan.adapter_schema >= 2 && input.retention.is_none())
        || (!provisions && input.retention.is_some())
    {
        return Ok(Err(error_response(
            "invalid_retention_evidence",
            "Successful provisioning requires exact retention evidence",
            400,
        )?));
    }
    let operation: Value = serde_json::from_str(&plan.operation_json)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let lifecycle_class = operation["lifecycle_class"].as_str().unwrap_or("ephemeral");
    let requires_lifecycle = provisions && lifecycle_class == "ephemeral";
    if requires_lifecycle != input.lifecycle.is_some() {
        return Ok(Err(error_response(
            "invalid_lifecycle_evidence",
            "Successful provisioning requires exact lifecycle evidence",
            400,
        )?));
    }
    let prefix = format!(
        "arn:aws:lightsail:{}:{}:Instance/",
        operation["region"].as_str().unwrap_or_default(),
        operation["account_id"].as_str().unwrap_or_default()
    );
    let exact_adopted_arn = operation
        .pointer("/adoption_observation/actual_resource_arn")
        .and_then(Value::as_str);
    let retention = input.retention.as_ref();
    let expected_policy = if lifecycle_class == "persistent" {
        "operator_approval"
    } else {
        "approved_deadline"
    };
    if retention.is_some_and(|item| {
        item.lifecycle_class != lifecycle_class
            || item.deletion_policy != expected_policy
            || !item.actual_resource_arn.starts_with(&prefix)
            || exact_adopted_arn
                .is_some_and(|expected| item.actual_resource_arn.as_str() != expected)
    }) {
        return Ok(Err(error_response(
            "retention_evidence_mismatch",
            "Retention evidence does not match the approved operation",
            409,
        )?));
    }
    let Some(evidence) = input.lifecycle.as_ref() else {
        return Ok(Ok(()));
    };
    if operation["absolute_delete_deadline_ms"].as_u64()
        != Some(evidence.absolute_delete_deadline_ms)
        || evidence.delete_at_ms <= now_ms
        || !evidence.actual_resource_arn.starts_with(&prefix)
        || exact_adopted_arn
            .is_some_and(|expected| evidence.actual_resource_arn.as_str() != expected)
    {
        return Ok(Err(error_response(
            "lifecycle_evidence_mismatch",
            "Lifecycle evidence does not match the approved operation",
            409,
        )?));
    }
    Ok(Ok(()))
}

struct ResultWrite<'a> {
    plan_id: &'a str,
    key: &'a str,
    request_hash: &'a str,
    input: &'a ResultInput,
    now_ms: u64,
}

fn completion_statements(
    database: &D1Database,
    write: &ResultWrite<'_>,
) -> Result<Vec<D1PreparedStatement>> {
    let evidence = write.input.lifecycle.as_ref();
    let optional_text = |value: Option<&str>| value.map_or(JsValue::NULL, JsValue::from_str);
    let optional_u64 = |value: Option<u64>| value.map_or_else(|| Ok(JsValue::NULL), value_u64);
    Ok(vec![
        dispatch_statement(database, write)?,
        plan_statement(database, write)?,
        lifecycle_statement(
            database,
            write,
            optional_text(evidence.map(|item| item.actual_resource_arn.as_str())),
            optional_text(evidence.map(|item| item.active_slot.as_str())),
            optional_u64(evidence.map(|item| item.delete_at_ms))?,
            optional_u64(evidence.map(|item| item.credential_expires_at_ms))?,
            optional_u64(evidence.map(|item| item.absolute_delete_deadline_ms))?,
        )?,
        retention_statement(database, write)?,
        resource_statement(database, write)?,
        membership_statement(database, write)?,
        failed_resource_statement(database, write.plan_id, write.now_ms)?,
        failed_membership_statement(database, write.plan_id, write.now_ms)?,
    ])
}

fn retention_statement(
    database: &D1Database,
    write: &ResultWrite<'_>,
) -> Result<D1PreparedStatement> {
    let evidence = write.input.retention.as_ref();
    database
        .prepare(
            "INSERT INTO executor_provider_retention_policies
                (executor_id, executor_generation, provider_id,
                 provider_resource_identity, actual_resource_arn,
                 lifecycle_class, deletion_policy, approved_at_ms, updated_at_ms)
             SELECT json_extract(p.operation_json, '$.executor_id'),
                    json_extract(p.operation_json, '$.executor_generation'),
                    p.provider_id,
                    json_extract(p.operation_json, '$.provider_resource_identity'),
                    ?1, ?2, ?3, ?4, ?4
               FROM executor_provider_operation_plans p
               JOIN executor_provider_operation_dispatches d
                 ON d.provider_operation_plan_id = p.provider_operation_plan_id
              WHERE p.provider_operation_plan_id = ?5
                AND p.operation_kind IN ('provision', 'adopt', 'replace')
                AND d.dispatch_id = ?6 AND d.state = 'succeeded'
                AND ?1 IS NOT NULL",
        )
        .bind(&[
            evidence.map_or(JsValue::NULL, |item| {
                JsValue::from_str(&item.actual_resource_arn)
            }),
            evidence.map_or(JsValue::NULL, |item| {
                JsValue::from_str(&item.lifecycle_class)
            }),
            evidence.map_or(JsValue::NULL, |item| {
                JsValue::from_str(&item.deletion_policy)
            }),
            value_u64(write.now_ms)?,
            JsValue::from_str(write.plan_id),
            JsValue::from_str(&write.input.dispatch_id),
        ])
}

fn dispatch_statement(
    database: &D1Database,
    write: &ResultWrite<'_>,
) -> Result<D1PreparedStatement> {
    database
        .prepare(
            "UPDATE executor_provider_operation_dispatches
                SET state = ?1, result_summary = ?2, result_idempotency_key = ?3,
                    result_request_sha256_hex = ?4, completed_at_ms = ?5
              WHERE dispatch_id = ?6 AND provider_operation_plan_id = ?7
                AND operation_digest_hex = ?8 AND state = 'dispatched'
                AND (
                    ?1 = 'failed' OR EXISTS (
                        SELECT 1 FROM executor_provider_operation_plans p
                        LEFT JOIN executors e
                          ON e.executor_id =
                             json_extract(p.operation_json, '$.executor_id')
                         AND e.generation =
                             json_extract(p.operation_json, '$.executor_generation')
                       WHERE p.provider_operation_plan_id = ?7
                         AND (p.operation_kind = 'drain' OR e.status = 'ready')
                    )
                )",
        )
        .bind(&[
            JsValue::from_str(&write.input.state),
            JsValue::from_str(&write.input.summary),
            JsValue::from_str(write.key),
            JsValue::from_str(write.request_hash),
            value_u64(write.now_ms)?,
            JsValue::from_str(&write.input.dispatch_id),
            JsValue::from_str(write.plan_id),
            JsValue::from_str(&write.input.operation_digest_hex),
        ])
}

fn plan_statement(database: &D1Database, write: &ResultWrite<'_>) -> Result<D1PreparedStatement> {
    database
        .prepare(
            "UPDATE executor_provider_operation_plans SET state = ?1
              WHERE provider_operation_plan_id = ?2 AND state = 'dispatched'
                AND EXISTS (
                    SELECT 1 FROM executor_provider_operation_dispatches d
                     WHERE d.dispatch_id = ?3 AND d.state = ?1
                )",
        )
        .bind(&[
            JsValue::from_str(&write.input.state),
            JsValue::from_str(write.plan_id),
            JsValue::from_str(&write.input.dispatch_id),
        ])
}

fn lifecycle_statement(
    database: &D1Database,
    write: &ResultWrite<'_>,
    arn: JsValue,
    slot: JsValue,
    delete_at: JsValue,
    credential_expiry: JsValue,
    absolute_deadline: JsValue,
) -> Result<D1PreparedStatement> {
    database
        .prepare(
            "INSERT INTO executor_provider_lifecycles
                (executor_id, executor_generation, provider_id,
                 provider_resource_identity, actual_resource_arn, active_slot,
                 delete_at_ms, credential_expires_at_ms,
                 absolute_delete_deadline_ms, revision, updated_at_ms)
             SELECT json_extract(p.operation_json, '$.executor_id'),
                    json_extract(p.operation_json, '$.executor_generation'),
                    p.provider_id,
                    json_extract(p.operation_json, '$.provider_resource_identity'),
                    ?1, ?2, ?3, ?4, ?5, 1, ?6
               FROM executor_provider_operation_plans p
               JOIN executor_provider_operation_dispatches d
                 ON d.provider_operation_plan_id = p.provider_operation_plan_id
              WHERE p.provider_operation_plan_id = ?7
                AND p.operation_kind IN ('provision', 'adopt', 'replace')
                AND d.dispatch_id = ?8 AND d.state = 'succeeded'
                AND ?1 IS NOT NULL",
        )
        .bind(&[
            arn,
            slot,
            delete_at,
            credential_expiry,
            absolute_deadline,
            value_u64(write.now_ms)?,
            JsValue::from_str(write.plan_id),
            JsValue::from_str(&write.input.dispatch_id),
        ])
}

fn resource_statement(
    database: &D1Database,
    write: &ResultWrite<'_>,
) -> Result<D1PreparedStatement> {
    database
        .prepare(
            "UPDATE executor_provider_resources
                SET state = 'active',
                    first_observed_at_ms = COALESCE(first_observed_at_ms, ?1),
                    last_observed_at_ms = ?1
              WHERE executor_id = (
                    SELECT json_extract(operation_json, '$.executor_id')
                      FROM executor_provider_operation_plans
                     WHERE provider_operation_plan_id = ?2
                       AND operation_kind IN ('provision', 'adopt', 'replace')
                )
                AND executor_generation = (
                    SELECT json_extract(operation_json, '$.executor_generation')
                      FROM executor_provider_operation_plans
                     WHERE provider_operation_plan_id = ?2
                )
                AND state = 'provisioning'
                AND EXISTS (
                    SELECT 1 FROM executor_provider_operation_dispatches
                     WHERE dispatch_id = ?3 AND state = 'succeeded'
                )",
        )
        .bind(&[
            value_u64(write.now_ms)?,
            JsValue::from_str(write.plan_id),
            JsValue::from_str(&write.input.dispatch_id),
        ])
}

fn membership_statement(
    database: &D1Database,
    write: &ResultWrite<'_>,
) -> Result<D1PreparedStatement> {
    database
        .prepare(
            "UPDATE executor_pool_memberships SET state = 'active'
              WHERE executor_id = (
                    SELECT json_extract(operation_json, '$.executor_id')
                      FROM executor_provider_operation_plans
                     WHERE provider_operation_plan_id = ?1
                       AND operation_kind IN ('provision', 'adopt', 'replace')
                )
                AND executor_generation = (
                    SELECT json_extract(operation_json, '$.executor_generation')
                      FROM executor_provider_operation_plans
                     WHERE provider_operation_plan_id = ?1
                )
                AND state = 'planned'
                AND EXISTS (
                    SELECT 1 FROM executor_provider_operation_dispatches
                     WHERE dispatch_id = ?2 AND state = 'succeeded'
                )",
        )
        .bind(&[
            JsValue::from_str(write.plan_id),
            JsValue::from_str(&write.input.dispatch_id),
        ])
}

fn failed_resource_statement(
    database: &D1Database,
    plan_id: &str,
    now_ms: u64,
) -> Result<D1PreparedStatement> {
    database
        .prepare(
            "UPDATE executor_provider_resources
                SET state = 'planned', last_observed_at_ms = ?1
              WHERE executor_id = (
                    SELECT json_extract(operation_json, '$.executor_id')
                      FROM executor_provider_operation_plans
                     WHERE provider_operation_plan_id = ?2
                       AND operation_kind IN ('provision', 'adopt', 'replace')
                )
                AND executor_generation = (
                    SELECT json_extract(operation_json, '$.executor_generation')
                      FROM executor_provider_operation_plans
                     WHERE provider_operation_plan_id = ?2
                )
                AND state = 'provisioning'
                AND EXISTS (
                    SELECT 1 FROM executor_provider_operation_dispatches
                     WHERE provider_operation_plan_id = ?2 AND state = 'failed'
                )",
        )
        .bind(&[value_u64(now_ms)?, JsValue::from_str(plan_id)])
}

fn failed_membership_statement(
    database: &D1Database,
    plan_id: &str,
    now_ms: u64,
) -> Result<D1PreparedStatement> {
    database
        .prepare(
            "UPDATE executor_pool_memberships
                SET state = 'removed', removed_at_ms = ?1
              WHERE executor_id = (
                    SELECT json_extract(operation_json, '$.executor_id')
                      FROM executor_provider_operation_plans
                     WHERE provider_operation_plan_id = ?2
                       AND operation_kind IN ('provision', 'adopt', 'replace')
                )
                AND executor_generation = (
                    SELECT json_extract(operation_json, '$.executor_generation')
                      FROM executor_provider_operation_plans
                     WHERE provider_operation_plan_id = ?2
                )
                AND state = 'planned'
                AND EXISTS (
                    SELECT 1 FROM executor_provider_operation_dispatches
                     WHERE provider_operation_plan_id = ?2 AND state = 'failed'
                )",
        )
        .bind(&[value_u64(now_ms)?, JsValue::from_str(plan_id)])
}

async fn repair_failed_reservations(
    database: &D1Database,
    plan_id: &str,
    now_ms: u64,
) -> Result<()> {
    database
        .batch(vec![
            failed_resource_statement(database, plan_id, now_ms)?,
            failed_membership_statement(database, plan_id, now_ms)?,
        ])
        .await?;
    Ok(())
}

async fn replay(
    database: &D1Database,
    key: &str,
    request_hash: &str,
    plan_id: &str,
    now_ms: u64,
) -> Result<Option<Response>> {
    let row = database
        .prepare(
            "SELECT dispatch_id, state, completed_at_ms,
                    result_request_sha256_hex
               FROM executor_provider_operation_dispatches
              WHERE result_idempotency_key = ?1",
        )
        .bind(&[JsValue::from_str(key)])?
        .first::<Value>(None)
        .await?;
    let Some(mut row) = row else {
        return Ok(None);
    };
    if row["result_request_sha256_hex"] != request_hash {
        return error_response(
            "idempotency_conflict",
            "Idempotency-Key identifies another request",
            409,
        )
        .map(Some);
    }
    if row["state"] == "failed" {
        repair_failed_reservations(database, plan_id, now_ms).await?;
    }
    row.as_object_mut()
        .expect("D1 row is an object")
        .remove("result_request_sha256_hex");
    row["provider_operation_plan_id"] = Value::String(plan_id.to_owned());
    Ok(Some(
        Response::from_json(&row)?.with_headers(no_store_headers()?),
    ))
}

/// Accept one provider-operation result under the frozen dispatch contract.
///
/// # Errors
///
/// Returns a Workers runtime error for request, D1, JSON, or response failures.
pub async fn report(
    request: &mut Request,
    database: &D1Database,
    plan_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let (key, body, input) = match admit(request).await? {
        Ok(admission) => admission,
        Err(response) => return Ok(response),
    };
    let request_hash = sha256_hex(&body);
    if let Some(response) = replay(database, &key, &request_hash, plan_id, now_ms).await? {
        return Ok(response);
    }
    let plan = database
        .prepare(
            "SELECT adapter_schema, operation_kind, operation_json
               FROM executor_provider_operation_plans
              WHERE provider_operation_plan_id = ?1",
        )
        .bind(&[JsValue::from_str(plan_id)])?
        .first::<ResultPlan>(None)
        .await?;
    let Some(plan) = plan else {
        return error_response(
            "provider_operation_not_found",
            "No such provider operation",
            404,
        );
    };
    if let Err(response) = lifecycle_matches(&input, &plan, now_ms)? {
        return Ok(response);
    }
    let write = ResultWrite {
        plan_id,
        key: &key,
        request_hash: &request_hash,
        input: &input,
        now_ms,
    };
    let result = database
        .batch(completion_statements(database, &write)?)
        .await;
    if result.is_err() {
        if let Some(response) = replay(database, &key, &request_hash, plan_id, now_ms).await? {
            return Ok(response);
        }
        return error_response(
            "dispatch_result_conflict",
            "Dispatch result was not accepted",
            409,
        );
    }
    replay(database, &key, &request_hash, plan_id, now_ms)
        .await?
        .ok_or_else(|| worker::Error::RustError("result batch produced no row".to_owned()))
}
