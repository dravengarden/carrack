//! Versioned executor-pool desired-state plans and atomic application.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

use crate::http::{error_response, no_store_headers};

const MAX_BODY_BYTES: usize = 32 * 1024;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ProviderChoice {
    provider_id: String,
    preference: i64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PlanInput {
    executor_pool_id: String,
    name: String,
    role: String,
    desired_count: u64,
    minimum_failure_domains: u64,
    policy_schema: u64,
    policy: Map<String, Value>,
    eligible_providers: Vec<ProviderChoice>,
    expected_generation: u64,
    ttl_seconds: u64,
    audit_reason: String,
}

#[derive(Deserialize)]
struct GenerationRow {
    resource_generation: u64,
}

#[derive(Deserialize)]
struct ProviderRow {
    provider_id: String,
}

#[derive(Deserialize)]
struct PlanRow {
    plan_id: String,
    executor_pool_id: String,
    expected_generation: u64,
    name: String,
    role: String,
    desired_count: u64,
    minimum_failure_domains: u64,
    policy_schema: u64,
    policy_json: String,
    policy_digest_hex: String,
    eligible_providers_json: String,
    plan_digest_hex: String,
    state: String,
    idempotency_key: String,
    request_sha256_hex: String,
    audit_reason: String,
    created_by: String,
    created_at_ms: u64,
    expires_at_ms: u64,
    applied_at_ms: Option<u64>,
    apply_idempotency_key: Option<String>,
}

struct NewPlan<'a> {
    plan_id: &'a str,
    input: &'a PlanInput,
    policy_json: &'a str,
    policy_digest: &'a str,
    providers_json: &'a str,
    plan_digest: &'a str,
    idempotency_key: &'a str,
    request_hash: &'a str,
    now_ms: u64,
    expires_at_ms: u64,
}

fn sha256_hex(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
}

fn canonical(value: &Value) -> String {
    match value {
        Value::Array(values) => format!(
            "[{}]",
            values.iter().map(canonical).collect::<Vec<_>>().join(",")
        ),
        Value::Object(values) => {
            let mut entries = values.iter().collect::<Vec<_>>();
            entries.sort_by_key(|(key, _)| *key);
            format!(
                "{{{}}}",
                entries
                    .into_iter()
                    .map(|(key, value)| format!(
                        "{}:{}",
                        serde_json::to_string(key).expect("object key serializes"),
                        canonical(value)
                    ))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
        _ => serde_json::to_string(value).expect("JSON value serializes"),
    }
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

fn value_i64(value: i64) -> Result<JsValue> {
    if value.unsigned_abs() > MAX_D1_SAFE_INTEGER {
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

fn valid_identifier(value: &str) -> bool {
    (2..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn valid_idempotency_key(value: &str) -> bool {
    (16..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn valid_input(input: &PlanInput) -> bool {
    let lightsail_lifecycle_is_explicit = !input
        .eligible_providers
        .iter()
        .any(|choice| choice.provider_id == "aws-lightsail")
        || matches!(
            input.policy.get("lifecycle_class").and_then(Value::as_str),
            Some("ephemeral" | "persistent")
        );
    if !valid_identifier(&input.executor_pool_id)
        || !valid_identifier(&input.name)
        || !valid_identifier(&input.role)
        || input.desired_count > MAX_D1_SAFE_INTEGER
        || input.minimum_failure_domains > MAX_D1_SAFE_INTEGER
        || input.policy_schema == 0
        || input.policy_schema > MAX_D1_SAFE_INTEGER
        || input.expected_generation > MAX_D1_SAFE_INTEGER
        || !(60..=3_600).contains(&input.ttl_seconds)
        || !(8..=512).contains(&input.audit_reason.chars().count())
        || input.eligible_providers.is_empty()
        || !lightsail_lifecycle_is_explicit
    {
        return false;
    }
    if (input.desired_count == 0 && input.minimum_failure_domains != 0)
        || (input.desired_count > 0
            && (input.minimum_failure_domains == 0
                || input.minimum_failure_domains > input.desired_count))
    {
        return false;
    }
    let mut seen = BTreeSet::new();
    input.eligible_providers.iter().all(|choice| {
        valid_identifier(&choice.provider_id)
            && choice.preference.unsigned_abs() <= MAX_D1_SAFE_INTEGER
            && seen.insert(choice.provider_id.as_str())
    })
}

async fn admit(
    request: &mut Request,
) -> Result<std::result::Result<(String, String, PlanInput), Response>> {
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
            "Request body is too large",
            413,
        )?));
    }
    let input = match serde_json::from_str::<PlanInput>(&body) {
        Ok(input) if valid_input(&input) => input,
        _ => {
            return Ok(Err(error_response(
                "invalid_executor_pool_plan",
                "Executor pool plan is invalid",
                400,
            )?));
        }
    };
    Ok(Ok((key, body, input)))
}

fn public_plan(row: &PlanRow, status: u16) -> Result<Response> {
    Ok(Response::from_json(&json!({
        "executor_pool_plan": {
            "plan_id": row.plan_id,
            "executor_pool_id": row.executor_pool_id,
            "expected_generation": row.expected_generation,
            "name": row.name,
            "role": row.role,
            "desired_count": row.desired_count,
            "minimum_failure_domains": row.minimum_failure_domains,
            "policy_schema": row.policy_schema,
            "policy": serde_json::from_str::<Value>(&row.policy_json)
                .map_err(|error| worker::Error::RustError(error.to_string()))?,
            "policy_digest_hex": row.policy_digest_hex,
            "eligible_providers":
                serde_json::from_str::<Value>(&row.eligible_providers_json)
                    .map_err(|error| worker::Error::RustError(error.to_string()))?,
            "plan_digest_hex": row.plan_digest_hex,
            "state": row.state,
            "idempotency_key": row.idempotency_key,
            "audit_reason": row.audit_reason,
            "created_by": row.created_by,
            "created_at_ms": row.created_at_ms,
            "expires_at_ms": row.expires_at_ms,
            "applied_at_ms": row.applied_at_ms,
            "apply_idempotency_key": row.apply_idempotency_key
        }
    }))?
    .with_status(status)
    .with_headers(no_store_headers()?))
}

async fn providers_enabled(database: &D1Database, providers: &[ProviderChoice]) -> Result<bool> {
    let enabled = database
        .prepare("SELECT provider_id FROM executor_providers WHERE state = 'enabled'")
        .all()
        .await?
        .results::<ProviderRow>()?
        .into_iter()
        .map(|row| row.provider_id)
        .collect::<BTreeSet<_>>();
    Ok(providers
        .iter()
        .all(|choice| enabled.contains(&choice.provider_id)))
}

async fn persist(database: &D1Database, plan: &NewPlan<'_>) -> Result<()> {
    database
        .prepare(
            "INSERT INTO executor_pool_plans
                (plan_id, executor_pool_id, expected_generation, name, role, desired_count,
                 minimum_failure_domains, policy_schema, policy_json, policy_digest_hex,
                 eligible_providers_json, plan_digest_hex, state, idempotency_key,
                 request_sha256_hex, audit_reason, created_by, created_at_ms, expires_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 'planned',
                     ?13, ?14, ?15, 'control-api-token', ?16, ?17)",
        )
        .bind(&[
            JsValue::from_str(plan.plan_id),
            JsValue::from_str(&plan.input.executor_pool_id),
            value_u64(plan.input.expected_generation)?,
            JsValue::from_str(&plan.input.name),
            JsValue::from_str(&plan.input.role),
            value_u64(plan.input.desired_count)?,
            value_u64(plan.input.minimum_failure_domains)?,
            value_u64(plan.input.policy_schema)?,
            JsValue::from_str(plan.policy_json),
            JsValue::from_str(plan.policy_digest),
            JsValue::from_str(plan.providers_json),
            JsValue::from_str(plan.plan_digest),
            JsValue::from_str(plan.idempotency_key),
            JsValue::from_str(plan.request_hash),
            JsValue::from_str(&plan.input.audit_reason),
            value_u64(plan.now_ms)?,
            value_u64(plan.expires_at_ms)?,
        ])?
        .run()
        .await?;
    Ok(())
}

fn row_from_new(plan: &NewPlan<'_>) -> PlanRow {
    PlanRow {
        plan_id: plan.plan_id.to_owned(),
        executor_pool_id: plan.input.executor_pool_id.clone(),
        expected_generation: plan.input.expected_generation,
        name: plan.input.name.clone(),
        role: plan.input.role.clone(),
        desired_count: plan.input.desired_count,
        minimum_failure_domains: plan.input.minimum_failure_domains,
        policy_schema: plan.input.policy_schema,
        policy_json: plan.policy_json.to_owned(),
        policy_digest_hex: plan.policy_digest.to_owned(),
        eligible_providers_json: plan.providers_json.to_owned(),
        plan_digest_hex: plan.plan_digest.to_owned(),
        state: "planned".to_owned(),
        idempotency_key: plan.idempotency_key.to_owned(),
        request_sha256_hex: plan.request_hash.to_owned(),
        audit_reason: plan.input.audit_reason.clone(),
        created_by: "control-api-token".to_owned(),
        created_at_ms: plan.now_ms,
        expires_at_ms: plan.expires_at_ms,
        applied_at_ms: None,
        apply_idempotency_key: None,
    }
}

/// Freeze one versioned executor-pool desired-state plan.
///
/// # Errors
///
/// Returns a Workers runtime error for request, D1, JSON, or response failures.
pub async fn create(request: &mut Request, database: &D1Database, now_ms: u64) -> Result<Response> {
    let (key, body, mut input) = match admit(request).await? {
        Ok(admission) => admission,
        Err(response) => return Ok(response),
    };
    input.eligible_providers.sort_by(|left, right| {
        left.preference
            .cmp(&right.preference)
            .then_with(|| left.provider_id.cmp(&right.provider_id))
    });
    let request_hash = sha256_hex(&body);
    let plan_id = format!(
        "epp_{}",
        &sha256_hex(format!("executor-pool-plan:v1:{key}"))[..40]
    );
    let previous = database
        .prepare("SELECT * FROM executor_pool_plans WHERE plan_id = ?1")
        .bind(&[JsValue::from_str(&plan_id)])?
        .first::<PlanRow>(None)
        .await?;
    if let Some(row) = previous {
        if row.request_sha256_hex != request_hash {
            return error_response(
                "idempotency_conflict",
                "Idempotency-Key identifies another request",
                409,
            );
        }
        return public_plan(&row, 200);
    }
    let current_generation = database
        .prepare("SELECT resource_generation FROM executor_pools WHERE executor_pool_id = ?1")
        .bind(&[JsValue::from_str(&input.executor_pool_id)])?
        .first::<GenerationRow>(None)
        .await?
        .map_or(0, |row| row.resource_generation);
    if current_generation != input.expected_generation {
        return error_response(
            "executor_pool_generation_conflict",
            "Expected executor pool generation does not match",
            409,
        );
    }
    if !providers_enabled(database, &input.eligible_providers).await? {
        return error_response(
            "executor_provider_not_enabled",
            "Every eligible provider must exist and be enabled",
            409,
        );
    }
    let policy_value = Value::Object(input.policy.clone());
    let providers_value = serde_json::to_value(&input.eligible_providers)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let policy_json = canonical(&policy_value);
    let providers_json = canonical(&providers_value);
    let mut plan_value = serde_json::to_value(&input)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    plan_value["eligible_providers"] = providers_value;
    let policy_digest = sha256_hex(&policy_json);
    let plan_digest = sha256_hex(canonical(&plan_value));
    let expires_at_ms = now_ms
        .checked_add(input.ttl_seconds * 1_000)
        .ok_or_else(|| worker::Error::RustError("plan expiry overflow".to_owned()))?;
    let new_plan = NewPlan {
        plan_id: &plan_id,
        input: &input,
        policy_json: &policy_json,
        policy_digest: &policy_digest,
        providers_json: &providers_json,
        plan_digest: &plan_digest,
        idempotency_key: &key,
        request_hash: &request_hash,
        now_ms,
        expires_at_ms,
    };
    persist(database, &new_plan).await?;
    public_plan(&row_from_new(&new_plan), 201)
}

fn provider_statements(
    database: &D1Database,
    pool_id: &str,
    providers: &[ProviderChoice],
) -> Result<Vec<worker::d1::D1PreparedStatement>> {
    providers
        .iter()
        .map(|choice| {
            database
                .prepare(
                    "INSERT INTO executor_pool_providers
                        (executor_pool_id, provider_id, preference)
                     SELECT ?1, ?2, ?3 FROM executor_providers
                      WHERE provider_id = ?2 AND state = 'enabled'",
                )
                .bind(&[
                    JsValue::from_str(pool_id),
                    JsValue::from_str(&choice.provider_id),
                    value_i64(choice.preference)?,
                ])
        })
        .collect()
}

fn pool_write(
    database: &D1Database,
    plan: &PlanRow,
    now_ms: u64,
) -> Result<worker::d1::D1PreparedStatement> {
    let common = [
        JsValue::from_str(&plan.executor_pool_id),
        JsValue::from_str(&plan.name),
        JsValue::from_str(&plan.role),
        value_u64(plan.desired_count)?,
        value_u64(plan.minimum_failure_domains)?,
        value_u64(plan.policy_schema)?,
        JsValue::from_str(&plan.policy_json),
        JsValue::from_str(&plan.policy_digest_hex),
        value_u64(now_ms)?,
    ];
    if plan.expected_generation == 0 {
        database
            .prepare(
                "INSERT INTO executor_pools
                    (executor_pool_id, name, role, desired_count, minimum_failure_domains,
                     policy_schema, policy_json, policy_digest_hex, state,
                     resource_generation, created_at_ms, updated_at_ms)
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'active', 1, ?9, ?9
                  WHERE NOT EXISTS (
                    SELECT 1 FROM executor_pools WHERE executor_pool_id = ?1
                  )",
            )
            .bind(&common)
    } else {
        let mut values = common.to_vec();
        values.push(value_u64(plan.expected_generation)?);
        database
            .prepare(
                "UPDATE executor_pools
                    SET name = ?2, role = ?3, desired_count = ?4,
                        minimum_failure_domains = ?5, policy_schema = ?6,
                        policy_json = ?7, policy_digest_hex = ?8,
                        resource_generation = resource_generation + 1,
                        updated_at_ms = ?9
                  WHERE executor_pool_id = ?1 AND resource_generation = ?10",
            )
            .bind(&values)
    }
}

async fn apply_batch(
    database: &D1Database,
    plan: &PlanRow,
    providers: &[ProviderChoice],
    key: &str,
    now_ms: u64,
) -> Result<()> {
    let next_generation = plan.expected_generation + 1;
    let provider_assertion_id = format!("{}:providers", plan.plan_id);
    let plan_assertion_id = format!("{}:state", plan.plan_id);
    let mut statements = vec![
        pool_write(database, plan, now_ms)?,
        database
            .prepare(
                "INSERT INTO executor_pool_apply_assertions(plan_id, satisfied)
                 SELECT ?1, CASE WHEN EXISTS (
                    SELECT 1 FROM executor_pools
                     WHERE executor_pool_id = ?2 AND resource_generation = ?3
                       AND policy_digest_hex = ?4
                 ) THEN 1 ELSE 0 END",
            )
            .bind(&[
                JsValue::from_str(&plan.plan_id),
                JsValue::from_str(&plan.executor_pool_id),
                value_u64(next_generation)?,
                JsValue::from_str(&plan.policy_digest_hex),
            ])?,
        database
            .prepare("DELETE FROM executor_pool_providers WHERE executor_pool_id = ?1")
            .bind(&[JsValue::from_str(&plan.executor_pool_id)])?,
    ];
    statements.extend(provider_statements(
        database,
        &plan.executor_pool_id,
        providers,
    )?);
    statements.extend([
        database
            .prepare(
                "INSERT INTO executor_pool_apply_assertions(plan_id, satisfied)
                 SELECT ?1, CASE WHEN (
                    SELECT count(*) FROM executor_pool_providers
                     WHERE executor_pool_id = ?2
                 ) = ?3 THEN 1 ELSE 0 END",
            )
            .bind(&[
                JsValue::from_str(&provider_assertion_id),
                JsValue::from_str(&plan.executor_pool_id),
                value_u64(
                    u64::try_from(providers.len())
                        .map_err(|error| worker::Error::RustError(error.to_string()))?,
                )?,
            ])?,
        database
            .prepare(
                "UPDATE executor_pool_plans
                    SET state = 'applied', applied_at_ms = ?2,
                        apply_idempotency_key = ?3
                  WHERE plan_id = ?1 AND state = 'planned' AND expires_at_ms > ?2",
            )
            .bind(&[
                JsValue::from_str(&plan.plan_id),
                value_u64(now_ms)?,
                JsValue::from_str(key),
            ])?,
        database
            .prepare(
                "INSERT INTO executor_pool_apply_assertions(plan_id, satisfied)
                 SELECT ?1, CASE WHEN EXISTS (
                    SELECT 1 FROM executor_pool_plans
                     WHERE plan_id = ?2 AND state = 'applied'
                       AND apply_idempotency_key = ?3
                 ) THEN 1 ELSE 0 END",
            )
            .bind(&[
                JsValue::from_str(&plan_assertion_id),
                JsValue::from_str(&plan.plan_id),
                JsValue::from_str(key),
            ])?,
        database
            .prepare(
                "DELETE FROM executor_pool_apply_assertions
                  WHERE plan_id IN (?1, ?2, ?3)",
            )
            .bind(&[
                JsValue::from_str(&plan.plan_id),
                JsValue::from_str(&provider_assertion_id),
                JsValue::from_str(&plan_assertion_id),
            ])?,
    ]);
    database.batch(statements).await?;
    Ok(())
}

/// Atomically apply one active desired-state plan.
///
/// # Errors
///
/// Returns a Workers runtime error for request, D1, JSON, or response failures.
pub async fn apply(
    request: &Request,
    database: &D1Database,
    plan_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let key = request
        .headers()
        .get("idempotency-key")?
        .unwrap_or_default();
    if !valid_idempotency_key(&key) {
        return error_response(
            "invalid_idempotency_key",
            "A valid Idempotency-Key is required",
            400,
        );
    }
    let plan = database
        .prepare("SELECT * FROM executor_pool_plans WHERE plan_id = ?1")
        .bind(&[JsValue::from_str(plan_id)])?
        .first::<PlanRow>(None)
        .await?;
    let Some(plan) = plan else {
        return error_response(
            "executor_pool_plan_not_found",
            "Executor pool plan not found",
            404,
        );
    };
    if plan.state == "applied" && plan.apply_idempotency_key.as_deref() == Some(&key) {
        return Ok(Response::from_json(&json!({
            "plan_id": plan_id,
            "executor_pool_id": plan.executor_pool_id,
            "state": "applied"
        }))?
        .with_headers(no_store_headers()?));
    }
    if plan.state != "planned" || plan.expires_at_ms <= now_ms {
        return error_response(
            "executor_pool_plan_not_applicable",
            "Plan is not active",
            409,
        );
    }
    let providers = serde_json::from_str::<Vec<ProviderChoice>>(&plan.eligible_providers_json)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    if apply_batch(database, &plan, &providers, &key, now_ms)
        .await
        .is_err()
    {
        return error_response(
            "executor_pool_apply_conflict",
            "Plan apply failed atomically",
            409,
        );
    }
    Ok(Response::from_json(&json!({
        "plan_id": plan_id,
        "executor_pool_id": plan.executor_pool_id,
        "state": "applied",
        "resource_generation": plan.expected_generation + 1
    }))?
    .with_headers(no_store_headers()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input() -> PlanInput {
        let mut policy = Map::new();
        policy.insert(
            "lifecycle_class".to_owned(),
            Value::String("persistent".to_owned()),
        );
        PlanInput {
            executor_pool_id: "tokyo-recorders".to_owned(),
            name: "tokyo-recorders".to_owned(),
            role: "realtime-recorder".to_owned(),
            desired_count: 2,
            minimum_failure_domains: 2,
            policy_schema: 1,
            policy,
            eligible_providers: vec![
                ProviderChoice {
                    provider_id: "aws-lightsail".to_owned(),
                    preference: 10,
                },
                ProviderChoice {
                    provider_id: "hetzner-cloud".to_owned(),
                    preference: 20,
                },
            ],
            expected_generation: 0,
            ttl_seconds: 900,
            audit_reason: "Create the redundant Tokyo recorder pool".to_owned(),
        }
    }

    #[test]
    fn accepts_provider_neutral_desired_state_and_paused_scale() {
        assert!(valid_input(&input()));
        let mut paused = input();
        paused.desired_count = 0;
        paused.minimum_failure_domains = 0;
        assert!(valid_input(&paused));
    }

    #[test]
    fn rejects_duplicate_providers_and_impossible_domains() {
        let mut duplicate = input();
        duplicate.eligible_providers[1].provider_id = "aws-lightsail".to_owned();
        assert!(!valid_input(&duplicate));
        let mut impossible = input();
        impossible.minimum_failure_domains = 3;
        assert!(!valid_input(&impossible));

        let mut implicit_lifecycle = input();
        implicit_lifecycle.policy.remove("lifecycle_class");
        assert!(!valid_input(&implicit_lifecycle));
    }
}
