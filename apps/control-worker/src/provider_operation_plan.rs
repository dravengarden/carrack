//! Provider-neutral operation-plan compilation with a strict Lightsail adapter.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

use crate::http::{error_response, no_store_headers};

const MAX_BODY_BYTES: usize = 16 * 1024;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanInput {
    action_index: usize,
    provider_id: String,
    provider_spec: Value,
    ttl_seconds: u64,
    audit_reason: String,
}

#[derive(Deserialize)]
struct ReconciliationRow {
    actions_json: String,
    policy_json: String,
    state: String,
    expires_at_ms: u64,
}

#[derive(Clone, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum ReconcileAction {
    Provision {
        role: String,
        eligible_providers: Vec<String>,
        avoid_failure_domains: Vec<String>,
    },
    Drain {
        executor_id: String,
        executor_generation: u64,
    },
    Replace {
        executor_id: String,
        executor_generation: u64,
        role: String,
        eligible_providers: Vec<String>,
        avoid_failure_domains: Vec<String>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LightsailSpec {
    account_id: String,
    region: String,
    availability_zone: String,
    blueprint_id: String,
    bundle_id: String,
    ssh_key_pair_name: String,
    ssh_key_pair_fingerprint: String,
    public_ipv4_required: bool,
    static_ipv4: bool,
    lifecycle_class: LifecycleClass,
    maximum_lifetime_seconds: Option<u64>,
    maximum_cost_microusd: u64,
    release_sha256_hex: String,
    capabilities_digest_hex: String,
    #[serde(default)]
    adopt_existing: Option<AdoptExistingSpec>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum LifecycleClass {
    Ephemeral,
    Persistent,
}

#[derive(Deserialize)]
struct PoolPolicy {
    lifecycle_class: LifecycleClass,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdoptExistingSpec {
    executor_id: String,
    instance_name: String,
    actual_resource_arn: String,
    observed_at_ms: u64,
}

#[derive(Deserialize)]
struct TargetResource {
    provider_resource_identity: String,
}

struct CompiledOperation {
    operation_kind: &'static str,
    operation: Value,
    estimated_maximum_cost_microusd: u64,
}

struct CompileContext<'a> {
    expected_lifecycle_class: LifecycleClass,
    executor_id: &'a str,
    instance_name: &'a str,
    now_ms: u64,
}

#[derive(Deserialize)]
struct ReplayRow {
    request_sha256_hex: String,
    provider_operation_plan_id: String,
    operation_kind: String,
    operation_json: String,
    operation_digest_hex: String,
    estimated_maximum_cost_microusd: u64,
    state: String,
    expires_at_ms: u64,
}

#[derive(Serialize)]
struct PlanResponse {
    provider_operation_plan_id: String,
    reconciliation_plan_id: String,
    reconciliation_action_index: usize,
    provider_id: String,
    adapter_schema: u8,
    operation_kind: String,
    operation: Value,
    operation_digest_hex: String,
    estimated_maximum_cost_microusd: u64,
    state: String,
    expires_at_ms: u64,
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

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn valid_region(value: &str) -> bool {
    let parts = value.split('-').collect::<Vec<_>>();
    (parts.len() == 3 || (parts.len() == 4 && parts[1] == "gov"))
        && parts.first().is_some_and(|part| part.len() == 2)
        && parts
            .last()
            .is_some_and(|part| part.len() == 1 && part.bytes().all(|byte| byte.is_ascii_digit()))
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn valid_spec(spec: &LightsailSpec) -> bool {
    spec.account_id.len() == 12
        && spec.account_id.bytes().all(|byte| byte.is_ascii_digit())
        && valid_region(&spec.region)
        && spec.availability_zone.starts_with(&spec.region)
        && spec.availability_zone.len() == spec.region.len() + 1
        && spec
            .availability_zone
            .bytes()
            .last()
            .is_some_and(|byte| byte.is_ascii_lowercase())
        && valid_identifier(&spec.blueprint_id)
        && valid_identifier(&spec.bundle_id)
        && valid_identifier(&spec.ssh_key_pair_name)
        && valid_key_pair_fingerprint(&spec.ssh_key_pair_fingerprint)
        && spec.public_ipv4_required
        && !spec.static_ipv4
        && match spec.lifecycle_class {
            LifecycleClass::Ephemeral => spec
                .maximum_lifetime_seconds
                .is_some_and(|seconds| (300..=2_678_400).contains(&seconds)),
            LifecycleClass::Persistent => spec.maximum_lifetime_seconds.is_none(),
        }
        && spec.maximum_cost_microusd > 0
        && spec.maximum_cost_microusd <= MAX_D1_SAFE_INTEGER
        && valid_sha256(&spec.release_sha256_hex)
        && valid_sha256(&spec.capabilities_digest_hex)
}

fn valid_key_pair_fingerprint(value: &str) -> bool {
    let valid_md5 = value.len() == 47
        && value.split(':').count() == 16
        && value.split(':').all(|part| {
            part.len() == 2
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        });
    let sha256 = value.strip_suffix('=').unwrap_or(value);
    valid_md5
        || (sha256.len() == 43
            && value.len() <= 44
            && sha256
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/')))
}

fn valid_adoption(spec: &LightsailSpec, adoption: &AdoptExistingSpec, now_ms: u64) -> bool {
    let arn_prefix = format!(
        "arn:aws:lightsail:{}:{}:Instance/",
        spec.region, spec.account_id
    );
    valid_identifier(&adoption.executor_id)
        && valid_identifier(&adoption.instance_name)
        && adoption
            .actual_resource_arn
            .strip_prefix(&arn_prefix)
            .is_some_and(|identity| {
                (8..=128).contains(&identity.len())
                    && identity
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
        && adoption.observed_at_ms <= now_ms
        && now_ms.saturating_sub(adoption.observed_at_ms) <= 300_000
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

fn compile_drain(
    provider_id: &str,
    action: &ReconcileAction,
    target: Option<&str>,
) -> Option<CompiledOperation> {
    let ReconcileAction::Drain {
        executor_id,
        executor_generation,
    } = action
    else {
        return None;
    };
    Some(CompiledOperation {
        operation_kind: "drain",
        estimated_maximum_cost_microusd: 0,
        operation: json!({
            "provider": provider_id,
            "provider_resource_identity": target?,
            "executor_id": executor_id,
            "executor_generation": executor_generation,
            "sequence": [
                "mark_draining", "wait_for_zero_leases",
                "retire_after_approval"
            ]
        }),
    })
}

fn operation_sequence(kind: &str) -> Value {
    match kind {
        "replace" => json!([
            "provision",
            "enroll",
            "verify_ready",
            "drain_old",
            "retire_old_after_approval"
        ]),
        "adopt" => json!(["observe_existing", "enroll", "verify_ready"]),
        _ => json!(["provision", "enroll", "verify_ready"]),
    }
}

fn lifecycle_contract(spec: &LightsailSpec, now_ms: u64) -> (&'static str, Option<u64>) {
    match spec.lifecycle_class {
        LifecycleClass::Ephemeral => (
            "approved_deadline",
            spec.maximum_lifetime_seconds
                .map(|seconds| now_ms + seconds * 1000),
        ),
        LifecycleClass::Persistent => ("operator_approval", None),
    }
}

fn replacement_target(replacement: Option<(&String, &u64, &str)>) -> Option<Value> {
    replacement.map(|(id, generation, identity)| {
        json!({
            "executor_id": id,
            "executor_generation": generation,
            "provider_resource_identity": identity
        })
    })
}

fn generated_identity(reconciliation_id: &str, action_index: usize) -> (String, String) {
    let suffix = &reconciliation_id[4..16];
    (
        format!("executor-{suffix}-{action_index}"),
        format!("carrack-{suffix}-{action_index}"),
    )
}

fn compile(
    provider_id: &str,
    action: &ReconcileAction,
    provider_spec: &Value,
    target: Option<&str>,
    context: &CompileContext<'_>,
) -> Option<CompiledOperation> {
    if provider_id != "aws-lightsail" {
        return None;
    }
    if matches!(action, ReconcileAction::Drain { .. }) {
        return compile_drain(provider_id, action, target);
    }
    let (default_kind, role, eligible, avoid, replacement) = match action {
        ReconcileAction::Provision {
            role,
            eligible_providers,
            avoid_failure_domains,
        } => (
            "provision",
            role,
            eligible_providers,
            avoid_failure_domains,
            None,
        ),
        ReconcileAction::Replace {
            executor_id,
            executor_generation,
            role,
            eligible_providers,
            avoid_failure_domains,
        } => (
            "replace",
            role,
            eligible_providers,
            avoid_failure_domains,
            Some((executor_id, executor_generation, target?)),
        ),
        ReconcileAction::Drain { .. } => unreachable!(),
    };
    if !eligible.iter().any(|provider| provider == provider_id) {
        return None;
    }
    let spec: LightsailSpec = serde_json::from_value(provider_spec.clone()).ok()?;
    if !valid_spec(&spec) || spec.lifecycle_class != context.expected_lifecycle_class {
        return None;
    }
    if replacement.is_some() && spec.adopt_existing.is_some() {
        return None;
    }
    let adoption = spec.adopt_existing.as_ref();
    if adoption.is_some_and(|value| !valid_adoption(&spec, value, context.now_ms)) {
        return None;
    }
    let kind = if adoption.is_some() {
        "adopt"
    } else {
        default_kind
    };
    let effective_executor_id =
        adoption.map_or(context.executor_id, |value| value.executor_id.as_str());
    let effective_instance_name =
        adoption.map_or(context.instance_name, |value| value.instance_name.as_str());
    let replacement_target = replacement_target(replacement);
    let (deletion_policy, absolute_delete_deadline_ms) = lifecycle_contract(&spec, context.now_ms);
    Some(CompiledOperation {
        operation_kind: kind,
        estimated_maximum_cost_microusd: spec.maximum_cost_microusd,
        operation: json!({
            "provider": provider_id,
            "account_id": spec.account_id,
            "region": spec.region,
            "availability_zone": spec.availability_zone,
            "blueprint_id": spec.blueprint_id,
            "bundle_id": spec.bundle_id,
            "ssh_key_pair_name": spec.ssh_key_pair_name,
            "ssh_key_pair_fingerprint": spec.ssh_key_pair_fingerprint,
            "public_ipv4_required": true,
            "static_ipv4": false,
            "lifecycle_class": spec.lifecycle_class,
            "deletion_policy": deletion_policy,
            "maximum_lifetime_seconds": spec.maximum_lifetime_seconds,
            "maximum_cost_microusd": spec.maximum_cost_microusd,
            "release_sha256_hex": spec.release_sha256_hex,
            "capabilities_digest_hex": spec.capabilities_digest_hex,
            "role": role,
            "executor_id": effective_executor_id,
            "executor_generation": 1,
            "instance_name": effective_instance_name,
            "provider_resource_identity": format!(
                "aws:lightsail:{}:{}:instance/{effective_instance_name}",
                spec.account_id, spec.region
            ),
            "adoption_observation": adoption.map(|value| json!({
                "actual_resource_arn": value.actual_resource_arn,
                "observed_at_ms": value.observed_at_ms
            })),
            "avoid_failure_domains": avoid,
            "replacement_target": replacement_target,
            "sequence": operation_sequence(kind),
            "absolute_delete_deadline_ms": absolute_delete_deadline_ms
        }),
    })
}

async fn admit(request: &mut Request) -> Result<Result<(String, String, PlanInput), Response>> {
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
    let input = match serde_json::from_str::<PlanInput>(&body) {
        Ok(input) => input,
        Err(error) if error.is_syntax() || error.is_eof() => {
            return Ok(Err(error_response(
                "invalid_json",
                "Request body must be a JSON object",
                400,
            )?));
        }
        Err(_) => {
            return Ok(Err(error_response(
                "invalid_provider_operation_request",
                "Provider operation request is invalid",
                400,
            )?));
        }
    };
    if !valid_identifier(&input.provider_id)
        || !input.provider_spec.is_object()
        || !(60..=3600).contains(&input.ttl_seconds)
        || !(8..=512).contains(&input.audit_reason.chars().count())
    {
        return Ok(Err(error_response(
            "invalid_provider_operation_request",
            "Provider operation request is invalid",
            400,
        )?));
    }
    Ok(Ok((key, body, input)))
}

fn replay_response(
    row: ReplayRow,
    request_hash: &str,
    reconciliation_id: &str,
    action_index: usize,
    provider_id: &str,
) -> Result<Response> {
    if row.request_sha256_hex != request_hash {
        return error_response(
            "idempotency_conflict",
            "Idempotency-Key identifies another request",
            409,
        );
    }
    let operation = serde_json::from_str(&row.operation_json)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(Response::from_json(&json!({
        "provider_operation_plan": PlanResponse {
            provider_operation_plan_id: row.provider_operation_plan_id,
            reconciliation_plan_id: reconciliation_id.to_owned(),
            reconciliation_action_index: action_index,
            provider_id: provider_id.to_owned(),
            adapter_schema: 2,
            operation_kind: row.operation_kind,
            operation,
            operation_digest_hex: row.operation_digest_hex,
            estimated_maximum_cost_microusd: row.estimated_maximum_cost_microusd,
            state: row.state,
            expires_at_ms: row.expires_at_ms
        }
    }))?
    .with_headers(no_store_headers()?))
}

async fn target_resource(
    database: &D1Database,
    action: &ReconcileAction,
    provider_id: &str,
) -> Result<Option<String>> {
    let (executor_id, generation) = match action {
        ReconcileAction::Drain {
            executor_id,
            executor_generation,
        }
        | ReconcileAction::Replace {
            executor_id,
            executor_generation,
            ..
        } => (executor_id, *executor_generation),
        ReconcileAction::Provision { .. } => return Ok(None),
    };
    Ok(database
        .prepare(
            "SELECT provider_resource_identity
               FROM executor_provider_resources
              WHERE executor_id = ?1 AND executor_generation = ?2
                AND provider_id = ?3 AND state IN ('active', 'draining')",
        )
        .bind(&[
            JsValue::from_str(executor_id),
            value_u64(generation)?,
            JsValue::from_str(provider_id),
        ])?
        .first::<TargetResource>(None)
        .await?
        .map(|row| row.provider_resource_identity))
}

struct PersistPlan<'a> {
    plan_id: &'a str,
    reconciliation_id: &'a str,
    input: &'a PlanInput,
    compiled: &'a CompiledOperation,
    operation_json: &'a str,
    operation_digest: &'a str,
    key: &'a str,
    request_hash: &'a str,
    now_ms: u64,
    expires_at_ms: u64,
}

async fn persist(database: &D1Database, plan: &PersistPlan<'_>) -> Result<()> {
    database
        .prepare(
            "INSERT INTO executor_provider_operation_plans
                (provider_operation_plan_id, reconciliation_plan_id,
                 reconciliation_action_index, provider_id, adapter_schema,
                 operation_kind, operation_json, operation_digest_hex,
                 estimated_maximum_cost_microusd, state, idempotency_key,
                 request_sha256_hex, created_by, audit_reason,
                 created_at_ms, expires_at_ms)
             VALUES (?1, ?2, ?3, ?4, 1, ?5, ?6, ?7, ?8, 'planned',
                     ?9, ?10, 'control-api-token', ?11, ?12, ?13)",
        )
        .bind(&[
            JsValue::from_str(plan.plan_id),
            JsValue::from_str(plan.reconciliation_id),
            value_u64(
                u64::try_from(plan.input.action_index)
                    .map_err(|error| worker::Error::RustError(error.to_string()))?,
            )?,
            JsValue::from_str(&plan.input.provider_id),
            JsValue::from_str(plan.compiled.operation_kind),
            JsValue::from_str(plan.operation_json),
            JsValue::from_str(plan.operation_digest),
            value_u64(plan.compiled.estimated_maximum_cost_microusd)?,
            JsValue::from_str(plan.key),
            JsValue::from_str(plan.request_hash),
            JsValue::from_str(&plan.input.audit_reason),
            value_u64(plan.now_ms)?,
            value_u64(plan.expires_at_ms)?,
        ])?
        .run()
        .await?;
    Ok(())
}

async fn active_action(
    database: &D1Database,
    reconciliation_id: &str,
    action_index: usize,
    provider_id: &str,
    now_ms: u64,
) -> Result<Result<(ReconcileAction, LifecycleClass, Option<String>), Response>> {
    let reconciliation = database
        .prepare(
            "SELECT reconciliation.actions_json, pool.policy_json,
                    reconciliation.state, reconciliation.expires_at_ms
               FROM executor_pool_reconciliation_plans reconciliation
               JOIN executor_pools pool
                 ON pool.executor_pool_id = reconciliation.executor_pool_id
                AND pool.resource_generation = reconciliation.executor_pool_generation
                AND pool.policy_digest_hex = reconciliation.policy_digest_hex
              WHERE reconciliation.reconciliation_plan_id = ?1",
        )
        .bind(&[JsValue::from_str(reconciliation_id)])?
        .first::<ReconciliationRow>(None)
        .await?;
    let Some(reconciliation) = reconciliation else {
        return Ok(Err(error_response(
            "reconciliation_plan_not_active",
            "Reconciliation plan is not active",
            409,
        )?));
    };
    if reconciliation.state != "planned" || reconciliation.expires_at_ms <= now_ms {
        return Ok(Err(error_response(
            "reconciliation_plan_not_active",
            "Reconciliation plan is not active",
            409,
        )?));
    }
    let actions: Vec<ReconcileAction> = serde_json::from_str(&reconciliation.actions_json)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let policy: PoolPolicy = match serde_json::from_str(&reconciliation.policy_json) {
        Ok(policy) => policy,
        Err(_) => {
            return Ok(Err(error_response(
                "executor_pool_lifecycle_policy_missing",
                "Executor pool does not freeze an explicit lifecycle class",
                409,
            )?));
        }
    };
    let Some(action) = actions.get(action_index).cloned() else {
        return Ok(Err(error_response(
            "reconciliation_action_not_found",
            "No such reconciliation action",
            404,
        )?));
    };
    let target = target_resource(database, &action, provider_id).await?;
    Ok(Ok((action, policy.lifecycle_class, target)))
}

/// Compile one reconciliation action into an immutable provider operation.
///
/// # Errors
///
/// Returns a Workers runtime error for request, D1, JSON, or response failures.
pub async fn plan(
    request: &mut Request,
    database: &D1Database,
    reconciliation_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let (key, body, input) = match admit(request).await? {
        Ok(admission) => admission,
        Err(response) => return Ok(response),
    };
    let request_hash = sha256_hex(&body);
    let plan_id = format!(
        "epo_{}",
        &sha256_hex(format!("executor-provider-operation:v1:{key}"))[..40]
    );
    let previous = database
        .prepare(
            "SELECT request_sha256_hex, provider_operation_plan_id,
                    operation_kind, operation_json, operation_digest_hex,
                    estimated_maximum_cost_microusd, state, expires_at_ms
               FROM executor_provider_operation_plans
              WHERE provider_operation_plan_id = ?1",
        )
        .bind(&[JsValue::from_str(&plan_id)])?
        .first::<ReplayRow>(None)
        .await?;
    if let Some(row) = previous {
        return replay_response(
            row,
            &request_hash,
            reconciliation_id,
            input.action_index,
            &input.provider_id,
        );
    }
    let (action, expected_lifecycle_class, target) = match active_action(
        database,
        reconciliation_id,
        input.action_index,
        &input.provider_id,
        now_ms,
    )
    .await?
    {
        Ok(active) => active,
        Err(response) => return Ok(response),
    };
    let (executor_id, instance_name) = generated_identity(reconciliation_id, input.action_index);
    let Some(compiled) = compile(
        &input.provider_id,
        &action,
        &input.provider_spec,
        target.as_deref(),
        &CompileContext {
            expected_lifecycle_class,
            executor_id: &executor_id,
            instance_name: &instance_name,
            now_ms,
        },
    ) else {
        return error_response(
            "provider_adapter_rejected",
            "Provider adapter rejected this operation",
            409,
        );
    };
    let operation_json = canonical(&compiled.operation);
    let operation_digest = sha256_hex(&operation_json);
    let expires_at_ms = now_ms + input.ttl_seconds * 1000;
    persist(
        database,
        &PersistPlan {
            plan_id: &plan_id,
            reconciliation_id,
            input: &input,
            compiled: &compiled,
            operation_json: &operation_json,
            operation_digest: &operation_digest,
            key: &key,
            request_hash: &request_hash,
            now_ms,
            expires_at_ms,
        },
    )
    .await?;
    Ok(Response::from_json(&json!({
        "provider_operation_plan": PlanResponse {
            provider_operation_plan_id: plan_id,
            reconciliation_plan_id: reconciliation_id.to_owned(),
            reconciliation_action_index: input.action_index,
            provider_id: input.provider_id,
            adapter_schema: 2,
            operation_kind: compiled.operation_kind.to_owned(),
            operation: compiled.operation,
            operation_digest_hex: operation_digest,
            estimated_maximum_cost_microusd:
                compiled.estimated_maximum_cost_microusd,
            state: "planned".to_owned(),
            expires_at_ms
        }
    }))?
    .with_status(201)
    .with_headers(no_store_headers()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lightsail_spec_requires_dual_stack_without_static_ipv4() {
        let spec = LightsailSpec {
            account_id: "123456789012".to_owned(),
            region: "ap-northeast-1".to_owned(),
            availability_zone: "ap-northeast-1a".to_owned(),
            blueprint_id: "ubuntu_24_04".to_owned(),
            bundle_id: "nano_3_0".to_owned(),
            ssh_key_pair_name: "carrack-bootstrap-hawk-v1".to_owned(),
            ssh_key_pair_fingerprint: "01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef".to_owned(),
            public_ipv4_required: true,
            static_ipv4: false,
            lifecycle_class: LifecycleClass::Ephemeral,
            maximum_lifetime_seconds: Some(86_400),
            maximum_cost_microusd: 5_000,
            release_sha256_hex: "ab".repeat(32),
            capabilities_digest_hex: "cd".repeat(32),
            adopt_existing: None,
        };
        assert!(valid_spec(&spec));
    }

    #[test]
    fn adoption_binds_fresh_exact_resource_without_provisioning() {
        let now_ms = 1_800_000_000_000;
        let action = ReconcileAction::Provision {
            role: "realtime-recorder".to_owned(),
            eligible_providers: vec!["aws-lightsail".to_owned()],
            avoid_failure_domains: Vec::new(),
        };
        let compiled = compile(
            "aws-lightsail",
            &action,
            &json!({
                "account_id": "123456789012",
                "region": "ap-northeast-1",
                "availability_zone": "ap-northeast-1a",
                "blueprint_id": "ubuntu_24_04",
                "bundle_id": "nano_3_0",
                "ssh_key_pair_name": "carrack-bootstrap-hawk-v1",
                "ssh_key_pair_fingerprint":
                    "01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef",
                "public_ipv4_required": true,
                "static_ipv4": false,
                "lifecycle_class": "ephemeral",
                "maximum_lifetime_seconds": 86400,
                "maximum_cost_microusd": 5000,
                "release_sha256_hex": "ab".repeat(32),
                "capabilities_digest_hex": "cd".repeat(32),
                "adopt_existing": {
                    "executor_id": "carrack-hl-recorder-0",
                    "instance_name": "carrack-hl-recorder-0-20260722",
                    "actual_resource_arn":
                        "arn:aws:lightsail:ap-northeast-1:123456789012:Instance/12345678-abcd",
                    "observed_at_ms": now_ms - 1
                }
            }),
            None,
            &CompileContext {
                expected_lifecycle_class: LifecycleClass::Ephemeral,
                executor_id: "generated-executor",
                instance_name: "generated-instance",
                now_ms,
            },
        )
        .expect("fresh adoption compiles");
        assert_eq!(compiled.operation_kind, "adopt");
        assert_eq!(compiled.operation["executor_id"], "carrack-hl-recorder-0");
        assert_eq!(
            compiled.operation["sequence"],
            json!(["observe_existing", "enroll", "verify_ready"])
        );
    }

    #[test]
    fn persistent_lightsail_has_no_automatic_delete_deadline() {
        let now_ms = 1_800_000_000_000;
        let action = ReconcileAction::Provision {
            role: "historical-transfer".to_owned(),
            eligible_providers: vec!["aws-lightsail".to_owned()],
            avoid_failure_domains: Vec::new(),
        };
        let compiled = compile(
            "aws-lightsail",
            &action,
            &json!({
                "account_id": "123456789012",
                "region": "ap-northeast-1",
                "availability_zone": "ap-northeast-1a",
                "blueprint_id": "ubuntu_24_04",
                "bundle_id": "nano_3_0",
                "ssh_key_pair_name": "carrack-bootstrap-hawk-v1",
                "ssh_key_pair_fingerprint":
                    "01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef",
                "public_ipv4_required": true,
                "static_ipv4": false,
                "lifecycle_class": "persistent",
                "maximum_lifetime_seconds": null,
                "maximum_cost_microusd": 5000,
                "release_sha256_hex": "ab".repeat(32),
                "capabilities_digest_hex": "cd".repeat(32)
            }),
            None,
            &CompileContext {
                expected_lifecycle_class: LifecycleClass::Persistent,
                executor_id: "carrack-tokyo-incremental",
                instance_name: "carrack-tokyo-incremental-20260804",
                now_ms,
            },
        )
        .expect("persistent operation compiles");
        assert_eq!(compiled.operation["lifecycle_class"], "persistent");
        assert_eq!(compiled.operation["deletion_policy"], "operator_approval");
        assert!(compiled.operation["maximum_lifetime_seconds"].is_null());
        assert!(compiled.operation["absolute_delete_deadline_ms"].is_null());
    }

    #[test]
    fn provider_lifecycle_must_match_the_frozen_pool_policy() {
        let action = ReconcileAction::Provision {
            role: "historical-transfer".to_owned(),
            eligible_providers: vec!["aws-lightsail".to_owned()],
            avoid_failure_domains: Vec::new(),
        };
        let provider_spec = json!({
            "account_id": "123456789012",
            "region": "ap-northeast-1",
            "availability_zone": "ap-northeast-1a",
            "blueprint_id": "ubuntu_24_04",
            "bundle_id": "nano_3_0",
            "ssh_key_pair_name": "carrack-bootstrap-hawk-v1",
            "ssh_key_pair_fingerprint":
                "01:23:45:67:89:ab:cd:ef:01:23:45:67:89:ab:cd:ef",
            "public_ipv4_required": true,
            "static_ipv4": false,
            "lifecycle_class": "ephemeral",
            "maximum_lifetime_seconds": 86400,
            "maximum_cost_microusd": 5000,
            "release_sha256_hex": "ab".repeat(32),
            "capabilities_digest_hex": "cd".repeat(32)
        });
        assert!(
            compile(
                "aws-lightsail",
                &action,
                &provider_spec,
                None,
                &CompileContext {
                    expected_lifecycle_class: LifecycleClass::Persistent,
                    executor_id: "generated-executor",
                    instance_name: "generated-instance",
                    now_ms: 1_800_000_000_000,
                },
            )
            .is_none()
        );
    }
}
