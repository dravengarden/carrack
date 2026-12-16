//! Deterministic executor-pool reconciliation planning.

use std::collections::{BTreeMap, BTreeSet};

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
struct ReconcileRequest {
    ttl_seconds: u64,
    audit_reason: String,
}

#[derive(Deserialize)]
struct PoolRow {
    executor_pool_id: String,
    role: String,
    desired_count: u64,
    minimum_failure_domains: u64,
    resource_generation: u64,
    policy_json: String,
    policy_digest_hex: String,
}

#[derive(Clone, Deserialize, Serialize)]
struct ProviderChoice {
    provider_id: String,
    preference: u64,
}

#[derive(Clone, Deserialize, Serialize)]
struct Membership {
    executor_id: String,
    executor_generation: u64,
    #[serde(rename = "membership_state")]
    pool_state: String,
    executor_generation_current: u64,
    executor_status: String,
    provider_id: String,
    failure_domain: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum Action {
    Provision {
        slot: usize,
        role: String,
        eligible_providers: Vec<String>,
        avoid_failure_domains: Vec<String>,
    },
    Drain {
        executor_id: String,
        executor_generation: u64,
        reason: &'static str,
    },
    Replace {
        executor_id: String,
        executor_generation: u64,
        role: String,
        eligible_providers: Vec<String>,
        avoid_failure_domains: Vec<String>,
        reason: &'static str,
    },
}

#[derive(Debug, Eq, PartialEq)]
struct Decision {
    actions: Vec<Action>,
    blockers: Vec<String>,
}

#[derive(Deserialize)]
struct ReplayRow {
    request_sha256_hex: String,
    executor_pool_id: String,
    executor_pool_generation: u64,
    membership_digest_hex: String,
    policy_digest_hex: String,
    actions_json: String,
    actions_digest_hex: String,
    blockers_json: String,
    state: String,
    created_at_ms: u64,
    expires_at_ms: u64,
}

#[derive(Deserialize)]
struct ProjectionRow {
    reconciliation_plan_id: String,
    executor_pool_id: String,
    executor_pool_generation: u64,
    membership_digest_hex: String,
    policy_digest_hex: String,
    actions_json: String,
    actions_digest_hex: String,
    blockers_json: String,
    state: String,
    created_by: String,
    audit_reason: String,
    created_at_ms: u64,
    expires_at_ms: u64,
}

#[derive(Deserialize)]
struct PreviousPlanRow {
    request_sha256_hex: String,
}

/// Result of compiling one frozen automation target.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AutomationPlan {
    /// The exact deterministic proposal exists.
    Planned(String),
    /// The frozen pool is no longer active.
    TargetInactive,
    /// The active pool no longer has the frozen generation.
    GenerationDrift,
}

struct FrozenPlan<'a> {
    plan_id: &'a str,
    pool: &'a PoolRow,
    membership_digest: &'a str,
    actions_json: &'a str,
    actions_digest: &'a str,
    blockers_json: &'a str,
    key: &'a str,
    request_hash: &'a str,
    input: &'a ReconcileRequest,
    created_by: &'a str,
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

fn valid_reason(value: &str) -> bool {
    (8..=512).contains(&value.chars().count())
}

fn lifecycle_policy_blocker(pool: &PoolRow, provider_choices: &[ProviderChoice]) -> Option<String> {
    if !provider_choices
        .iter()
        .any(|choice| choice.provider_id == "aws-lightsail")
    {
        return None;
    }
    let lifecycle_class = serde_json::from_str::<Value>(&pool.policy_json)
        .ok()
        .and_then(|policy| {
            policy
                .get("lifecycle_class")
                .and_then(Value::as_str)
                .map(str::to_owned)
        });
    (!matches!(lifecycle_class.as_deref(), Some("ephemeral" | "persistent")))
        .then(|| "executor_pool_lifecycle_policy_missing".to_owned())
}

fn eligible_members(
    provider_choices: &[ProviderChoice],
    memberships: &[Membership],
) -> std::result::Result<(Vec<String>, Vec<Membership>), Vec<String>> {
    let mut choices = provider_choices.to_vec();
    choices.sort_by(|left, right| {
        left.preference
            .cmp(&right.preference)
            .then_with(|| left.provider_id.cmp(&right.provider_id))
    });
    let providers = choices
        .into_iter()
        .map(|choice| choice.provider_id)
        .collect::<Vec<_>>();
    let mut blockers = Vec::new();
    if providers.is_empty() {
        blockers.push("no_eligible_providers".to_owned());
    }

    let mut managed = memberships
        .iter()
        .filter(|membership| membership.pool_state != "removed")
        .cloned()
        .collect::<Vec<_>>();
    managed.sort_by(|left, right| {
        left.executor_id
            .cmp(&right.executor_id)
            .then_with(|| left.executor_generation.cmp(&right.executor_generation))
    });
    for membership in &managed {
        if membership.executor_generation != membership.executor_generation_current {
            blockers.push(format!("generation_mismatch:{}", membership.executor_id));
        }
        if !providers.contains(&membership.provider_id) {
            blockers.push(format!(
                "provider_no_longer_eligible:{}",
                membership.executor_id
            ));
        }
    }
    if !blockers.is_empty() {
        blockers.sort();
        return Err(blockers);
    }
    Ok((providers, managed))
}

fn blocked_decision(blockers: Vec<String>) -> Decision {
    Decision {
        actions: Vec::new(),
        blockers,
    }
}

fn reconcile(
    pool: &PoolRow,
    provider_choices: &[ProviderChoice],
    memberships: &[Membership],
) -> Decision {
    if let Some(blocker) = lifecycle_policy_blocker(pool, provider_choices) {
        return blocked_decision(vec![blocker]);
    }
    let (providers, managed) = match eligible_members(provider_choices, memberships) {
        Ok(value) => value,
        Err(blockers) => return blocked_decision(blockers),
    };
    let mut blockers = Vec::new();
    let serviceable = managed
        .into_iter()
        .filter(|membership| {
            matches!(membership.pool_state.as_str(), "planned" | "active")
                && matches!(membership.executor_status.as_str(), "enrolling" | "ready")
        })
        .collect::<Vec<_>>();
    let failure_domains = serviceable
        .iter()
        .map(|membership| membership.failure_domain.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let desired_count = usize::try_from(pool.desired_count).unwrap_or(usize::MAX);

    if serviceable.len() < desired_count {
        let actions = (serviceable.len()..desired_count)
            .map(|slot| Action::Provision {
                slot,
                role: pool.role.clone(),
                eligible_providers: providers.clone(),
                avoid_failure_domains: failure_domains.clone(),
            })
            .collect();
        return Decision { actions, blockers };
    }

    let counts = serviceable
        .iter()
        .fold(BTreeMap::new(), |mut counts, member| {
            *counts
                .entry(member.failure_domain.clone())
                .or_insert(0_usize) += 1;
            counts
        });
    if serviceable.len() > desired_count {
        let mut surplus = serviceable.clone();
        surplus.sort_by(|left, right| {
            counts
                .get(&right.failure_domain)
                .cmp(&counts.get(&left.failure_domain))
                .then_with(|| right.failure_domain.cmp(&left.failure_domain))
                .then_with(|| right.executor_id.cmp(&left.executor_id))
        });
        let actions = surplus
            .into_iter()
            .take(serviceable.len() - desired_count)
            .map(|membership| Action::Drain {
                executor_id: membership.executor_id,
                executor_generation: membership.executor_generation,
                reason: "surplus_capacity",
            })
            .collect();
        return Decision { actions, blockers };
    }

    if failure_domains.len() < usize::try_from(pool.minimum_failure_domains).unwrap_or(usize::MAX)
        && !serviceable.is_empty()
    {
        let mut candidates = serviceable
            .into_iter()
            .filter(|member| counts.get(&member.failure_domain).copied().unwrap_or(0) > 1)
            .collect::<Vec<_>>();
        candidates.sort_by(|left, right| {
            counts
                .get(&right.failure_domain)
                .cmp(&counts.get(&left.failure_domain))
                .then_with(|| right.executor_id.cmp(&left.executor_id))
        });
        if let Some(replacement) = candidates.into_iter().next() {
            return Decision {
                actions: vec![Action::Replace {
                    executor_id: replacement.executor_id,
                    executor_generation: replacement.executor_generation,
                    role: pool.role.clone(),
                    eligible_providers: providers,
                    avoid_failure_domains: failure_domains,
                    reason: "failure_domain_concentration",
                }],
                blockers,
            };
        }
        blockers.push("failure_domain_requirement_unrepairable".to_owned());
    }
    blocked_decision(blockers)
}

async fn admit(
    request: &mut Request,
) -> Result<std::result::Result<(String, String, ReconcileRequest), Response>> {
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
    let input = match serde_json::from_str::<ReconcileRequest>(&body) {
        Ok(input)
            if (60..=3_600).contains(&input.ttl_seconds) && valid_reason(&input.audit_reason) =>
        {
            input
        }
        _ => {
            return Ok(Err(error_response(
                "invalid_reconciliation_request",
                "Reconciliation request is invalid",
                400,
            )?));
        }
    };
    Ok(Ok((key, body, input)))
}

fn response(plan_id: &str, row: &ReplayRow, status: u16) -> Result<Response> {
    Ok(Response::from_json(&json!({
        "reconciliation_plan": {
            "reconciliation_plan_id": plan_id,
            "executor_pool_id": row.executor_pool_id,
            "executor_pool_generation": row.executor_pool_generation,
            "membership_digest_hex": row.membership_digest_hex,
            "policy_digest_hex": row.policy_digest_hex,
            "actions": serde_json::from_str::<Value>(&row.actions_json)
                .map_err(|error| worker::Error::RustError(error.to_string()))?,
            "actions_digest_hex": row.actions_digest_hex,
            "blockers": serde_json::from_str::<Value>(&row.blockers_json)
                .map_err(|error| worker::Error::RustError(error.to_string()))?,
            "state": row.state,
            "created_at_ms": row.created_at_ms,
            "expires_at_ms": row.expires_at_ms
        }
    }))?
    .with_status(status)
    .with_headers(no_store_headers()?))
}

fn projection(row: &ProjectionRow, now_ms: u64) -> Result<Value> {
    Ok(json!({
        "reconciliation_plan_id": row.reconciliation_plan_id,
        "executor_pool_id": row.executor_pool_id,
        "executor_pool_generation": row.executor_pool_generation,
        "membership_digest_hex": row.membership_digest_hex,
        "policy_digest_hex": row.policy_digest_hex,
        "actions": serde_json::from_str::<Value>(&row.actions_json)
            .map_err(|error| worker::Error::RustError(error.to_string()))?,
        "actions_digest_hex": row.actions_digest_hex,
        "blockers": serde_json::from_str::<Value>(&row.blockers_json)
            .map_err(|error| worker::Error::RustError(error.to_string()))?,
        "state": row.state,
        "expired": row.expires_at_ms <= now_ms,
        "created_by": row.created_by,
        "audit_reason": row.audit_reason,
        "created_at_ms": row.created_at_ms,
        "expires_at_ms": row.expires_at_ms
    }))
}

/// List recent provider-neutral reconciliation proposals.
///
/// # Errors
///
/// Returns a Workers runtime error for malformed queries, D1, or JSON failures.
pub async fn list(request: &Request, database: &D1Database, now_ms: u64) -> Result<Response> {
    let url = request.url()?;
    let mut limit = 50_u64;
    let mut seen_limit = false;
    for (name, value) in url.query_pairs() {
        if name != "limit" || seen_limit {
            return error_response(
                "invalid_reconciliation_plan_query",
                "Reconciliation plan query is invalid",
                400,
            );
        }
        let Ok(parsed) = value.parse::<u64>() else {
            return error_response(
                "invalid_reconciliation_plan_query",
                "Reconciliation plan query is invalid",
                400,
            );
        };
        if !(1..=100).contains(&parsed) {
            return error_response(
                "invalid_reconciliation_plan_query",
                "Reconciliation plan query is invalid",
                400,
            );
        }
        limit = parsed;
        seen_limit = true;
    }
    let rows = database
        .prepare(
            "SELECT reconciliation_plan_id, executor_pool_id,
                    executor_pool_generation, membership_digest_hex,
                    policy_digest_hex, actions_json, actions_digest_hex,
                    blockers_json, state, created_by, audit_reason,
                    created_at_ms, expires_at_ms
               FROM executor_pool_reconciliation_plans
              ORDER BY created_at_ms DESC, reconciliation_plan_id DESC
              LIMIT ?1",
        )
        .bind(&[value_u64(limit)?])?
        .all()
        .await?
        .results::<ProjectionRow>()?;
    let plans = rows
        .iter()
        .map(|row| projection(row, now_ms))
        .collect::<Result<Vec<_>>>()?;
    Ok(Response::from_json(&json!({
        "reconciliation_plans": plans,
        "page_limit": limit,
        "observed_at_ms": now_ms
    }))?
    .with_headers(no_store_headers()?))
}

/// Inspect one exact provider-neutral reconciliation proposal.
///
/// # Errors
///
/// Returns a Workers runtime error for D1 or JSON failures.
pub async fn get(database: &D1Database, plan_id: &str, now_ms: u64) -> Result<Response> {
    let row = database
        .prepare(
            "SELECT reconciliation_plan_id, executor_pool_id,
                    executor_pool_generation, membership_digest_hex,
                    policy_digest_hex, actions_json, actions_digest_hex,
                    blockers_json, state, created_by, audit_reason,
                    created_at_ms, expires_at_ms
               FROM executor_pool_reconciliation_plans
              WHERE reconciliation_plan_id = ?1",
        )
        .bind(&[JsValue::from_str(plan_id)])?
        .first::<ProjectionRow>(None)
        .await?;
    let Some(row) = row else {
        return error_response(
            "executor_pool_reconciliation_plan_not_found",
            "No such executor pool reconciliation plan",
            404,
        );
    };
    Ok(Response::from_json(&json!({
        "reconciliation_plan": projection(&row, now_ms)?
    }))?
    .with_headers(no_store_headers()?))
}

async fn persist(database: &D1Database, plan: &FrozenPlan<'_>) -> Result<()> {
    database
        .prepare(
            "INSERT INTO executor_pool_reconciliation_plans
                (reconciliation_plan_id, executor_pool_id, executor_pool_generation,
                 membership_digest_hex, policy_digest_hex, actions_json,
                 actions_digest_hex, blockers_json, state, idempotency_key,
                 request_sha256_hex, created_by, audit_reason, created_at_ms, expires_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'planned', ?9, ?10,
                     ?11, ?12, ?13, ?14)",
        )
        .bind(&[
            JsValue::from_str(plan.plan_id),
            JsValue::from_str(&plan.pool.executor_pool_id),
            value_u64(plan.pool.resource_generation)?,
            JsValue::from_str(plan.membership_digest),
            JsValue::from_str(&plan.pool.policy_digest_hex),
            JsValue::from_str(plan.actions_json),
            JsValue::from_str(plan.actions_digest),
            JsValue::from_str(plan.blockers_json),
            JsValue::from_str(plan.key),
            JsValue::from_str(plan.request_hash),
            JsValue::from_str(plan.created_by),
            JsValue::from_str(&plan.input.audit_reason),
            value_u64(plan.now_ms)?,
            value_u64(plan.expires_at_ms)?,
        ])?
        .run()
        .await?;
    Ok(())
}

async fn load_reconciliation_state(
    database: &D1Database,
    pool_id: &str,
) -> Result<Option<(PoolRow, Vec<ProviderChoice>, Vec<Membership>)>> {
    let pool = database
        .prepare(
            "SELECT executor_pool_id, role, desired_count, minimum_failure_domains,
                    resource_generation, policy_json, policy_digest_hex
               FROM executor_pools
              WHERE executor_pool_id = ?1 AND state = 'active'",
        )
        .bind(&[JsValue::from_str(pool_id)])?
        .first::<PoolRow>(None)
        .await?;
    let Some(pool) = pool else {
        return Ok(None);
    };
    let providers = database
        .prepare(
            "SELECT p.provider_id, p.preference
               FROM executor_pool_providers p
               JOIN executor_providers ep USING (provider_id)
              WHERE p.executor_pool_id = ?1 AND ep.state = 'enabled'
              ORDER BY p.preference, p.provider_id",
        )
        .bind(&[JsValue::from_str(pool_id)])?
        .all()
        .await?
        .results::<ProviderChoice>()?;
    let memberships = database
        .prepare(
            "SELECT m.executor_id, m.executor_generation,
                    m.state AS membership_state,
                    e.generation AS executor_generation_current,
                    e.status AS executor_status, e.provider AS provider_id,
                    e.failure_domain
               FROM executor_pool_memberships m
               JOIN executors e USING (executor_id)
              WHERE m.executor_pool_id = ?1 AND m.state != 'removed'
              ORDER BY m.executor_id, m.executor_generation",
        )
        .bind(&[JsValue::from_str(pool_id)])?
        .all()
        .await?
        .results::<Membership>()?;
    Ok(Some((pool, providers, memberships)))
}

/// Freeze a deterministic reconciliation proposal for one active executor pool.
///
/// # Errors
///
/// Returns a Workers runtime error for request, D1, JSON, or response failures.
pub async fn plan(
    request: &mut Request,
    database: &D1Database,
    pool_id: &str,
    now_ms: u64,
) -> Result<Response> {
    if !valid_identifier(pool_id) {
        return error_response("invalid_executor_pool_id", "Invalid executor pool ID", 400);
    }
    let (key, body, input) = match admit(request).await? {
        Ok(admission) => admission,
        Err(response) => return Ok(response),
    };
    let request_hash = sha256_hex(&body);
    let plan_id = format!(
        "epr_{}",
        &sha256_hex(format!("executor-pool-reconcile:v1:{key}"))[..40]
    );
    let previous = database
        .prepare(
            "SELECT request_sha256_hex, executor_pool_id, executor_pool_generation,
                    membership_digest_hex, policy_digest_hex, actions_json,
                    actions_digest_hex, blockers_json, state, created_at_ms, expires_at_ms
               FROM executor_pool_reconciliation_plans
              WHERE reconciliation_plan_id = ?1",
        )
        .bind(&[JsValue::from_str(&plan_id)])?
        .first::<ReplayRow>(None)
        .await?;
    if let Some(row) = previous {
        if row.request_sha256_hex != request_hash {
            return error_response(
                "idempotency_conflict",
                "Idempotency-Key identifies another request",
                409,
            );
        }
        return response(&plan_id, &row, 200);
    }

    let Some((pool, providers, memberships)) = load_reconciliation_state(database, pool_id).await?
    else {
        return error_response(
            "executor_pool_not_active",
            "Executor pool is not active",
            409,
        );
    };
    let membership_json = canonical(
        &serde_json::to_value(&memberships)
            .map_err(|error| worker::Error::RustError(error.to_string()))?,
    );
    let decision = reconcile(&pool, &providers, &memberships);
    let actions_json = canonical(
        &serde_json::to_value(&decision.actions)
            .map_err(|error| worker::Error::RustError(error.to_string()))?,
    );
    let blockers_json = canonical(
        &serde_json::to_value(&decision.blockers)
            .map_err(|error| worker::Error::RustError(error.to_string()))?,
    );
    let membership_digest = sha256_hex(&membership_json);
    let actions_digest = sha256_hex(&actions_json);
    let expires_at_ms = now_ms
        .checked_add(input.ttl_seconds * 1_000)
        .ok_or_else(|| worker::Error::RustError("plan expiry overflow".to_owned()))?;
    persist(
        database,
        &FrozenPlan {
            plan_id: &plan_id,
            pool: &pool,
            membership_digest: &membership_digest,
            actions_json: &actions_json,
            actions_digest: &actions_digest,
            blockers_json: &blockers_json,
            key: &key,
            request_hash: &request_hash,
            input: &input,
            created_by: "control-api-token",
            now_ms,
            expires_at_ms,
        },
    )
    .await?;
    response(
        &plan_id,
        &ReplayRow {
            request_sha256_hex: request_hash,
            executor_pool_id: pool.executor_pool_id,
            executor_pool_generation: pool.resource_generation,
            membership_digest_hex: membership_digest,
            policy_digest_hex: pool.policy_digest_hex,
            actions_json,
            actions_digest_hex: actions_digest,
            blockers_json,
            state: "planned".to_owned(),
            created_at_ms: now_ms,
            expires_at_ms,
        },
        201,
    )
}

/// Freeze the reconciliation proposal for one executor-pool target owned by an
/// immutable automation run.
///
/// # Errors
///
/// Returns a D1 or serialization error. Missing or generation-drifted pools
/// fail closed and never create a proposal.
pub async fn plan_for_automation(
    database: &D1Database,
    pool_id: &str,
    expected_generation: u64,
    run_id: &str,
    now_ms: u64,
) -> Result<AutomationPlan> {
    let Some((pool, providers, memberships)) = load_reconciliation_state(database, pool_id).await?
    else {
        return Ok(AutomationPlan::TargetInactive);
    };
    if pool.resource_generation != expected_generation {
        return Ok(AutomationPlan::GenerationDrift);
    }
    let key = format!(
        "automation-run-{}",
        &sha256_hex(format!("{run_id}:{pool_id}:{expected_generation}"))[..40]
    );
    let request_hash = sha256_hex(format!(
        "executor-reconcile:v1:{run_id}:{pool_id}:{expected_generation}"
    ));
    let plan_id = format!(
        "epr_{}",
        &sha256_hex(format!("executor-pool-reconcile:v1:{key}"))[..40]
    );
    let previous = database
        .prepare(
            "SELECT request_sha256_hex FROM executor_pool_reconciliation_plans
              WHERE reconciliation_plan_id = ?1",
        )
        .bind(&[JsValue::from_str(&plan_id)])?
        .first::<PreviousPlanRow>(None)
        .await?;
    if let Some(previous) = previous {
        if previous.request_sha256_hex != request_hash {
            return Err(worker::Error::RustError(
                "automation reconciliation identity conflict".to_owned(),
            ));
        }
        return Ok(AutomationPlan::Planned(plan_id));
    }
    let membership_json = canonical(
        &serde_json::to_value(&memberships)
            .map_err(|error| worker::Error::RustError(error.to_string()))?,
    );
    let decision = reconcile(&pool, &providers, &memberships);
    let actions_json = canonical(
        &serde_json::to_value(&decision.actions)
            .map_err(|error| worker::Error::RustError(error.to_string()))?,
    );
    let blockers_json = canonical(
        &serde_json::to_value(&decision.blockers)
            .map_err(|error| worker::Error::RustError(error.to_string()))?,
    );
    let membership_digest = sha256_hex(&membership_json);
    let actions_digest = sha256_hex(&actions_json);
    let expires_at_ms = now_ms
        .checked_add(3_600_000)
        .ok_or_else(|| worker::Error::RustError("plan expiry overflow".to_owned()))?;
    let input = ReconcileRequest {
        ttl_seconds: 3_600,
        audit_reason: format!("Automation run {run_id} reconciles frozen executor pool"),
    };
    persist(
        database,
        &FrozenPlan {
            plan_id: &plan_id,
            pool: &pool,
            membership_digest: &membership_digest,
            actions_json: &actions_json,
            actions_digest: &actions_digest,
            blockers_json: &blockers_json,
            key: &key,
            request_hash: &request_hash,
            input: &input,
            created_by: "automation-run",
            now_ms,
            expires_at_ms,
        },
    )
    .await?;
    Ok(AutomationPlan::Planned(plan_id))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pool() -> PoolRow {
        PoolRow {
            executor_pool_id: "tokyo-recorders".to_owned(),
            role: "realtime-recorder".to_owned(),
            desired_count: 2,
            minimum_failure_domains: 2,
            resource_generation: 1,
            policy_json: r#"{"lifecycle_class":"persistent"}"#.to_owned(),
            policy_digest_hex: "aa".repeat(32),
        }
    }

    fn member(executor_id: &str, domain: &str) -> Membership {
        Membership {
            executor_id: executor_id.to_owned(),
            executor_generation: 1,
            pool_state: "active".to_owned(),
            executor_generation_current: 1,
            executor_status: "ready".to_owned(),
            provider_id: "aws-lightsail".to_owned(),
            failure_domain: domain.to_owned(),
        }
    }

    fn providers() -> Vec<ProviderChoice> {
        vec![
            ProviderChoice {
                provider_id: "hetzner-cloud".to_owned(),
                preference: 20,
            },
            ProviderChoice {
                provider_id: "aws-lightsail".to_owned(),
                preference: 10,
            },
        ]
    }

    #[test]
    fn plans_missing_capacity_without_selecting_a_machine() {
        let decision = reconcile(&pool(), &providers(), &[]);
        assert!(decision.blockers.is_empty());
        assert_eq!(
            decision.actions[0],
            Action::Provision {
                slot: 0,
                role: "realtime-recorder".to_owned(),
                eligible_providers: vec!["aws-lightsail".to_owned(), "hetzner-cloud".to_owned()],
                avoid_failure_domains: Vec::new(),
            }
        );
        assert_eq!(decision.actions.len(), 2);
    }

    #[test]
    fn legacy_lightsail_pool_exposes_the_lifecycle_blocker_before_actions() {
        let mut pool = pool();
        pool.policy_json = r#"{"source_region":"ap-northeast-1"}"#.to_owned();
        let decision = reconcile(&pool, &providers(), &[]);
        assert!(decision.actions.is_empty());
        assert_eq!(
            decision.blockers,
            ["executor_pool_lifecycle_policy_missing"]
        );
    }

    #[test]
    fn drains_surplus_from_duplicate_domain_deterministically() {
        let decision = reconcile(
            &pool(),
            &providers(),
            &[
                member("a", "domain-a"),
                member("b", "domain-a"),
                member("c", "domain-b"),
            ],
        );
        assert_eq!(
            decision.actions,
            vec![Action::Drain {
                executor_id: "b".to_owned(),
                executor_generation: 1,
                reason: "surplus_capacity",
            }]
        );
    }

    #[test]
    fn blocks_generation_or_provider_drift() {
        let mut stale = member("stale", "domain-a");
        stale.executor_generation_current = 2;
        let mut unknown = member("unknown", "domain-b");
        unknown.provider_id = "vultr".to_owned();
        let decision = reconcile(&pool(), &providers(), &[stale, unknown]);
        assert!(decision.actions.is_empty());
        assert_eq!(
            decision.blockers,
            vec![
                "generation_mismatch:stale".to_owned(),
                "provider_no_longer_eligible:unknown".to_owned(),
            ]
        );
    }
}
