//! Finite launch authority for immutable catalog transfer planning.

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Env, Headers, Method, Request, RequestInit, Result};

const MAXIMUM_LAUNCHES_PER_TICK: u64 = 4;
const MAXIMUM_RETIREMENTS_PER_TICK: u64 = 4;
const ZERO_DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Deserialize)]
struct Candidate {
    plan_id: String,
    source_artifact_kind: String,
    planner_release_sha256_hex: String,
    maximum_planning_ms: u64,
    maximum_batch_objects: u64,
    maximum_batch_source_bytes: u64,
    maximum_batch_manifest_bytes: u64,
    maximum_input_records: u64,
    maximum_plan_source_bytes: u64,
    location_hint: String,
    attempt: u64,
}

#[derive(Deserialize)]
struct CountRow {
    count: u64,
}

#[derive(Deserialize)]
struct RejectedContainer {
    planning_attempt_id: String,
    location_hint: String,
}

#[derive(Serialize)]
struct LaunchEnvelope<'a> {
    planning_attempt_id: &'a str,
    artifact_kind: &'a str,
    control_origin: &'a str,
    callback_token: &'a str,
    planner_release_sha256_hex: &'a str,
    expires_at_ms: u64,
    maximum_batch_objects: u64,
    maximum_batch_source_bytes: u64,
    maximum_batch_manifest_bytes: u64,
    maximum_input_records: u64,
    maximum_plan_source_bytes: u64,
}

fn value_u64(value: u64) -> Result<JsValue> {
    if value > 9_007_199_254_740_991 {
        return Err(worker::Error::RustError(
            "integer exceeds the D1 safe range".to_owned(),
        ));
    }
    Ok(JsValue::from_f64(
        value
            .to_string()
            .parse::<f64>()
            .map_err(|error| worker::Error::RustError(error.to_string()))?,
    ))
}

fn sha256_hex(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
}

fn attempt_identity(candidate: &Candidate) -> String {
    let digest = sha256_hex(format!(
        "catalog-raw-transfer-planning-attempt:v1\0{}\0{}\0{}",
        candidate.plan_id, candidate.attempt, candidate.planner_release_sha256_hex
    ));
    format!("planning_{}", &digest[..40])
}

fn callback_token() -> Result<String> {
    let mut bytes = [0_u8; 32];
    getrandom::getrandom(&mut bytes)
        .map_err(|error| worker::Error::RustError(format!("callback entropy failed: {error}")))?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

fn container_binding(location_hint: &str) -> Result<&'static str> {
    match location_hint {
        "apac" | "oc" => Ok("CATALOG_TRANSFER_PLAN_CONTAINER_APAC"),
        "enam" | "wnam" | "weur" | "eeur" => Ok("CATALOG_TRANSFER_PLAN_CONTAINER_ENAM"),
        _ => Err(worker::Error::RustError(
            "catalog transfer destination has no planning Container placement".to_owned(),
        )),
    }
}

fn container_name(planning_attempt_id: &str) -> Result<String> {
    let suffix = planning_attempt_id
        .strip_prefix("planning_")
        .filter(|value| {
            value.len() == 40
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
        .ok_or_else(|| {
            worker::Error::RustError("invalid catalog planning attempt identity".to_owned())
        })?;
    Ok(format!("catalog-plan-{suffix}"))
}

async fn destroy_container(
    env: &Env,
    planning_attempt_id: &str,
    location_hint: &str,
) -> Result<()> {
    let headers = Headers::new();
    headers.set("content-type", "application/json")?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(JsValue::from_str(
            &serde_json::json!({"planning_attempt_id": planning_attempt_id}).to_string(),
        )));
    let request = Request::new_with_init(
        "https://catalog-transfer-plan.internal/internal/v1/catalog-transfer-plan:cleanup",
        &init,
    )?;
    let response = env
        .durable_object(container_binding(location_hint)?)?
        .get_by_name(&container_name(planning_attempt_id)?)?
        .fetch_with_request(request)
        .await?;
    if response.status_code() != 200 {
        return Err(worker::Error::RustError(format!(
            "catalog planning Container cleanup rejected with HTTP {}",
            response.status_code()
        )));
    }
    Ok(())
}

/// Reconcile Containers created by launch requests that failed before the
/// normal planning-cleanup row could be persisted.
pub async fn retire_rejected_containers(
    env: &Env,
    database: &D1Database,
    now_ms: u64,
) -> Result<u64> {
    let candidates = database
        .prepare(
            "SELECT attempt.planning_attempt_id, pool.location_hint
               FROM catalog_raw_transfer_planning_attempts attempt
               JOIN catalog_raw_transfer_plans plan USING (plan_id)
               JOIN catalog_raw_transfer_policies policy
                 ON policy.catalog_id = plan.catalog_id
                AND policy.policy_generation = plan.policy_generation
               JOIN storage_pools pool
                 ON pool.storage_pool_id = policy.destination_storage_pool_id
                AND pool.provider = 'cloudflare-r2'
              WHERE attempt.state = 'failed'
                AND attempt.failure_code = 'container_launch_rejected'
                AND NOT EXISTS (
                    SELECT 1 FROM audit_events audit
                     WHERE audit.action = 'retire_rejected_catalog_planning_container'
                       AND audit.resource_kind = 'catalog_raw_transfer_planning_attempt'
                       AND audit.resource_id = attempt.planning_attempt_id
                )
              ORDER BY attempt.finished_at_ms, attempt.planning_attempt_id
              LIMIT ?1",
        )
        .bind(&[value_u64(MAXIMUM_RETIREMENTS_PER_TICK)?])?
        .all()
        .await?
        .results::<RejectedContainer>()?;
    let mut retired = 0_u64;
    for candidate in candidates {
        if destroy_container(
            env,
            &candidate.planning_attempt_id,
            &candidate.location_hint,
        )
        .await
        .is_err()
        {
            continue;
        }
        let audit_id = format!(
            "audit_{}",
            &sha256_hex(format!(
                "retire-rejected-catalog-planning-container:v1:{}",
                candidate.planning_attempt_id
            ))[..40]
        );
        let detail = serde_json::json!({
            "planning_attempt_id": candidate.planning_attempt_id,
            "container_name": container_name(&candidate.planning_attempt_id)?
        })
        .to_string();
        database
            .prepare(
                "INSERT INTO audit_events
                    (audit_event_id, actor, action, resource_kind,
                     resource_id, detail_json, created_at_ms)
                 VALUES (?1, 'cloudflare-cron',
                         'retire_rejected_catalog_planning_container',
                         'catalog_raw_transfer_planning_attempt', ?2, ?3, ?4)
                 ON CONFLICT(audit_event_id) DO NOTHING",
            )
            .bind(&[
                JsValue::from_str(&audit_id),
                JsValue::from_str(&candidate.planning_attempt_id),
                JsValue::from_str(&detail),
                value_u64(now_ms)?,
            ])?
            .run()
            .await?;
        retired = retired.saturating_add(1);
    }
    Ok(retired)
}

async fn candidates(database: &D1Database) -> Result<Vec<Candidate>> {
    database
        .prepare(
            "SELECT plan.plan_id, plan.source_artifact_kind,
                    policy.planner_release_sha256_hex, policy.maximum_planning_ms,
                    policy.maximum_batch_objects, policy.maximum_batch_source_bytes,
                    policy.maximum_batch_manifest_bytes, policy.maximum_input_records,
                    policy.maximum_plan_source_bytes, pool.location_hint,
                    COALESCE(MAX(previous.attempt), 0) + 1 AS attempt
               FROM catalog_raw_transfer_plans plan
               JOIN catalog_raw_transfer_policies policy
                 ON policy.catalog_id = plan.catalog_id
                AND policy.policy_generation = plan.policy_generation
                AND (policy.state = 'active' OR policy.drain_existing = 1)
               JOIN storage_pools pool
                 ON pool.storage_pool_id = policy.destination_storage_pool_id
                AND pool.provider = 'cloudflare-r2' AND pool.status = 'active'
               LEFT JOIN catalog_raw_transfer_planning_attempts previous
                 ON previous.plan_id = plan.plan_id
              WHERE plan.state = 'pending'
                AND policy.planner_release_sha256_hex != ?1
                AND NOT EXISTS (
                    SELECT 1 FROM catalog_raw_transfer_planning_attempts live
                     WHERE live.plan_id = plan.plan_id
                       AND live.state IN ('starting', 'running')
                )
                AND NOT EXISTS (
                    SELECT 1 FROM catalog_raw_transfer_planning_cleanups cleanup
                     WHERE cleanup.plan_id = plan.plan_id
                       AND cleanup.state != 'succeeded'
                )
              GROUP BY plan.plan_id
              ORDER BY plan.created_at_ms, plan.plan_id
              LIMIT ?2",
        )
        .bind(&[
            JsValue::from_str(ZERO_DIGEST),
            value_u64(MAXIMUM_LAUNCHES_PER_TICK)?,
        ])?
        .all()
        .await?
        .results::<Candidate>()
}

async fn claim(
    database: &D1Database,
    candidate: &Candidate,
    attempt_id: &str,
    token_hash: &str,
    now_ms: u64,
    expires_at_ms: u64,
) -> Result<bool> {
    database
        .batch(vec![
            database
                .prepare(
                    "INSERT INTO catalog_raw_transfer_planning_attempts (
                         planning_attempt_id, plan_id, attempt,
                         planner_release_sha256_hex, callback_token_hash_hex,
                         state, created_at_ms, started_at_ms,
                         last_heartbeat_at_ms, expires_at_ms
                     ) SELECT ?1, plan.plan_id, ?2, ?3, ?4, 'starting',
                              ?5, ?5, ?5, ?6
                         FROM catalog_raw_transfer_plans plan
                         JOIN catalog_raw_transfer_policies policy
                           ON policy.catalog_id = plan.catalog_id
                          AND policy.policy_generation = plan.policy_generation
                          AND (policy.state = 'active' OR policy.drain_existing = 1)
                        WHERE plan.plan_id = ?7 AND plan.state = 'pending'
                          AND policy.planner_release_sha256_hex = ?3
                          AND policy.maximum_planning_ms = ?8
                          AND NOT EXISTS (
                              SELECT 1 FROM catalog_raw_transfer_planning_attempts live
                               WHERE live.plan_id = plan.plan_id
                                 AND live.state IN ('starting', 'running')
                          )",
                )
                .bind(&[
                    JsValue::from_str(attempt_id),
                    value_u64(candidate.attempt)?,
                    JsValue::from_str(&candidate.planner_release_sha256_hex),
                    JsValue::from_str(token_hash),
                    value_u64(now_ms)?,
                    value_u64(expires_at_ms)?,
                    JsValue::from_str(&candidate.plan_id),
                    value_u64(candidate.maximum_planning_ms)?,
                ])?,
            database
                .prepare(
                    "UPDATE catalog_raw_transfer_plans
                        SET state = 'planning', started_at_ms = ?1
                      WHERE plan_id = ?2 AND state = 'pending'
                        AND EXISTS (
                            SELECT 1 FROM catalog_raw_transfer_planning_attempts
                             WHERE planning_attempt_id = ?3
                               AND plan_id = ?2 AND state = 'starting'
                        )",
                )
                .bind(&[
                    value_u64(now_ms)?,
                    JsValue::from_str(&candidate.plan_id),
                    JsValue::from_str(attempt_id),
                ])?,
        ])
        .await?;
    Ok(database
        .prepare(
            "SELECT COUNT(*) AS count
               FROM catalog_raw_transfer_planning_attempts attempt
               JOIN catalog_raw_transfer_plans plan USING (plan_id)
              WHERE attempt.planning_attempt_id = ?1
                AND attempt.callback_token_hash_hex = ?2
                AND attempt.state = 'starting' AND plan.state = 'planning'",
        )
        .bind(&[JsValue::from_str(attempt_id), JsValue::from_str(token_hash)])?
        .first::<CountRow>(None)
        .await?
        .is_some_and(|row| row.count == 1))
}

async fn mark_rejected(
    database: &D1Database,
    candidate: &Candidate,
    attempt_id: &str,
    now_ms: u64,
    failure_message: &str,
) -> Result<()> {
    database
        .batch(vec![
            database
                .prepare(
                    "UPDATE catalog_raw_transfer_planning_attempts
                        SET state = 'failed', finished_at_ms = ?1,
                            failure_code = 'container_launch_rejected',
                            failure_message = ?3
                      WHERE planning_attempt_id = ?2 AND state = 'starting'",
                )
                .bind(&[
                    value_u64(now_ms)?,
                    JsValue::from_str(attempt_id),
                    JsValue::from_str(failure_message),
                ])?,
            database
                .prepare(
                    "UPDATE catalog_raw_transfer_plans
                        SET state = 'pending', started_at_ms = NULL
                      WHERE plan_id = ?1 AND state = 'planning'
                        AND EXISTS (
                            SELECT 1 FROM catalog_raw_transfer_planning_attempts
                             WHERE planning_attempt_id = ?2
                               AND plan_id = ?1 AND state = 'failed'
                        )",
                )
                .bind(&[
                    JsValue::from_str(&candidate.plan_id),
                    JsValue::from_str(attempt_id),
                ])?,
        ])
        .await?;
    Ok(())
}

fn safe_launch_failure(message: &str, token: &str) -> String {
    let redacted = message.replace(token, "[redacted]");
    let mut output = String::new();
    for word in redacted.split_whitespace() {
        if !output.is_empty() {
            output.push(' ');
        }
        if word.contains("://")
            || word
                .split(|c: char| !c.is_ascii_alphanumeric() && !"+/_=-".contains(c))
                .any(|part| part.len() >= 24)
        {
            output.push_str("[redacted]");
        } else {
            output.extend(word.chars().filter(|c| !c.is_control()));
        }
        if output.len() >= 512 {
            break;
        }
    }
    output.chars().take(512).collect()
}

/// Claims and starts a bounded set of pending immutable planning attempts.
pub async fn launch(env: &Env, database: &D1Database, now_ms: u64) -> Result<u64> {
    let globally_enabled = env
        .var("CARRACK_CONTAINER_LAUNCH_ENABLED")
        .is_ok_and(|value| value.to_string() == "true");
    let planning_enabled = env
        .var("CARRACK_CATALOG_TRANSFER_PLANNING_ENABLED")
        .is_ok_and(|value| value.to_string() == "true");
    if !globally_enabled || !planning_enabled {
        return Ok(0);
    }
    let control_origin = env.var("CARRACK_CONTROL_CALLBACK_ORIGIN")?.to_string();
    let mut launched = 0_u64;
    for candidate in candidates(database).await? {
        let expires_at_ms = now_ms
            .checked_add(candidate.maximum_planning_ms)
            .ok_or_else(|| worker::Error::RustError("planning deadline overflow".to_owned()))?;
        let attempt_id = attempt_identity(&candidate);
        let token = callback_token()?;
        let token_hash = sha256_hex(&token);
        if !claim(
            database,
            &candidate,
            &attempt_id,
            &token_hash,
            now_ms,
            expires_at_ms,
        )
        .await?
        {
            continue;
        }
        let body = serde_json::to_string(&LaunchEnvelope {
            planning_attempt_id: &attempt_id,
            artifact_kind: &candidate.source_artifact_kind,
            control_origin: &control_origin,
            callback_token: &token,
            planner_release_sha256_hex: &candidate.planner_release_sha256_hex,
            expires_at_ms,
            maximum_batch_objects: candidate.maximum_batch_objects,
            maximum_batch_source_bytes: candidate.maximum_batch_source_bytes,
            maximum_batch_manifest_bytes: candidate.maximum_batch_manifest_bytes,
            maximum_input_records: candidate.maximum_input_records,
            maximum_plan_source_bytes: candidate.maximum_plan_source_bytes,
        })?;
        let headers = Headers::new();
        headers.set("content-type", "application/json")?;
        let mut init = RequestInit::new();
        init.with_method(Method::Post)
            .with_headers(headers)
            .with_body(Some(JsValue::from_str(&body)));
        let request = Request::new_with_init(
            "https://catalog-transfer-plan.internal/internal/v1/catalog-transfer-plan:run",
            &init,
        )?;
        let namespace = env.durable_object(container_binding(&candidate.location_hint)?)?;
        match namespace
            .get_by_name(&format!("catalog-plan-{}", &attempt_id[9..]))?
            .fetch_with_request(request)
            .await
        {
            Ok(response) if response.status_code() == 202 => {
                launched = launched.saturating_add(1);
            }
            Ok(mut response) => {
                let status = response.status_code();
                let detail = response.text().await.unwrap_or_default();
                let detail = if detail.len() <= 16 * 1024 {
                    serde_json::from_str::<serde_json::Value>(&detail)
                        .ok()
                        .and_then(|value| value.get("launch_error")?.as_str().map(str::to_owned))
                        .map(|message| safe_launch_failure(&message, &token))
                        .unwrap_or_default()
                } else {
                    String::new()
                };
                mark_rejected(
                    database,
                    &candidate,
                    &attempt_id,
                    now_ms,
                    &format!("Planning Container returned HTTP {status}: {detail}"),
                )
                .await?;
            }
            Err(error) => {
                let detail = safe_launch_failure(&error.to_string(), &token);
                worker::console_error!(
                    "catalog transfer planning Container fetch failed attempt_id={} error={}",
                    attempt_id,
                    detail
                );
                mark_rejected(database, &candidate, &attempt_id, now_ms, &detail).await?;
            }
        }
    }
    Ok(launched)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_failure_diagnostics_preserve_errors_without_credentials() {
        let token = "short-test-token";
        let error = "TypeError: this.ctx.container.exec is not a function";
        assert_eq!(safe_launch_failure(error, token), error);
        let diagnostic = safe_launch_failure(
            &format!(
                "{error} {token} https://example.test/?secret=hidden {}",
                "a".repeat(48)
            ),
            token,
        );
        assert!(!diagnostic.contains(token));
        assert!(!diagnostic.contains("hidden"));
        assert!(!diagnostic.contains(&"a".repeat(48)));
        assert!(safe_launch_failure(&"word ".repeat(1000), token).len() <= 512);
    }

    fn candidate() -> Candidate {
        Candidate {
            plan_id: "raw_plan_example".to_owned(),
            source_artifact_kind: "snapshot".to_owned(),
            planner_release_sha256_hex: "ab".repeat(32),
            maximum_planning_ms: 60_000,
            maximum_batch_objects: 1,
            maximum_batch_source_bytes: 1,
            maximum_batch_manifest_bytes: 1,
            maximum_input_records: 1,
            maximum_plan_source_bytes: 1,
            location_hint: "apac".to_owned(),
            attempt: 1,
        }
    }

    #[test]
    fn attempt_identity_binds_release_and_attempt() {
        let base = candidate();
        assert_eq!(attempt_identity(&base), attempt_identity(&base));
        let mut changed = candidate();
        changed.attempt = 2;
        assert_ne!(attempt_identity(&base), attempt_identity(&changed));
        changed = candidate();
        changed.planner_release_sha256_hex = "cd".repeat(32);
        assert_ne!(attempt_identity(&base), attempt_identity(&changed));
    }

    #[test]
    fn placement_is_explicit_and_closed() {
        assert_eq!(
            container_binding("apac").unwrap(),
            "CATALOG_TRANSFER_PLAN_CONTAINER_APAC"
        );
        assert!(container_binding("unknown").is_err());
    }

    #[test]
    fn rejected_cleanup_targets_one_exact_attempt_container() {
        assert_eq!(
            container_name(&format!("planning_{}", "ab".repeat(20))).unwrap(),
            format!("catalog-plan-{}", "ab".repeat(20))
        );
        assert!(container_name("planning_not-a-digest").is_err());
    }
}
