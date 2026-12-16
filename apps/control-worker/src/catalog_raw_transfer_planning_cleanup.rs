//! Bounded expiry and exact-prefix cleanup for failed catalog planning attempts.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Env, Headers, Method, Request, RequestInit, Result};

const MAX_EXPIRIES_PER_TICK: usize = 4;
const MAX_CLEANUPS_PER_TICK: usize = 4;
const MAX_OBJECTS_PER_CLEANUP: u32 = 16;
const MAX_ATTEMPTS_PER_PLAN: u64 = 3;
const MAX_ATTEMPTS_PER_REPAIR_PLAN: u64 = 4;
const CLEANUP_DELAY_MS: u64 = 60 * 60 * 1_000;

#[derive(Deserialize)]
struct ExpiryCandidate {
    planning_attempt_id: String,
    plan_id: String,
    state: String,
    created_at_ms: u64,
    last_heartbeat_at_ms: u64,
    catalog_id: String,
    generation: u64,
    sequence: u64,
    destination_storage_pool_id: String,
    destination_prefix: String,
}

#[derive(Deserialize)]
struct CleanupCandidate {
    planning_attempt_id: String,
    plan_id: String,
    object_prefix: String,
    storage_bucket: String,
    location_hint: String,
}

#[derive(Deserialize)]
struct BatchKeyRow {
    object_key: String,
}

#[derive(Deserialize)]
struct RecoverableRepairPlan {
    plan_id: String,
}

#[derive(Default, Debug, Eq, PartialEq, Serialize)]
pub struct Summary {
    pub recovered_repair_plans: u64,
    pub expired_attempts: u64,
    pub deleted_objects: u64,
    pub completed_cleanups: u64,
    pub blocked_cleanups: u64,
    pub backlog_remaining: bool,
}

async fn recover_legacy_repair_attempt_budget(database: &D1Database, now_ms: u64) -> Result<u64> {
    let candidates = database
        .prepare(
            "SELECT plan.plan_id FROM catalog_raw_transfer_plans plan
               JOIN catalog_raw_transfer_repairs repair USING (plan_id)
              WHERE plan.state = 'failed' AND plan.failure_code = 'planner_process_failed'
                AND repair.state = 'verified'
                AND (SELECT COUNT(*) FROM catalog_raw_transfer_planning_attempts attempt
                      WHERE attempt.plan_id = plan.plan_id) = ?1
                AND NOT EXISTS (SELECT 1 FROM catalog_raw_transfer_planning_cleanups cleanup
                                WHERE cleanup.plan_id = plan.plan_id AND cleanup.state != 'succeeded')
                AND NOT EXISTS (SELECT 1 FROM catalog_raw_transfer_batches batch
                                WHERE batch.plan_id = plan.plan_id)
              ORDER BY plan.finished_at_ms, plan.plan_id LIMIT 4",
        )
        .bind(&[value_u64(MAX_ATTEMPTS_PER_PLAN)?])?
        .all()
        .await?
        .results::<RecoverableRepairPlan>()?;
    let mut recovered = 0_u64;
    for candidate in candidates {
        let audit_id = format!(
            "audit_{}",
            &hex::encode(Sha256::digest(format!(
                "recover-legacy-repair-attempt-budget:v1\0{}",
                candidate.plan_id
            )))[..40]
        );
        let detail = serde_json::json!({
            "schema": "carrack-catalog-raw-transfer-repair-attempt-budget-recovered/v1",
            "plan_id": candidate.plan_id,
            "previous_maximum_attempts": MAX_ATTEMPTS_PER_PLAN,
            "maximum_attempts": MAX_ATTEMPTS_PER_REPAIR_PLAN
        })
        .to_string();
        let changes = crate::d1_compat::batch_changes(
            database,
            vec![
                database.prepare(
                    "UPDATE catalog_raw_transfer_plans SET state = 'pending', started_at_ms = NULL,
                            finished_at_ms = NULL, failure_code = NULL, failure_message = NULL
                      WHERE plan_id = ?1 AND state = 'failed'
                        AND NOT EXISTS (SELECT 1 FROM catalog_raw_transfer_batches
                                        WHERE plan_id = ?1)"
                ).bind(&[JsValue::from_str(&candidate.plan_id)])?,
                database.prepare(
                    "INSERT INTO audit_events (audit_event_id, actor, action, resource_kind,
                         resource_id, detail_json, created_at_ms)
                     SELECT ?1, 'cloudflare-cron', 'recover_catalog_raw_transfer_repair_attempt_budget',
                            'catalog_raw_transfer_plan', ?2, ?3, ?4
                      WHERE EXISTS (SELECT 1 FROM catalog_raw_transfer_plans
                                    WHERE plan_id = ?2 AND state = 'pending')
                     ON CONFLICT(audit_event_id) DO NOTHING"
                ).bind(&[
                    JsValue::from_str(&audit_id), JsValue::from_str(&candidate.plan_id),
                    JsValue::from_str(&detail), value_u64(now_ms)?
                ])?,
            ],
        )
        .await?;
        recovered = recovered.saturating_add(changes.first().copied().unwrap_or(0));
    }
    Ok(recovered)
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

fn object_prefix(candidate: &ExpiryCandidate) -> String {
    format!(
        "{}/catalogs/{}/generation-{}/sequence-{}/plans/{}/attempts/{}",
        candidate.destination_prefix.trim_end_matches('/'),
        candidate.catalog_id,
        candidate.generation,
        candidate.sequence,
        candidate.plan_id,
        candidate.planning_attempt_id
    )
}

fn expiry_audit_id(attempt_id: &str) -> String {
    let digest = Sha256::digest(format!(
        "catalog-raw-transfer-planning-expiry-audit:v1\0{attempt_id}"
    ));
    format!("audit_{}", &hex::encode(digest)[..40])
}

fn cleanup_delay_ms(candidate: &ExpiryCandidate) -> u64 {
    // A token that never reached its first authenticated heartbeat cannot
    // publish an accepted batch after expiry. The exact attempt prefix can
    // therefore be checked immediately without weakening the delay for a
    // planner that actually ran.
    if candidate.state == "starting" && candidate.last_heartbeat_at_ms == candidate.created_at_ms {
        0
    } else {
        CLEANUP_DELAY_MS
    }
}

async fn expiry_candidates(database: &D1Database, now_ms: u64) -> Result<Vec<ExpiryCandidate>> {
    database
        .prepare(
            "SELECT attempt.planning_attempt_id, attempt.plan_id, attempt.state,
                    attempt.created_at_ms, attempt.last_heartbeat_at_ms,
                    plan.catalog_id, plan.generation, plan.sequence,
                    policy.destination_storage_pool_id, policy.destination_prefix
               FROM catalog_raw_transfer_planning_attempts attempt
               JOIN catalog_raw_transfer_plans plan USING (plan_id)
               JOIN catalog_raw_transfer_policies policy
                 ON policy.catalog_id = plan.catalog_id
                AND policy.policy_generation = plan.policy_generation
              WHERE attempt.state IN ('starting', 'running')
                AND attempt.expires_at_ms <= ?1
                AND plan.state = 'planning'
              ORDER BY attempt.expires_at_ms, attempt.planning_attempt_id
              LIMIT 5",
        )
        .bind(&[value_u64(now_ms)?])?
        .all()
        .await?
        .results::<ExpiryCandidate>()
}

async fn expire_one(
    database: &D1Database,
    candidate: &ExpiryCandidate,
    now_ms: u64,
) -> Result<bool> {
    let prefix = object_prefix(candidate);
    let audit_id = expiry_audit_id(&candidate.planning_attempt_id);
    let not_before_ms = now_ms
        .checked_add(cleanup_delay_ms(candidate))
        .ok_or_else(|| worker::Error::RustError("cleanup deadline overflow".to_owned()))?;
    let detail = serde_json::to_string(&serde_json::json!({
        "schema": "carrack-catalog-raw-transfer-planning-expired/v1",
        "planning_attempt_id": candidate.planning_attempt_id,
        "plan_id": candidate.plan_id,
        "cleanup_not_before_ms": not_before_ms
    }))?;
    let changes = crate::d1_compat::batch_changes(
        database,
        vec![
            database
                .prepare(
                    "UPDATE catalog_raw_transfer_planning_attempts
                        SET state = 'expired', finished_at_ms = ?1,
                            failure_code = 'planning_deadline_exceeded',
                            failure_message = 'Planner did not complete before its frozen deadline'
                      WHERE planning_attempt_id = ?2
                        AND state IN ('starting', 'running')
                        AND expires_at_ms <= ?1",
                )
                .bind(&[
                    value_u64(now_ms)?,
                    JsValue::from_str(&candidate.planning_attempt_id),
                ])?,
            database
                .prepare(
                    "UPDATE catalog_raw_transfer_plans
                        SET state = 'failed', finished_at_ms = ?1,
                            failure_code = 'planning_deadline_exceeded',
                            failure_message = 'Planning attempt exceeded its frozen deadline'
                      WHERE plan_id = ?2 AND state = 'planning'
                        AND EXISTS (
                            SELECT 1 FROM catalog_raw_transfer_planning_attempts
                             WHERE planning_attempt_id = ?3
                               AND plan_id = ?2 AND state = 'expired'
                        )",
                )
                .bind(&[
                    value_u64(now_ms)?,
                    JsValue::from_str(&candidate.plan_id),
                    JsValue::from_str(&candidate.planning_attempt_id),
                ])?,
            database
                .prepare(
                    "INSERT INTO catalog_raw_transfer_planning_cleanups (
                         planning_attempt_id, plan_id, storage_pool_id,
                         object_prefix, state, not_before_ms,
                         created_at_ms, updated_at_ms
                     ) SELECT ?1, ?2, ?3, ?4, 'waiting', ?5, ?6, ?6
                        WHERE EXISTS (
                            SELECT 1 FROM catalog_raw_transfer_planning_attempts
                             WHERE planning_attempt_id = ?1
                               AND plan_id = ?2 AND state = 'expired'
                        )
                     ON CONFLICT(planning_attempt_id) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(&candidate.planning_attempt_id),
                    JsValue::from_str(&candidate.plan_id),
                    JsValue::from_str(&candidate.destination_storage_pool_id),
                    JsValue::from_str(&prefix),
                    value_u64(not_before_ms)?,
                    value_u64(now_ms)?,
                ])?,
            database
                .prepare(
                    "INSERT INTO audit_events (
                         audit_event_id, actor, action, resource_kind,
                         resource_id, detail_json, created_at_ms
                     ) SELECT ?1, 'cloudflare-cron',
                              'expire_catalog_raw_transfer_planning',
                              'catalog_raw_transfer_planning_attempt',
                              ?2, ?3, ?4
                        WHERE EXISTS (
                            SELECT 1 FROM catalog_raw_transfer_planning_attempts
                             WHERE planning_attempt_id = ?2 AND state = 'expired'
                        )
                     ON CONFLICT(audit_event_id) DO NOTHING",
                )
                .bind(&[
                    JsValue::from_str(&audit_id),
                    JsValue::from_str(&candidate.planning_attempt_id),
                    JsValue::from_str(&detail),
                    value_u64(now_ms)?,
                ])?,
        ],
    )
    .await?;
    Ok(changes.first().copied().unwrap_or(0) == 1)
}

async fn cleanup_candidates(database: &D1Database, now_ms: u64) -> Result<Vec<CleanupCandidate>> {
    database
        .prepare(
            "SELECT cleanup.planning_attempt_id, cleanup.plan_id,
                    cleanup.object_prefix, pool.bucket_name AS storage_bucket,
                    pool.location_hint
               FROM catalog_raw_transfer_planning_cleanups cleanup
               JOIN storage_pools pool
                 ON pool.storage_pool_id = cleanup.storage_pool_id
                AND pool.provider = 'cloudflare-r2'
              WHERE cleanup.state IN ('waiting', 'scanning')
                AND cleanup.not_before_ms <= ?1
              ORDER BY cleanup.not_before_ms, cleanup.planning_attempt_id
              LIMIT 5",
        )
        .bind(&[value_u64(now_ms)?])?
        .all()
        .await?
        .results::<CleanupCandidate>()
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

async fn stop_exact_container(env: &Env, candidate: &CleanupCandidate) -> Result<()> {
    let body = serde_json::to_string(&serde_json::json!({
        "planning_attempt_id": candidate.planning_attempt_id
    }))?;
    let headers = Headers::new();
    headers.set("content-type", "application/json")?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(JsValue::from_str(&body)));
    let request = Request::new_with_init(
        "https://catalog-transfer-plan.internal/internal/v1/catalog-transfer-plan:cleanup",
        &init,
    )?;
    let namespace = env.durable_object(container_binding(&candidate.location_hint)?)?;
    let response = namespace
        .get_by_name(&container_name(&candidate.planning_attempt_id)?)?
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

#[expect(
    clippy::case_sensitive_file_extension_comparisons,
    reason = "immutable R2 batch keys require the exact lowercase wire suffix"
)]
fn valid_batch_key(prefix: &str, key: &str) -> bool {
    let Some(suffix) = key
        .strip_prefix(prefix)
        .and_then(|value| value.strip_prefix('/'))
    else {
        return false;
    };
    suffix.len() == "batch-".len() + 20 + ".jsonl".len()
        && suffix.starts_with("batch-")
        && suffix.ends_with(".jsonl")
        && suffix["batch-".len()..("batch-".len() + 20)]
            .bytes()
            .all(|byte| byte.is_ascii_digit())
}

fn valid_object(object: &worker::Object, candidate: &CleanupCandidate, key: &str) -> Result<bool> {
    let metadata = object.custom_metadata()?;
    let digest = metadata.get("carrack-sha256");
    Ok(valid_batch_key(&candidate.object_prefix, key)
        && object.size() > 0
        && metadata.get("carrack-artifact-schema")
            == Some(&"carrack-catalog-transfer-batch/v1".to_owned())
        && metadata.get("carrack-plan-id") == Some(&candidate.plan_id)
        && metadata.get("carrack-planning-attempt-id") == Some(&candidate.planning_attempt_id)
        && digest.is_some_and(|value| {
            value.len() == 64
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
        && metadata
            .get("carrack-object-count")
            .and_then(|value| value.parse::<u64>().ok())
            .is_some_and(|value| value > 0)
        && metadata
            .get("carrack-source-bytes")
            .and_then(|value| value.parse::<u64>().ok())
            .is_some())
}

async fn block_cleanup(
    database: &D1Database,
    candidate: &CleanupCandidate,
    now_ms: u64,
    code: &str,
    message: &str,
) -> Result<()> {
    database
        .prepare(
            "UPDATE catalog_raw_transfer_planning_cleanups
                SET state = 'blocked', last_error_code = ?1,
                    last_error_message = ?2, updated_at_ms = ?3
              WHERE planning_attempt_id = ?4
                AND state IN ('waiting', 'scanning')",
        )
        .bind(&[
            JsValue::from_str(code),
            JsValue::from_str(message),
            value_u64(now_ms)?,
            JsValue::from_str(&candidate.planning_attempt_id),
        ])?
        .run()
        .await?;
    Ok(())
}

async fn record_deleted_object(
    database: &D1Database,
    candidate: &CleanupCandidate,
    now_ms: u64,
) -> Result<()> {
    database
        .prepare(
            "UPDATE catalog_raw_transfer_planning_cleanups
                SET state = 'scanning', deleted_objects = deleted_objects + 1,
                    updated_at_ms = ?1
              WHERE planning_attempt_id = ?2
                AND state IN ('waiting', 'scanning')",
        )
        .bind(&[
            value_u64(now_ms)?,
            JsValue::from_str(&candidate.planning_attempt_id),
        ])?
        .run()
        .await?;
    Ok(())
}

async fn finish_cleanup(
    database: &D1Database,
    candidate: &CleanupCandidate,
    now_ms: u64,
) -> Result<bool> {
    let batch_keys = database
        .prepare(
            "SELECT object_key
               FROM catalog_raw_transfer_batches
              WHERE plan_id = ?1 AND state = 'staged'",
        )
        .bind(&[JsValue::from_str(&candidate.plan_id)])?
        .all()
        .await?
        .results::<BatchKeyRow>()?;
    let expected_prefix = format!("{}/", candidate.object_prefix);
    if batch_keys
        .iter()
        .any(|row| !row.object_key.starts_with(&expected_prefix))
    {
        block_cleanup(
            database,
            candidate,
            now_ms,
            "batch_evidence_outside_attempt_prefix",
            "Staged D1 batch evidence is outside the expired attempt prefix",
        )
        .await?;
        return Ok(false);
    }
    let changes = crate::d1_compat::batch_changes(
        database,
        vec![
            database
                .prepare(
                    "DELETE FROM catalog_raw_transfer_batches
                      WHERE plan_id = ?1 AND state = 'staged'",
                )
                .bind(&[JsValue::from_str(&candidate.plan_id)])?,
            database
                .prepare(
                    "UPDATE catalog_raw_transfer_plans
                        SET state = 'pending', started_at_ms = NULL,
                            finished_at_ms = NULL, failure_code = NULL,
                            failure_message = NULL
                      WHERE plan_id = ?1 AND state = 'failed'
                        AND (SELECT COUNT(*) FROM catalog_raw_transfer_planning_attempts attempt
                              WHERE attempt.plan_id = ?1) < CASE
                            WHEN EXISTS (
                                SELECT 1 FROM catalog_raw_transfer_repairs repair WHERE
                                repair.plan_id = ?1 AND repair.state = 'verified'
                            ) THEN ?4 ELSE ?3 END
                        AND NOT EXISTS (
                            SELECT 1
                              FROM catalog_raw_transfer_planning_attempts newer
                              JOIN catalog_raw_transfer_planning_attempts expired
                                ON expired.planning_attempt_id = ?2
                             WHERE newer.plan_id = ?1
                               AND newer.attempt > expired.attempt
                        )",
                )
                .bind(&[
                    JsValue::from_str(&candidate.plan_id),
                    JsValue::from_str(&candidate.planning_attempt_id),
                    value_u64(MAX_ATTEMPTS_PER_PLAN)?,
                    value_u64(MAX_ATTEMPTS_PER_REPAIR_PLAN)?,
                ])?,
            database
                .prepare(
                    "UPDATE catalog_raw_transfer_planning_cleanups
                        SET state = 'succeeded', finished_at_ms = ?1,
                            updated_at_ms = ?1, last_error_code = NULL,
                            last_error_message = NULL
                      WHERE planning_attempt_id = ?2
                        AND state IN ('waiting', 'scanning')
                        AND EXISTS (
                            SELECT 1 FROM catalog_raw_transfer_plans plan
                             WHERE plan.plan_id = ?3
                               AND (
                                   plan.state = 'pending'
                                   OR (
                                       plan.state = 'failed'
                                       AND (SELECT COUNT(*) FROM catalog_raw_transfer_planning_attempts attempt
                                             WHERE attempt.plan_id = plan.plan_id) >= CASE
                                           WHEN EXISTS (
                                               SELECT 1 FROM catalog_raw_transfer_repairs repair WHERE
                                               repair.plan_id = plan.plan_id AND repair.state = 'verified'
                                           ) THEN ?5 ELSE ?4 END
                                   )
                               )
                        )",
                )
                .bind(&[
                    value_u64(now_ms)?,
                    JsValue::from_str(&candidate.planning_attempt_id),
                    JsValue::from_str(&candidate.plan_id),
                    value_u64(MAX_ATTEMPTS_PER_PLAN)?,
                    value_u64(MAX_ATTEMPTS_PER_REPAIR_PLAN)?,
                ])?,
        ],
    )
    .await?;
    Ok(changes.get(2).copied().unwrap_or(0) == 1)
}

async fn clean_one(
    env: &Env,
    database: &D1Database,
    candidate: &CleanupCandidate,
    now_ms: u64,
) -> Result<(u64, bool, bool)> {
    // The exact expired attempt's Durable Object must acknowledge an
    // idempotent stop before its staged output is inspected or the plan is
    // reopened. A failed stop leaves this cleanup retryable and prevents a new
    // attempt from consuming another Container slot.
    stop_exact_container(env, candidate).await?;
    let bucket = crate::catalog_artifact_proxy::regional_bucket(env, &candidate.storage_bucket)?;
    let listed = bucket
        .list()
        .prefix(format!("{}/", candidate.object_prefix))
        .limit(MAX_OBJECTS_PER_CLEANUP)
        .execute()
        .await?;
    let objects = listed.objects();
    if objects.is_empty() {
        let completed = finish_cleanup(database, candidate, now_ms).await?;
        return Ok((0, completed, !completed));
    }
    let mut deleted = 0_u64;
    for listed_object in objects {
        let key = listed_object.key();
        let Some(object) = bucket.head(&key).await? else {
            continue;
        };
        if !valid_object(&object, candidate, &key)? {
            block_cleanup(
                database,
                candidate,
                now_ms,
                "batch_object_evidence_mismatch",
                "R2 object key or self-describing evidence differs",
            )
            .await?;
            return Ok((deleted, false, true));
        }
        bucket.delete(&key).await?;
        if bucket.head(&key).await?.is_some() {
            return Err(worker::Error::RustError(
                "deleted planning batch remains visible to R2 HEAD".to_owned(),
            ));
        }
        record_deleted_object(database, candidate, now_ms).await?;
        deleted += 1;
    }
    Ok((deleted, false, false))
}

/// Expires bounded planning authority, then slowly removes only exact attempt output.
pub async fn reconcile(env: &Env, database: &D1Database, now_ms: u64) -> Result<Summary> {
    let recovered_repair_plans = recover_legacy_repair_attempt_budget(database, now_ms).await?;
    let expiries = expiry_candidates(database, now_ms).await?;
    let mut summary = Summary {
        recovered_repair_plans,
        backlog_remaining: expiries.len() > MAX_EXPIRIES_PER_TICK,
        ..Summary::default()
    };
    for candidate in expiries.iter().take(MAX_EXPIRIES_PER_TICK) {
        if expire_one(database, candidate, now_ms).await? {
            summary.expired_attempts += 1;
        }
    }
    let cleanups = cleanup_candidates(database, now_ms).await?;
    summary.backlog_remaining |= cleanups.len() > MAX_CLEANUPS_PER_TICK;
    for candidate in cleanups.iter().take(MAX_CLEANUPS_PER_TICK) {
        let (deleted, completed, blocked) = clean_one(env, database, candidate, now_ms).await?;
        summary.deleted_objects += deleted;
        summary.completed_cleanups += u64::from(completed);
        summary.blocked_cleanups += u64::from(blocked);
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::{
        CLEANUP_DELAY_MS, ExpiryCandidate, cleanup_delay_ms, container_binding, container_name,
        valid_batch_key,
    };

    #[test]
    fn never_started_attempts_can_clean_their_exact_prefix_immediately() {
        let candidate = ExpiryCandidate {
            planning_attempt_id: "planning_example".to_owned(),
            plan_id: "raw_plan_example".to_owned(),
            state: "starting".to_owned(),
            created_at_ms: 10,
            last_heartbeat_at_ms: 10,
            catalog_id: "catalog".to_owned(),
            generation: 1,
            sequence: 1,
            destination_storage_pool_id: "pool".to_owned(),
            destination_prefix: "raw/catalog".to_owned(),
        };
        assert_eq!(cleanup_delay_ms(&candidate), 0);
        let mut running = candidate;
        running.state = "running".to_owned();
        assert_eq!(cleanup_delay_ms(&running), CLEANUP_DELAY_MS);
    }

    #[test]
    fn cleanup_key_is_one_exact_batch_below_attempt_prefix() {
        let prefix = "raw/catalogs/source/generation-1/sequence-2/plans/plan/attempts/attempt";
        assert!(valid_batch_key(
            prefix,
            &format!("{prefix}/batch-00000000000000000003.jsonl")
        ));
        assert!(!valid_batch_key(
            prefix,
            &format!("{prefix}/nested/batch-00000000000000000003.jsonl")
        ));
        assert!(!valid_batch_key(prefix, &format!("{prefix}/batch-3.jsonl")));
    }

    #[test]
    fn cleanup_targets_only_the_exact_attempt_durable_object() {
        let attempt = format!("planning_{}", "ab".repeat(20));
        assert_eq!(
            container_name(&attempt).unwrap(),
            format!("catalog-plan-{}", "ab".repeat(20))
        );
        assert!(container_name("planning_not-a-digest").is_err());
        assert_eq!(
            container_binding("apac").unwrap(),
            "CATALOG_TRANSFER_PLAN_CONTAINER_APAC"
        );
        assert!(container_binding("unknown").is_err());
    }
}
