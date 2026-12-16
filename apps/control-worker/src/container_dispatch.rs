//! Immutable launch plans for Cloudflare Container catalog executors.

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use worker::d1::{D1Database, D1PreparedStatement};
use worker::wasm_bindgen::JsValue;
use worker::{Env, Headers, Method, Request, RequestInit, Response, Result};

use crate::r2_temporary_credentials::{CredentialIssuer, TemporaryCredentials};

const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const MAX_DISPATCHES_PER_TICK: u64 = 16;
const MAX_LAUNCHES_PER_TICK: u64 = 4;
const MAX_CONTAINER_RETIREMENTS_PER_TICK: u64 = 16;
const MAX_CALLBACK_BYTES: usize = 64 * 1024;
const HEARTBEAT_STALE_AFTER_MS: u64 = 3 * 60 * 1_000;

#[derive(Deserialize)]
struct Candidate {
    task_id: String,
    task_spec_sha256_hex: String,
    placement_input_digest_hex: String,
    executor_id: String,
    executor_generation: u64,
    scanner_release_sha256_hex: String,
    expires_at_ms: u64,
    attempt: u64,
}

#[derive(Deserialize)]
struct CountRow {
    count: u64,
}

#[derive(Deserialize)]
struct LaunchRow {
    dispatch_id: String,
    task_id: String,
    attempt: u64,
    task_spec_sha256_hex: String,
    container_instance_name: String,
    expires_at_ms: u64,
    spec_json: String,
    source_region: String,
}

#[derive(Deserialize)]
struct RetirementRow {
    dispatch_id: String,
    container_instance_name: String,
    source_region: String,
}

#[derive(Deserialize)]
struct SpecPlacement {
    source_region: String,
    storage_bucket: String,
}

#[derive(Deserialize)]
struct CallbackRow {
    task_id: String,
    attempt: u64,
    catalog_id: String,
    state: String,
    expires_at_ms: u64,
    callback_token_hash_hex: Option<String>,
    result_digest_hex: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FailureCallback {
    schema_id: String,
    status: String,
    error_code: String,
    message: String,
}

#[derive(Serialize)]
struct LaunchEnvelope<'a> {
    dispatch_id: &'a str,
    expires_at_ms: u64,
    callback_token: &'a str,
    callback_url: &'a str,
    r2_endpoint: &'a str,
    r2_region: &'a str,
    r2_credentials: &'a TemporaryCredentials,
    spec_json: &'a str,
    task_spec_sha256_hex: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DispatchTickResult {
    pub planned_dispatches: u64,
    pub backlog_remaining: bool,
}

fn value_u64(value: u64) -> Result<JsValue> {
    if value > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(
            "integer exceeds the D1 JavaScript safe-integer range".to_owned(),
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

fn constant_time_equal(left: &str, right: &str) -> bool {
    left.len() == right.len()
        && left
            .bytes()
            .zip(right.bytes())
            .fold(0_u8, |difference, (left, right)| {
                difference | (left ^ right)
            })
            == 0
}

fn dispatch_identity(candidate: &Candidate) -> String {
    sha256_hex(format!(
        "catalog-container-dispatch:v1:{}:{}:{}:{}:{}",
        candidate.task_id,
        candidate.task_spec_sha256_hex,
        candidate.placement_input_digest_hex,
        candidate.executor_generation,
        candidate.attempt
    ))
}

fn container_binding(source_region: &str) -> Result<&'static str> {
    match source_region {
        "aws:ap-northeast-1" => Ok("CATALOG_SCAN_CONTAINER_APAC"),
        "aws:us-east-1" => Ok("CATALOG_SCAN_CONTAINER_ENAM"),
        _ => Err(worker::Error::RustError(
            "catalog source region has no Container placement binding".to_owned(),
        )),
    }
}

async fn candidates(database: &D1Database, now_ms: u64) -> Result<Vec<Candidate>> {
    database
        .prepare(
            "SELECT t.task_id, s.spec_sha256_hex AS task_spec_sha256_hex,
                    p.input_digest_hex AS placement_input_digest_hex,
                    p.selected_executor_id AS executor_id,
                    p.selected_executor_generation AS executor_generation,
                    json_extract(s.spec_json, '$.generator_release_digest_hex')
                        AS scanner_release_sha256_hex,
                    t.deadline_ms AS expires_at_ms,
                    t.attempt_count + 1 AS attempt
               FROM tasks t
               JOIN task_specs s USING (task_id)
               JOIN placement_plans p USING (task_id)
               JOIN executors e ON e.executor_id = p.selected_executor_id
              WHERE t.task_kind = 'catalog.scan'
                AND t.state IN ('pending', 'retry_wait')
                AND t.not_before_ms <= ?1 AND t.deadline_ms > ?1
                AND p.decision = 'selected' AND p.expires_at_ms > ?1
                AND p.allowance_requirement = 'none'
                AND t.placement_plan_digest_hex = p.input_digest_hex
                AND e.kind = 'cloudflare' AND e.status = 'ready'
                AND e.generation = p.selected_executor_generation
                AND NOT EXISTS (
                    SELECT 1 FROM catalog_container_dispatches d
                     WHERE d.task_id = t.task_id
                       AND d.state IN ('planned', 'starting', 'running', 'succeeded')
                )
              ORDER BY t.not_before_ms, t.task_id
              LIMIT ?2",
        )
        .bind(&[value_u64(now_ms)?, value_u64(MAX_DISPATCHES_PER_TICK)?])?
        .all()
        .await?
        .results::<Candidate>()
}

fn discovery_run_statement(
    database: &D1Database,
    dispatch_id: &str,
    now_ms: u64,
) -> Result<D1PreparedStatement> {
    database
        .prepare(
            "INSERT INTO discovery_runs
                (discovery_run_id, catalog_id, generation, predecessor_sequence,
                 executor_id, generator_release_digest_hex, state,
                 started_at_ms, deadline_at_ms)
             SELECT json_extract(s.spec_json, '$.discovery_run_id'),
                    json_extract(s.spec_json, '$.catalog_id'),
                    json_extract(s.spec_json, '$.catalog_generation'),
                    json_extract(s.spec_json, '$.predecessor_sequence'),
                    d.executor_id, d.scanner_release_sha256_hex, 'planned',
                    COALESCE(d.started_at_ms, ?2), d.expires_at_ms
               FROM catalog_container_dispatches d
               JOIN task_specs s USING (task_id)
              WHERE d.dispatch_id = ?1
                AND d.task_spec_sha256_hex = s.spec_sha256_hex
                AND d.state IN ('planned', 'starting', 'running')
             ON CONFLICT(discovery_run_id) DO NOTHING",
        )
        .bind(&[JsValue::from_str(dispatch_id), value_u64(now_ms)?])
}

async fn persist(database: &D1Database, candidate: &Candidate, now_ms: u64) -> Result<bool> {
    let identity = dispatch_identity(candidate);
    let dispatch_id = format!("dispatch_{}", &identity[..40]);
    let container_instance_name = format!("catalog-{}", &identity[..32]);
    database
        .prepare(
            "INSERT INTO catalog_container_dispatches
                (dispatch_id, task_id, attempt, task_spec_sha256_hex,
                 placement_input_digest_hex, executor_id, executor_generation,
                 container_instance_name, scanner_release_sha256_hex, state,
                 created_at_ms, expires_at_ms)
             SELECT ?1, t.task_id, ?10, s.spec_sha256_hex, p.input_digest_hex,
                    p.selected_executor_id, p.selected_executor_generation,
                    ?2, ?3, 'planned', ?4, t.deadline_ms
               FROM tasks t
               JOIN task_specs s USING (task_id)
               JOIN placement_plans p USING (task_id)
               JOIN executors e ON e.executor_id = p.selected_executor_id
              WHERE t.task_id = ?5 AND t.state IN ('pending', 'retry_wait')
                AND t.placement_plan_digest_hex = ?6
                AND s.spec_sha256_hex = ?7
                AND p.input_digest_hex = ?6 AND p.decision = 'selected'
                AND p.expires_at_ms > ?4 AND t.deadline_ms > ?4
                AND p.allowance_requirement = 'none'
                AND p.selected_executor_id = ?8
                AND p.selected_executor_generation = ?9
                AND e.kind = 'cloudflare' AND e.status = 'ready'
                AND e.generation = ?9
             ON CONFLICT(dispatch_id) DO NOTHING",
        )
        .bind(&[
            JsValue::from_str(&dispatch_id),
            JsValue::from_str(&container_instance_name),
            JsValue::from_str(&candidate.scanner_release_sha256_hex),
            value_u64(now_ms)?,
            JsValue::from_str(&candidate.task_id),
            JsValue::from_str(&candidate.placement_input_digest_hex),
            JsValue::from_str(&candidate.task_spec_sha256_hex),
            JsValue::from_str(&candidate.executor_id),
            value_u64(candidate.executor_generation)?,
            value_u64(candidate.attempt)?,
        ])?
        .run()
        .await?;
    Ok(database
        .prepare(
            "SELECT COUNT(*) AS count FROM catalog_container_dispatches
              WHERE dispatch_id = ?1 AND state = 'planned'
                AND expires_at_ms = ?2",
        )
        .bind(&[
            JsValue::from_str(&dispatch_id),
            value_u64(candidate.expires_at_ms)?,
        ])?
        .first::<CountRow>(None)
        .await?
        .is_some_and(|row| row.count == 1))
}

pub async fn execute(database: &D1Database, now_ms: u64) -> Result<DispatchTickResult> {
    reconcile_expired(database, now_ms).await?;
    let candidates = candidates(database, now_ms).await?;
    let mut planned_dispatches = 0;
    for candidate in &candidates {
        if persist(database, candidate, now_ms).await? {
            planned_dispatches += 1;
        }
    }
    Ok(DispatchTickResult {
        planned_dispatches,
        backlog_remaining: candidates.len()
            == usize::try_from(MAX_DISPATCHES_PER_TICK).unwrap_or(usize::MAX),
    })
}

/// Destroy terminal finite-scan Containers and durably acknowledge the exact
/// dispatch cleanup. A failed request leaves the row retryable for a later
/// Cron invocation.
pub async fn retire_terminal_containers(
    env: &Env,
    database: &D1Database,
    now_ms: u64,
) -> Result<u64> {
    let rows = database
        .prepare(
            "SELECT d.dispatch_id, d.container_instance_name, t.source_region
               FROM catalog_container_dispatches d
               JOIN tasks t USING (task_id)
              WHERE d.state IN ('succeeded', 'failed', 'superseded')
                AND d.container_destroyed_at_ms IS NULL
              ORDER BY COALESCE(d.finished_at_ms, d.expires_at_ms) DESC, d.dispatch_id
              LIMIT ?1",
        )
        .bind(&[value_u64(MAX_CONTAINER_RETIREMENTS_PER_TICK)?])?
        .all()
        .await?
        .results::<RetirementRow>()?;
    let mut retired = 0_u64;
    for row in rows {
        let namespace = env.durable_object(container_binding(&row.source_region)?)?;
        let headers = Headers::new();
        headers.set("content-type", "application/json")?;
        let mut init = RequestInit::new();
        init.with_method(Method::Post)
            .with_headers(headers)
            .with_body(Some(JsValue::from_str(
                &json!({"dispatch_id": row.dispatch_id}).to_string(),
            )));
        let request = Request::new_with_init(
            "https://catalog-container.internal/internal/v1/catalog-scan:cleanup",
            &init,
        )?;
        let response = namespace
            .get_by_name(&row.container_instance_name)?
            .fetch_with_request(request)
            .await;
        if !response.is_ok_and(|response| response.status_code() == 200) {
            continue;
        }
        let statement = database
            .prepare(
                "UPDATE catalog_container_dispatches
                    SET container_destroyed_at_ms = ?1
                  WHERE dispatch_id = ?2
                    AND state IN ('succeeded', 'failed', 'superseded')
                    AND container_destroyed_at_ms IS NULL",
            )
            .bind(&[value_u64(now_ms)?, JsValue::from_str(&row.dispatch_id)])?;
        retired = retired.saturating_add(crate::d1_compat::run_changes(&statement).await?);
    }
    Ok(retired)
}

async fn reconcile_expired(database: &D1Database, now_ms: u64) -> Result<()> {
    let stale_before_ms = now_ms.saturating_sub(HEARTBEAT_STALE_AFTER_MS);
    database
        .batch(vec![
            database
                .prepare(
                    "UPDATE catalog_container_dispatches
                        SET state = 'failed', finished_at_ms = ?1,
                            error_code = 'heartbeat_stale_or_expired',
                            error_message = 'Container heartbeat stopped or the dispatch expired'
                      WHERE state IN ('starting', 'running')
                        AND (expires_at_ms <= ?1
                             OR last_heartbeat_at_ms IS NULL
                             OR last_heartbeat_at_ms < ?2)",
                )
                .bind(&[value_u64(now_ms)?, value_u64(stale_before_ms)?])?,
            database
                .prepare(
                    "UPDATE tasks SET state = 'failed', updated_at_ms = ?1
                      WHERE task_kind = 'catalog.scan' AND state = 'running'
                        AND EXISTS (
                            SELECT 1 FROM catalog_container_dispatches d
                             WHERE d.task_id = tasks.task_id
                               AND d.attempt = tasks.attempt_count
                               AND d.state = 'failed'
                        )",
                )
                .bind(&[value_u64(now_ms)?])?,
        ])
        .await?;
    Ok(())
}

async fn launch_rows(database: &D1Database, now_ms: u64) -> Result<Vec<LaunchRow>> {
    database
        .prepare(
            "SELECT d.dispatch_id, d.task_id, d.attempt,
                    d.task_spec_sha256_hex, d.container_instance_name,
                    d.expires_at_ms, s.spec_json, t.source_region
               FROM catalog_container_dispatches d
               JOIN task_specs s USING (task_id)
               JOIN tasks t USING (task_id)
              WHERE d.state = 'planned' AND d.expires_at_ms > ?1
                AND t.state IN ('pending', 'retry_wait')
                AND t.attempt_count + 1 = d.attempt
                AND s.spec_sha256_hex = d.task_spec_sha256_hex
              ORDER BY d.created_at_ms, d.dispatch_id
              LIMIT ?2",
        )
        .bind(&[value_u64(now_ms)?, value_u64(MAX_LAUNCHES_PER_TICK)?])?
        .all()
        .await?
        .results::<LaunchRow>()
}

fn callback_token() -> Result<String> {
    let mut bytes = [0_u8; 32];
    getrandom::getrandom(&mut bytes)
        .map_err(|error| worker::Error::RustError(format!("callback entropy failed: {error}")))?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

async fn claim_launch(
    database: &D1Database,
    row: &LaunchRow,
    token_hash: &str,
    now_ms: u64,
) -> Result<bool> {
    database
        .batch(vec![
            discovery_run_statement(database, &row.dispatch_id, now_ms)?,
            database
                .prepare(
                    "UPDATE catalog_container_dispatches
                        SET state = 'starting', started_at_ms = ?1,
                            callback_token_hash_hex = ?2,
                            last_heartbeat_at_ms = ?1
                      WHERE dispatch_id = ?3 AND state = 'planned'
                        AND attempt = ?4 AND expires_at_ms > ?1",
                )
                .bind(&[
                    value_u64(now_ms)?,
                    JsValue::from_str(token_hash),
                    JsValue::from_str(&row.dispatch_id),
                    value_u64(row.attempt)?,
                ])?,
            database
                .prepare(
                    "UPDATE tasks
                        SET state = 'running', attempt_count = ?1,
                            updated_at_ms = ?2
                      WHERE task_id = ?3
                        AND state IN ('pending', 'retry_wait')
                        AND attempt_count + 1 = ?1 AND deadline_ms > ?2",
                )
                .bind(&[
                    value_u64(row.attempt)?,
                    value_u64(now_ms)?,
                    JsValue::from_str(&row.task_id),
                ])?,
        ])
        .await?;
    Ok(database
        .prepare(
            "SELECT COUNT(*) AS count
               FROM catalog_container_dispatches d
               JOIN tasks t USING (task_id)
              WHERE d.dispatch_id = ?1 AND d.state = 'starting'
                AND d.callback_token_hash_hex = ?2
                AND t.state = 'running' AND t.attempt_count = d.attempt",
        )
        .bind(&[
            JsValue::from_str(&row.dispatch_id),
            JsValue::from_str(token_hash),
        ])?
        .first::<CountRow>(None)
        .await?
        .is_some_and(|count| count.count == 1))
}

async fn mark_launch_result(
    database: &D1Database,
    row: &LaunchRow,
    launched: bool,
    now_ms: u64,
) -> Result<()> {
    let dispatch_state = if launched { "running" } else { "failed" };
    let task_state = if launched { "running" } else { "failed" };
    database
        .batch(vec![
            database
                .prepare(
                    "UPDATE catalog_container_dispatches
                        SET state = ?1,
                            finished_at_ms = CASE WHEN ?1 = 'failed' THEN ?2 ELSE NULL END,
                            error_code = CASE WHEN ?1 = 'failed'
                                THEN 'container_launch_rejected' ELSE NULL END,
                            error_message = CASE WHEN ?1 = 'failed'
                                THEN 'Cloudflare rejected the Container launch' ELSE NULL END
                      WHERE dispatch_id = ?3 AND state = 'starting'",
                )
                .bind(&[
                    JsValue::from_str(dispatch_state),
                    value_u64(now_ms)?,
                    JsValue::from_str(&row.dispatch_id),
                ])?,
            database
                .prepare(
                    "UPDATE tasks SET state = ?1, updated_at_ms = ?2
                      WHERE task_id = ?3 AND state = 'running'
                        AND attempt_count = ?4",
                )
                .bind(&[
                    JsValue::from_str(task_state),
                    value_u64(now_ms)?,
                    JsValue::from_str(&row.task_id),
                    value_u64(row.attempt)?,
                ])?,
        ])
        .await?;
    Ok(())
}

enum LaunchOutcome {
    Started,
    Rejected,
    Uncertain,
}

/// Starts a bounded set of already planned Container dispatches.
///
/// The invocation returns after the per-dispatch Container process has started;
/// it never waits for the catalog scan itself.
pub async fn launch(env: &Env, database: &D1Database, now_ms: u64) -> Result<u64> {
    let launch_enabled = match env.var("CARRACK_CONTAINER_LAUNCH_ENABLED") {
        Ok(value) => value.to_string() == "true",
        Err(_) => false,
    };
    if !launch_enabled {
        return Ok(0);
    }
    let callback_origin = env.var("CARRACK_CONTROL_CALLBACK_ORIGIN")?.to_string();
    let r2_endpoint = env.var("CARRACK_R2_ENDPOINT")?.to_string();
    let r2_region = env
        .var("CARRACK_R2_REGION")
        .map_or_else(|_| "auto".to_owned(), |value| value.to_string());
    let credential_issuer = CredentialIssuer::catalog_from_env(env).ok_or_else(|| {
        worker::Error::RustError("catalog R2 credential issuer is unavailable".to_owned())
    })?;
    let mut launched = 0_u64;
    for row in launch_rows(database, now_ms).await? {
        let spec = serde_json::from_str::<SpecPlacement>(&row.spec_json)?;
        if spec.source_region != row.source_region {
            return Err(worker::Error::RustError(
                "catalog task and immutable spec source regions disagree".to_owned(),
            ));
        }
        let credentials = credential_issuer
            .mint_catalog_write(&spec.storage_bucket, now_ms, row.expires_at_ms)
            .map_err(|error| worker::Error::RustError(error.to_owned()))?;
        let namespace = env.durable_object(container_binding(&row.source_region)?)?;
        let token = callback_token()?;
        let token_hash = sha256_hex(token.as_bytes());
        if !claim_launch(database, &row, &token_hash, now_ms).await? {
            continue;
        }
        let callback_url = format!(
            "{}/internal/v1/catalog-container-dispatches/{}:result",
            callback_origin.trim_end_matches('/'),
            row.dispatch_id
        );
        let body = serde_json::to_string(&LaunchEnvelope {
            dispatch_id: &row.dispatch_id,
            expires_at_ms: row.expires_at_ms,
            callback_token: &token,
            callback_url: &callback_url,
            r2_endpoint: &r2_endpoint,
            r2_region: &r2_region,
            r2_credentials: &credentials,
            spec_json: &row.spec_json,
            task_spec_sha256_hex: &row.task_spec_sha256_hex,
        })?;
        let headers = Headers::new();
        headers.set("content-type", "application/json")?;
        let mut init = RequestInit::new();
        init.with_method(Method::Post)
            .with_headers(headers)
            .with_body(Some(JsValue::from_str(&body)));
        let request = Request::new_with_init(
            "https://catalog-container.internal/internal/v1/catalog-scan:run",
            &init,
        )?;
        let outcome = match namespace
            .get_by_name(&row.container_instance_name)?
            .fetch_with_request(request)
            .await
        {
            Ok(response) if response.status_code() == 202 => LaunchOutcome::Started,
            Ok(_) => LaunchOutcome::Rejected,
            Err(_) => LaunchOutcome::Uncertain,
        };
        match outcome {
            LaunchOutcome::Started => {
                mark_launch_result(database, &row, true, now_ms).await?;
                launched = launched.saturating_add(1);
            }
            LaunchOutcome::Rejected => {
                mark_launch_result(database, &row, false, now_ms).await?;
            }
            LaunchOutcome::Uncertain => {}
        }
    }
    Ok(launched)
}

fn bearer_token(request: &Request) -> Result<Option<String>> {
    Ok(request
        .headers()
        .get("authorization")?
        .and_then(|value| value.strip_prefix("Bearer ").map(str::to_owned)))
}

/// Refreshes liveness for one exact active Container dispatch.
pub async fn heartbeat(
    request: &Request,
    database: &D1Database,
    dispatch_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let Some(token) = bearer_token(request)? else {
        return crate::http::error_response("unauthorized", "Missing dispatch bearer", 401);
    };
    let supplied_token_hash = sha256_hex(token.as_bytes());
    let statement = database
        .prepare(
            "UPDATE catalog_container_dispatches
                SET last_heartbeat_at_ms = ?1
              WHERE dispatch_id = ?2 AND state IN ('starting', 'running')
                AND expires_at_ms > ?1 AND callback_token_hash_hex = ?3",
        )
        .bind(&[
            value_u64(now_ms)?,
            JsValue::from_str(dispatch_id),
            JsValue::from_str(&supplied_token_hash),
        ])?;
    if crate::d1_compat::run_changes(&statement).await? == 0 {
        return crate::http::error_response(
            "dispatch_not_active",
            "Dispatch heartbeat was not accepted",
            409,
        );
    }
    Ok(Response::empty()?.with_status(204))
}

/// Accepts one scoped, idempotent Rust runner callback and stages its report.
#[expect(
    clippy::too_many_lines,
    reason = "the callback keeps authentication, failure, and success transitions visibly ordered"
)]
pub async fn complete(
    request: &mut Request,
    database: &D1Database,
    dispatch_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let Some(token) = bearer_token(request)? else {
        return crate::http::error_response("unauthorized", "Missing dispatch bearer", 401);
    };
    let body = request.text().await?;
    if body.len() > MAX_CALLBACK_BYTES {
        return crate::http::error_response("body_too_large", "Catalog result is too large", 413);
    }
    let digest = sha256_hex(body.as_bytes());
    let row = database
        .prepare(
            "SELECT d.task_id, d.attempt,
                    json_extract(s.spec_json, '$.catalog_id') AS catalog_id,
                    d.state, d.expires_at_ms, d.callback_token_hash_hex,
                    d.result_digest_hex
               FROM catalog_container_dispatches d
               JOIN task_specs s USING (task_id)
              WHERE d.dispatch_id = ?1",
        )
        .bind(&[JsValue::from_str(dispatch_id)])?
        .first::<CallbackRow>(None)
        .await?;
    let Some(row) = row else {
        return crate::http::error_response("dispatch_not_found", "No such dispatch", 404);
    };
    let supplied_token_hash = sha256_hex(token.as_bytes());
    if row
        .callback_token_hash_hex
        .as_deref()
        .is_none_or(|expected| !constant_time_equal(expected, &supplied_token_hash))
    {
        return crate::http::error_response("unauthorized", "Invalid dispatch bearer", 401);
    }
    if row.state == "succeeded" && row.result_digest_hex.as_deref() == Some(&digest) {
        return Response::from_json(&json!({
            "dispatch_id": dispatch_id,
            "state": "succeeded"
        }));
    }
    if row.state == "failed" && row.result_digest_hex.as_deref() == Some(&digest) {
        return Response::from_json(&json!({
            "dispatch_id": dispatch_id,
            "state": "failed"
        }));
    }
    if !matches!(row.state.as_str(), "starting" | "running") || row.expires_at_ms <= now_ms {
        return crate::http::error_response(
            "dispatch_not_active",
            "Dispatch is not accepting results",
            409,
        );
    }
    if let Ok(failure) = serde_json::from_str::<FailureCallback>(&body) {
        if failure.schema_id != "carrack-catalog-container-failure/v1"
            || failure.status != "failed"
            || failure.error_code != "catalog_runner_failed"
            || failure.message.is_empty()
            || failure.message.len() > 1_024
            || failure.message.chars().any(char::is_control)
        {
            return crate::http::error_response(
                "invalid_failure_callback",
                "Catalog failure callback is invalid",
                400,
            );
        }
        database
            .batch(vec![
                database
                    .prepare(
                        "UPDATE catalog_container_dispatches
                            SET state = 'failed', finished_at_ms = ?1,
                                result_digest_hex = ?2,
                                error_code = ?5, error_message = ?6
                          WHERE dispatch_id = ?3 AND state IN ('starting', 'running')
                            AND callback_token_hash_hex = ?4",
                    )
                    .bind(&[
                        value_u64(now_ms)?,
                        JsValue::from_str(&digest),
                        JsValue::from_str(dispatch_id),
                        JsValue::from_str(&supplied_token_hash),
                        JsValue::from_str(&failure.error_code),
                        JsValue::from_str(&failure.message),
                    ])?,
                database
                    .prepare(
                        "UPDATE tasks SET state = 'failed', updated_at_ms = ?1
                          WHERE task_id = ?2 AND state = 'running'
                            AND attempt_count = ?3",
                    )
                    .bind(&[
                        value_u64(now_ms)?,
                        JsValue::from_str(&row.task_id),
                        value_u64(row.attempt)?,
                    ])?,
            ])
            .await?;
        worker::console_error!(
            "catalog container dispatch failed dispatch_id={} task_id={} code={} message={}",
            dispatch_id,
            row.task_id,
            failure.error_code,
            failure.message
        );
        return Ok(Response::from_json(&json!({
            "dispatch_id": dispatch_id,
            "state": "failed"
        }))?
        .with_status(201));
    }
    database
        .batch(vec![discovery_run_statement(
            database,
            dispatch_id,
            now_ms,
        )?])
        .await?;
    let headers = Headers::new();
    headers.set("content-type", "application/json")?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(JsValue::from_str(&body)));
    let mut stage_request =
        Request::new_with_init("https://control.internal/catalog-stage", &init)?;
    let response =
        crate::catalog_stage::stage(&mut stage_request, database, &row.catalog_id, now_ms).await?;
    if response.status_code() != 201 {
        return Ok(response);
    }
    database
        .batch(vec![
            database
                .prepare(
                    "UPDATE catalog_container_dispatches
                        SET state = 'succeeded', finished_at_ms = ?1,
                            result_digest_hex = ?2
                      WHERE dispatch_id = ?3 AND state IN ('starting', 'running')
                        AND callback_token_hash_hex = ?4",
                )
                .bind(&[
                    value_u64(now_ms)?,
                    JsValue::from_str(&digest),
                    JsValue::from_str(dispatch_id),
                    JsValue::from_str(&supplied_token_hash),
                ])?,
            database
                .prepare(
                    "UPDATE tasks SET state = 'verified', updated_at_ms = ?1
                      WHERE task_id = ?2 AND state = 'running'
                        AND attempt_count = ?3",
                )
                .bind(&[
                    value_u64(now_ms)?,
                    JsValue::from_str(&row.task_id),
                    value_u64(row.attempt)?,
                ])?,
        ])
        .await?;
    Ok(Response::from_json(&json!({
        "dispatch_id": dispatch_id,
        "state": "succeeded"
    }))?
    .with_status(201))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatch_identity_is_domain_separated() {
        let left = sha256_hex("catalog-container-dispatch:v1:task:a:plan:1");
        let right = sha256_hex("catalog-container-dispatch:v1:task:a:plan:2");
        assert_ne!(left, right);
        assert_eq!(left.len(), 64);
    }

    #[test]
    fn retry_attempt_allocates_a_new_container_identity() {
        let mut candidate = Candidate {
            task_id: "task_catalog".to_owned(),
            task_spec_sha256_hex: "ab".repeat(32),
            placement_input_digest_hex: "cd".repeat(32),
            executor_id: "executor_cloudflare".to_owned(),
            executor_generation: 1,
            scanner_release_sha256_hex: "ef".repeat(32),
            expires_at_ms: 10_000,
            attempt: 1,
        };
        let first = dispatch_identity(&candidate);
        candidate.attempt = 2;
        assert_ne!(first, dispatch_identity(&candidate));
    }

    #[test]
    fn callback_tokens_are_high_entropy_url_safe_values() {
        let first = callback_token().expect("first token");
        let second = callback_token().expect("second token");
        assert_ne!(first, second);
        assert_eq!(first.len(), 43);
        assert!(
            first
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        );
    }

    #[test]
    fn source_region_selects_one_exact_container_class() {
        assert_eq!(
            container_binding("aws:ap-northeast-1").expect("APAC"),
            "CATALOG_SCAN_CONTAINER_APAC"
        );
        assert_eq!(
            container_binding("aws:us-east-1").expect("ENAM"),
            "CATALOG_SCAN_CONTAINER_ENAM"
        );
        assert!(container_binding("aws:eu-west-1").is_err());
    }
}
