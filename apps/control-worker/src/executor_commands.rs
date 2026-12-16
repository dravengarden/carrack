//! Signed, sequential, durable executor command delivery.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

use crate::executor_auth::{ExecutorAuthResult, verify_executor_request};
use crate::http::{ExecutorCommandRoute, error_response, no_store_headers};

const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const DEFAULT_PAGE_LIMIT: u8 = 20;
const MAX_PAGE_LIMIT: u8 = 50;

#[derive(Clone, Deserialize, Serialize)]
struct CommandRow {
    command_id: String,
    sequence: u64,
    command_kind: String,
    command_schema: u64,
    payload_json: String,
    payload_sha256_hex: String,
    resource_generation: Option<u64>,
    state: String,
    not_before_ms: u64,
    expires_at_ms: u64,
    created_at_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AcceptBody {
    sequence: u64,
    payload_sha256_hex: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResultBody {
    sequence: u64,
    payload_sha256_hex: String,
    outcome: String,
    result_schema: String,
    result: Value,
    started_at_ms: u64,
    finished_at_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObserveResult {
    observation_schema: u8,
    agent_release_sha256_hex: String,
    role: String,
    capabilities_digest_hex: String,
    local_state: String,
    agent_clock_ms: u64,
    uptime_ms: u64,
    spool_used_bytes: u64,
    spool_limit_bytes: u64,
    receipt_outbox_files: u64,
    oldest_receipt_age_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommandErrorResult {
    error_schema: u8,
    code: String,
    message: String,
    retryable: bool,
}

#[derive(Serialize)]
struct CommandPage {
    schema: &'static str,
    executor_id: String,
    executor_generation: u64,
    after: u64,
    through: u64,
    page_root_hex: String,
    commands: Vec<CommandRow>,
}

#[derive(Serialize)]
struct CommandAcceptance {
    schema: &'static str,
    #[serde(rename = "acceptance_id")]
    id: String,
    command_id: String,
    executor_id: String,
    executor_generation: u64,
    sequence: u64,
    payload_sha256_hex: String,
    accepted_at_ms: u64,
}

#[derive(Serialize)]
struct CommandResultAcceptance {
    schema: &'static str,
    result_id: String,
    command_id: String,
    executor_id: String,
    executor_generation: u64,
    sequence: u64,
    outcome: String,
    result_sha256_hex: String,
    accepted_at_ms: u64,
}

#[derive(Deserialize)]
struct AcceptedRow {
    executor_id: String,
    executor_generation: u64,
    sequence: u64,
    payload_sha256_hex: String,
    state: String,
    accepted_at_ms: Option<u64>,
    expires_at_ms: u64,
}

#[derive(Deserialize)]
struct ResultCommandRow {
    executor_id: String,
    executor_generation: u64,
    sequence: u64,
    command_kind: String,
    command_schema: u64,
    payload_sha256_hex: String,
    state: String,
    not_before_ms: u64,
    expires_at_ms: u64,
    authoritative_capabilities_digest_hex: String,
}

#[derive(Deserialize)]
struct StoredResultRow {
    executor_id: String,
    executor_generation: u64,
    sequence: u64,
    payload_sha256_hex: String,
    outcome: String,
    result_schema: String,
    result_sha256_hex: String,
    started_at_ms: u64,
    finished_at_ms: u64,
    accepted_at_ms: u64,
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

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn valid_identifier(value: &str) -> bool {
    (3..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn valid_observe_result(result: &ObserveResult) -> bool {
    result.observation_schema == 1
        && valid_digest(&result.agent_release_sha256_hex)
        && valid_identifier(&result.role)
        && valid_digest(&result.capabilities_digest_hex)
        && matches!(
            result.local_state.as_str(),
            "active" | "degraded" | "draining"
        )
        && result.spool_limit_bytes > 0
        && result.uptime_ms <= MAX_D1_SAFE_INTEGER
        && result.spool_used_bytes <= MAX_D1_SAFE_INTEGER
        && result.receipt_outbox_files <= MAX_D1_SAFE_INTEGER
        && result.oldest_receipt_age_ms <= MAX_D1_SAFE_INTEGER
}

fn valid_error_result(result: &CommandErrorResult, outcome: &str) -> bool {
    result.error_schema == 1
        && valid_identifier(&result.code)
        && !result.message.is_empty()
        && result.message.len() <= 512
        && !result.message.chars().any(char::is_control)
        && (outcome == "failed" || !result.retryable)
}

fn expected_result_schema(outcome: &str) -> Option<&'static str> {
    match outcome {
        "succeeded" => Some("carrack.executor.observe-result/v1"),
        "failed" => Some("carrack.executor.command-failure/v1"),
        "rejected" => Some("carrack.executor.command-rejection/v1"),
        _ => None,
    }
}

fn parse_page(request: &Request) -> Result<Option<(u64, u8)>> {
    let url = request.url()?;
    let mut after = None;
    let mut limit = None;
    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "after" if after.is_none() => after = value.parse::<u64>().ok(),
            "limit" if limit.is_none() => limit = value.parse::<u8>().ok(),
            _ => return Ok(None),
        }
    }
    let after = after.unwrap_or(0);
    let limit = limit.unwrap_or(DEFAULT_PAGE_LIMIT);
    Ok(
        (after <= MAX_D1_SAFE_INTEGER && (1..=MAX_PAGE_LIMIT).contains(&limit))
            .then_some((after, limit)),
    )
}

fn append_field(hasher: &mut Sha256, value: &[u8]) {
    hasher.update((value.len() as u64).to_be_bytes());
    hasher.update(value);
}

fn page_root(executor_id: &str, generation: u64, after: u64, commands: &[CommandRow]) -> String {
    let mut hasher = Sha256::new();
    append_field(&mut hasher, b"carrack-agent-command-page-v1");
    append_field(&mut hasher, executor_id.as_bytes());
    hasher.update(generation.to_be_bytes());
    hasher.update(after.to_be_bytes());
    hasher.update((commands.len() as u64).to_be_bytes());
    for command in commands {
        hasher.update(command.sequence.to_be_bytes());
        append_field(&mut hasher, command.command_id.as_bytes());
        append_field(&mut hasher, command.command_kind.as_bytes());
        hasher.update(command.command_schema.to_be_bytes());
        append_field(&mut hasher, command.payload_sha256_hex.as_bytes());
        match command.resource_generation {
            Some(generation) => {
                hasher.update([1]);
                hasher.update(generation.to_be_bytes());
            }
            None => hasher.update([0]),
        }
        hasher.update(command.not_before_ms.to_be_bytes());
        hasher.update(command.expires_at_ms.to_be_bytes());
        hasher.update(command.created_at_ms.to_be_bytes());
    }
    hex::encode(hasher.finalize())
}

fn acceptance_id(
    command_id: &str,
    executor_id: &str,
    generation: u64,
    sequence: u64,
    digest: &str,
) -> String {
    let mut hasher = Sha256::new();
    append_field(&mut hasher, b"carrack-command-acceptance-v1");
    append_field(&mut hasher, command_id.as_bytes());
    append_field(&mut hasher, executor_id.as_bytes());
    hasher.update(generation.to_be_bytes());
    hasher.update(sequence.to_be_bytes());
    append_field(&mut hasher, digest.as_bytes());
    format!("command_accept_{}", &hex::encode(hasher.finalize())[..40])
}

fn result_id(command_id: &str, result_sha256_hex: &str) -> String {
    let mut hasher = Sha256::new();
    append_field(&mut hasher, b"carrack-command-result-v1");
    append_field(&mut hasher, command_id.as_bytes());
    append_field(&mut hasher, result_sha256_hex.as_bytes());
    format!("command_result_{}", &hex::encode(hasher.finalize())[..40])
}

fn json_response(value: &impl Serialize, status: u16) -> Result<Response> {
    Ok(Response::from_json(value)?
        .with_status(status)
        .with_headers(no_store_headers()?))
}

async fn list(
    request: &Request,
    database: &D1Database,
    executor_id: String,
    generation: u64,
) -> Result<Response> {
    let Some((after, limit)) = parse_page(request)? else {
        return error_response("invalid_command_page", "Invalid command page query", 400);
    };
    let commands = database
        .prepare(
            "SELECT command_id, sequence, command_kind, command_schema,
                    payload_json, payload_sha256_hex, resource_generation,
                    state, not_before_ms, expires_at_ms, created_at_ms
               FROM agent_commands
              WHERE executor_id = ?1 AND executor_generation = ?2
                AND sequence > ?3
              ORDER BY sequence
              LIMIT ?4",
        )
        .bind(&[
            JsValue::from_str(&executor_id),
            value_u64(generation)?,
            value_u64(after)?,
            value_u64(u64::from(limit))?,
        ])?
        .all()
        .await?
        .results::<CommandRow>()?;
    if commands
        .iter()
        .zip(after.saturating_add(1)..)
        .any(|(command, expected)| command.sequence != expected)
    {
        return error_response(
            "command_sequence_gap",
            "The durable command sequence contains a gap",
            409,
        );
    }
    let through = commands.last().map_or(after, |command| command.sequence);
    let root = page_root(&executor_id, generation, after, &commands);
    json_response(
        &CommandPage {
            schema: "carrack-agent-command-page/v1",
            executor_id,
            executor_generation: generation,
            after,
            through,
            page_root_hex: root,
            commands,
        },
        200,
    )
}

#[expect(
    clippy::too_many_lines,
    reason = "acceptance keeps validation, one conditional transition, immutable evidence, and replay response together"
)]
async fn accept(
    database: &D1Database,
    command_id: String,
    executor_id: String,
    generation: u64,
    body: &str,
    now_ms: u64,
) -> Result<Response> {
    let Ok(body) = serde_json::from_str::<AcceptBody>(body) else {
        return error_response(
            "invalid_command_acceptance",
            "Invalid command acceptance",
            400,
        );
    };
    if body.sequence == 0
        || body.sequence > MAX_D1_SAFE_INTEGER
        || !valid_digest(&body.payload_sha256_hex)
    {
        return error_response(
            "invalid_command_acceptance",
            "Invalid command acceptance",
            400,
        );
    }
    let row = database
        .prepare(
            "SELECT executor_id, executor_generation, sequence, payload_sha256_hex,
                    state, accepted_at_ms, expires_at_ms
               FROM agent_commands WHERE command_id = ?1",
        )
        .bind(&[JsValue::from_str(&command_id)])?
        .first::<AcceptedRow>(None)
        .await?;
    let Some(row) = row else {
        return error_response("command_not_found", "Command does not exist", 404);
    };
    if row.executor_id != executor_id
        || row.executor_generation != generation
        || row.sequence != body.sequence
        || row.payload_sha256_hex != body.payload_sha256_hex
    {
        return error_response(
            "command_acceptance_conflict",
            "Command identity or generation does not match",
            409,
        );
    }
    let accepted_at_ms =
        if matches!(row.state.as_str(), "queued" | "delivered") && now_ms < row.expires_at_ms {
            let evidence = hex::encode(Sha256::digest(format!(
                "{command_id}\n{executor_id}\n{generation}\n{}\n{}",
                body.sequence, body.payload_sha256_hex
            )));
            let event_id = format!(
                "command_event_{}",
                &hex::encode(Sha256::digest(format!("{evidence}\naccepted")))[..40]
            );
            database
                .batch(vec![
                    database
                        .prepare(
                            "UPDATE agent_commands
                            SET state = 'accepted', accepted_at_ms = ?1
                          WHERE command_id = ?2 AND state IN ('queued', 'delivered')
                            AND expires_at_ms > ?1",
                        )
                        .bind(&[value_u64(now_ms)?, JsValue::from_str(&command_id)])?,
                    database
                        .prepare(
                            "INSERT OR IGNORE INTO command_events
                         (command_event_id, command_id, executor_id, executor_generation,
                          sequence, event_kind, event_at_ms, actor, evidence_sha256_hex)
                         SELECT ?1, ?2, ?3, ?4, ?5, 'accepted', ?6, ?3, ?7
                           FROM agent_commands
                          WHERE command_id = ?2 AND state = 'accepted'
                            AND accepted_at_ms = ?6",
                        )
                        .bind(&[
                            JsValue::from_str(&event_id),
                            JsValue::from_str(&command_id),
                            JsValue::from_str(&executor_id),
                            value_u64(generation)?,
                            value_u64(body.sequence)?,
                            value_u64(now_ms)?,
                            JsValue::from_str(&evidence),
                        ])?,
                ])
                .await?;
            let accepted = database
                .prepare(
                    "SELECT accepted_at_ms FROM agent_commands
                  WHERE command_id = ?1 AND state = 'accepted'",
                )
                .bind(&[JsValue::from_str(&command_id)])?
                .first::<AcceptedAtRow>(None)
                .await?;
            let Some(accepted) = accepted else {
                return error_response(
                    "command_acceptance_conflict",
                    "Command state changed concurrently",
                    409,
                );
            };
            accepted.accepted_at_ms
        } else if row.state == "accepted" {
            row.accepted_at_ms.ok_or_else(|| {
                worker::Error::RustError("accepted command lacks acceptance time".to_owned())
            })?
        } else {
            return error_response(
                "command_acceptance_conflict",
                "Command is no longer acceptable",
                409,
            );
        };
    json_response(
        &CommandAcceptance {
            schema: "carrack-agent-command-acceptance/v1",
            id: acceptance_id(
                &command_id,
                &executor_id,
                generation,
                body.sequence,
                &body.payload_sha256_hex,
            ),
            command_id,
            executor_id,
            executor_generation: generation,
            sequence: body.sequence,
            payload_sha256_hex: body.payload_sha256_hex,
            accepted_at_ms,
        },
        200,
    )
}

#[expect(
    clippy::too_many_lines,
    reason = "running acknowledgement keeps its conditional D1 transition and replay evidence together"
)]
async fn mark_running(
    database: &D1Database,
    command_id: String,
    executor_id: String,
    generation: u64,
    body: &str,
    now_ms: u64,
) -> Result<Response> {
    let Ok(body) = serde_json::from_str::<AcceptBody>(body) else {
        return error_response("invalid_command_running", "Invalid running report", 400);
    };
    if body.sequence == 0
        || body.sequence > MAX_D1_SAFE_INTEGER
        || !valid_digest(&body.payload_sha256_hex)
    {
        return error_response("invalid_command_running", "Invalid running report", 400);
    }
    let evidence = hex::encode(Sha256::digest(format!(
        "{command_id}\n{executor_id}\n{generation}\n{}\n{}",
        body.sequence, body.payload_sha256_hex
    )));
    let event_id = format!(
        "command_event_{}",
        &hex::encode(Sha256::digest(format!("{evidence}\nrunning")))[..40]
    );
    database
        .batch(vec![
            database
                .prepare(
                    "UPDATE agent_commands SET state = 'running'
                      WHERE command_id = ?1 AND executor_id = ?2
                        AND executor_generation = ?3 AND sequence = ?4
                        AND payload_sha256_hex = ?5 AND state = 'accepted'
                        AND expires_at_ms > ?6",
                )
                .bind(&[
                    JsValue::from_str(&command_id),
                    JsValue::from_str(&executor_id),
                    value_u64(generation)?,
                    value_u64(body.sequence)?,
                    JsValue::from_str(&body.payload_sha256_hex),
                    value_u64(now_ms)?,
                ])?,
            database
                .prepare(
                    "INSERT OR IGNORE INTO command_events
                     (command_event_id, command_id, executor_id, executor_generation,
                      sequence, event_kind, event_at_ms, actor, evidence_sha256_hex)
                     SELECT ?1, ?2, ?3, ?4, ?5, 'running', ?6, ?3, ?7
                       FROM agent_commands
                      WHERE command_id = ?2 AND executor_id = ?3
                        AND executor_generation = ?4 AND sequence = ?5
                        AND payload_sha256_hex = ?8 AND state = 'running'",
                )
                .bind(&[
                    JsValue::from_str(&event_id),
                    JsValue::from_str(&command_id),
                    JsValue::from_str(&executor_id),
                    value_u64(generation)?,
                    value_u64(body.sequence)?,
                    value_u64(now_ms)?,
                    JsValue::from_str(&evidence),
                    JsValue::from_str(&body.payload_sha256_hex),
                ])?,
        ])
        .await?;
    let row = database
        .prepare(
            "SELECT executor_id, executor_generation, sequence, payload_sha256_hex,
                    state, accepted_at_ms, expires_at_ms
               FROM agent_commands WHERE command_id = ?1",
        )
        .bind(&[JsValue::from_str(&command_id)])?
        .first::<AcceptedRow>(None)
        .await?;
    let Some(row) = row else {
        return error_response("command_not_found", "Command does not exist", 404);
    };
    if row.executor_id != executor_id
        || row.executor_generation != generation
        || row.sequence != body.sequence
        || row.payload_sha256_hex != body.payload_sha256_hex
        || row.state != "running"
    {
        return error_response(
            "command_running_conflict",
            "Command is not eligible to run",
            409,
        );
    }
    json_response(
        &CommandAcceptance {
            schema: "carrack-agent-command-running-acceptance/v1",
            id: acceptance_id(
                &command_id,
                &executor_id,
                generation,
                body.sequence,
                &body.payload_sha256_hex,
            ),
            command_id,
            executor_id,
            executor_generation: generation,
            sequence: body.sequence,
            payload_sha256_hex: body.payload_sha256_hex,
            accepted_at_ms: row
                .accepted_at_ms
                .ok_or_else(|| worker::Error::RustError("running command lacks time".to_owned()))?,
        },
        200,
    )
}

#[derive(Deserialize)]
struct AcceptedAtRow {
    accepted_at_ms: u64,
}

fn result_response(command_id: String, row: &StoredResultRow) -> Result<CommandResultAcceptance> {
    if expected_result_schema(&row.outcome) != Some(row.result_schema.as_str()) {
        return Err(worker::Error::RustError(
            "stored command result schema is invalid".to_owned(),
        ));
    }
    Ok(CommandResultAcceptance {
        schema: "carrack-agent-command-result-acceptance/v1",
        result_id: result_id(&command_id, &row.result_sha256_hex),
        command_id,
        executor_id: row.executor_id.clone(),
        executor_generation: row.executor_generation,
        sequence: row.sequence,
        outcome: row.outcome.clone(),
        result_sha256_hex: row.result_sha256_hex.clone(),
        accepted_at_ms: row.accepted_at_ms,
    })
}

async fn stored_result(database: &D1Database, command_id: &str) -> Result<Option<StoredResultRow>> {
    database
        .prepare(
            "SELECT executor_id, executor_generation, sequence, payload_sha256_hex,
                    outcome, result_schema, result_sha256_hex, started_at_ms,
                    finished_at_ms, accepted_at_ms
               FROM command_results WHERE command_id = ?1",
        )
        .bind(&[JsValue::from_str(command_id)])?
        .first::<StoredResultRow>(None)
        .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "the terminal result is bound to every immutable command identity field"
)]
async fn persist_error_result(
    database: &D1Database,
    command_id: &str,
    executor_id: &str,
    generation: u64,
    input: &ResultBody,
    result_json: &str,
    result_sha256_hex: &str,
    now_ms: u64,
) -> Result<Response> {
    let evidence = hex::encode(Sha256::digest(format!(
        "{command_id}\n{executor_id}\n{generation}\n{}\n{result_sha256_hex}",
        input.sequence
    )));
    let event_id = format!(
        "command_event_{}",
        &hex::encode(Sha256::digest(format!("{evidence}\n{}", input.outcome)))[..40]
    );
    database
        .batch(vec![
            database
                .prepare(
                    "INSERT INTO command_results
                     (command_id, executor_id, executor_generation, sequence,
                      payload_sha256_hex, outcome, result_schema, result_json,
                      result_sha256_hex, started_at_ms, finished_at_ms, accepted_at_ms)
                     SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12
                       FROM agent_commands
                      WHERE command_id = ?1 AND state IN ('accepted', 'running')",
                )
                .bind(&[
                    JsValue::from_str(command_id),
                    JsValue::from_str(executor_id),
                    value_u64(generation)?,
                    value_u64(input.sequence)?,
                    JsValue::from_str(&input.payload_sha256_hex),
                    JsValue::from_str(&input.outcome),
                    JsValue::from_str(&input.result_schema),
                    JsValue::from_str(result_json),
                    JsValue::from_str(result_sha256_hex),
                    value_u64(input.started_at_ms)?,
                    value_u64(input.finished_at_ms)?,
                    value_u64(now_ms)?,
                ])?,
            database
                .prepare(
                    "UPDATE agent_commands SET state = ?2
                      WHERE command_id = ?1 AND state IN ('accepted', 'running')
                        AND EXISTS (
                          SELECT 1 FROM command_results r
                           WHERE r.command_id = ?1 AND r.result_sha256_hex = ?3
                             AND r.outcome = ?2
                        )",
                )
                .bind(&[
                    JsValue::from_str(command_id),
                    JsValue::from_str(&input.outcome),
                    JsValue::from_str(result_sha256_hex),
                ])?,
            database
                .prepare(
                    "INSERT INTO command_events
                     (command_event_id, command_id, executor_id, executor_generation,
                      sequence, event_kind, event_at_ms, actor, evidence_sha256_hex)
                     SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?3, ?8
                      WHERE EXISTS (
                        SELECT 1 FROM agent_commands c
                        JOIN command_results r USING (command_id)
                         WHERE c.command_id = ?2 AND c.state = ?6
                           AND r.result_sha256_hex = ?9 AND r.outcome = ?6
                      )",
                )
                .bind(&[
                    JsValue::from_str(&event_id),
                    JsValue::from_str(command_id),
                    JsValue::from_str(executor_id),
                    value_u64(generation)?,
                    value_u64(input.sequence)?,
                    JsValue::from_str(&input.outcome),
                    value_u64(now_ms)?,
                    JsValue::from_str(&evidence),
                    JsValue::from_str(result_sha256_hex),
                ])?,
        ])
        .await?;
    let Some(stored) = stored_result(database, command_id).await? else {
        return error_response(
            "command_result_conflict",
            "Command state changed concurrently",
            409,
        );
    };
    json_response(&result_response(command_id.to_owned(), &stored)?, 200)
}

#[expect(
    clippy::too_many_lines,
    reason = "typed result validation and its atomic terminal transition remain visible together"
)]
async fn submit_result(
    database: &D1Database,
    command_id: String,
    executor_id: String,
    generation: u64,
    body: &str,
    now_ms: u64,
) -> Result<Response> {
    let Ok(input) = serde_json::from_str::<ResultBody>(body) else {
        return error_response("invalid_command_result", "Invalid command result", 400);
    };
    if input.sequence == 0
        || input.sequence > MAX_D1_SAFE_INTEGER
        || !valid_digest(&input.payload_sha256_hex)
        || expected_result_schema(&input.outcome) != Some(input.result_schema.as_str())
        || input.started_at_ms == 0
        || input.finished_at_ms < input.started_at_ms
        || input.finished_at_ms > now_ms.saturating_add(5 * 60 * 1_000)
    {
        return error_response("invalid_command_result", "Invalid command result", 400);
    }
    let observation = if input.outcome == "succeeded" {
        let Ok(observation) = serde_json::from_value::<ObserveResult>(input.result.clone()) else {
            return error_response("invalid_command_result", "Invalid command result", 400);
        };
        if !valid_observe_result(&observation)
            || now_ms.abs_diff(observation.agent_clock_ms) > 5 * 60 * 1_000
        {
            return error_response("invalid_command_result", "Invalid command result", 400);
        }
        Some(observation)
    } else {
        let Ok(error) = serde_json::from_value::<CommandErrorResult>(input.result.clone()) else {
            return error_response("invalid_command_result", "Invalid command result", 400);
        };
        if !valid_error_result(&error, &input.outcome) {
            return error_response("invalid_command_result", "Invalid command result", 400);
        }
        None
    };
    let result_json = serde_json::to_string(&input.result)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let result_sha256_hex = hex::encode(Sha256::digest(result_json.as_bytes()));
    if let Some(stored) = stored_result(database, &command_id).await? {
        if stored.executor_id != executor_id
            || stored.executor_generation != generation
            || stored.sequence != input.sequence
            || stored.payload_sha256_hex != input.payload_sha256_hex
            || stored.outcome != input.outcome
            || stored.result_schema != input.result_schema
            || stored.result_sha256_hex != result_sha256_hex
            || stored.started_at_ms != input.started_at_ms
            || stored.finished_at_ms != input.finished_at_ms
        {
            return error_response(
                "command_result_conflict",
                "Stored command result differs from replay",
                409,
            );
        }
        return json_response(&result_response(command_id, &stored)?, 200);
    }
    let command = database
        .prepare(
            "SELECT c.executor_id, c.executor_generation, c.sequence,
                    c.command_kind, c.command_schema, c.payload_sha256_hex,
                    c.state, c.not_before_ms, c.expires_at_ms,
                    e.capabilities_digest_hex
                      AS authoritative_capabilities_digest_hex
               FROM agent_commands c
               JOIN executors e ON e.executor_id = c.executor_id
                AND e.generation = c.executor_generation
              WHERE c.command_id = ?1",
        )
        .bind(&[JsValue::from_str(&command_id)])?
        .first::<ResultCommandRow>(None)
        .await?;
    let Some(command) = command else {
        return error_response("command_not_found", "Command does not exist", 404);
    };
    if command.executor_id != executor_id
        || command.executor_generation != generation
        || command.sequence != input.sequence
        || command.payload_sha256_hex != input.payload_sha256_hex
        || !matches!(command.state.as_str(), "accepted" | "running")
        || input.started_at_ms < command.not_before_ms
        || input.started_at_ms >= command.expires_at_ms
    {
        return error_response(
            "command_result_conflict",
            "Command is not eligible for this result",
            409,
        );
    }
    if input.outcome != "succeeded" {
        return persist_error_result(
            database,
            &command_id,
            &executor_id,
            generation,
            &input,
            &result_json,
            &result_sha256_hex,
            now_ms,
        )
        .await;
    }
    if command.command_kind != "executor.observe" || command.command_schema != 1 {
        return error_response(
            "command_result_conflict",
            "Succeeded result does not match a compiled command handler",
            409,
        );
    }
    let observation = observation.ok_or_else(|| {
        worker::Error::RustError("succeeded command lacks observation result".to_owned())
    })?;
    if observation.capabilities_digest_hex != command.authoritative_capabilities_digest_hex {
        return error_response(
            "executor_capabilities_mismatch",
            "Reported capabilities do not match control-plane authority",
            409,
        );
    }
    let evidence = hex::encode(Sha256::digest(format!(
        "{command_id}\n{executor_id}\n{generation}\n{}\n{result_sha256_hex}",
        input.sequence
    )));
    let event_id = format!(
        "command_event_{}",
        &hex::encode(Sha256::digest(format!("{evidence}\nsucceeded")))[..40]
    );
    let observation_id = format!("obs_{}", &result_sha256_hex[..40]);
    database
        .batch(vec![
            database
                .prepare(
                    "INSERT INTO command_results
                     (command_id, executor_id, executor_generation, sequence,
                      payload_sha256_hex, outcome, result_schema, result_json,
                      result_sha256_hex, started_at_ms, finished_at_ms, accepted_at_ms)
                     SELECT ?1, ?2, ?3, ?4, ?5, 'succeeded', ?6, ?7, ?8, ?9, ?10, ?11
                       FROM agent_commands
                      WHERE command_id = ?1 AND state IN ('accepted', 'running')",
                )
                .bind(&[
                    JsValue::from_str(&command_id),
                    JsValue::from_str(&executor_id),
                    value_u64(generation)?,
                    value_u64(input.sequence)?,
                    JsValue::from_str(&input.payload_sha256_hex),
                    JsValue::from_str(&input.result_schema),
                    JsValue::from_str(&result_json),
                    JsValue::from_str(&result_sha256_hex),
                    value_u64(input.started_at_ms)?,
                    value_u64(input.finished_at_ms)?,
                    value_u64(now_ms)?,
                ])?,
            database
                .prepare(
                    "INSERT INTO executor_observations_latest
                     (executor_id, executor_generation, observation_id, observation_schema,
                      agent_release_sha256_hex, role, capabilities_digest_hex, local_state,
                      agent_clock_ms, uptime_ms, spool_used_bytes, spool_limit_bytes,
                      receipt_outbox_files, oldest_receipt_age_ms, observed_at_ms)
                     SELECT ?1, ?2, ?3, 1, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11,
                            ?12, ?13, ?14
                       FROM agent_commands
                      WHERE command_id = ?15 AND state IN ('accepted', 'running')
                     ON CONFLICT(executor_id) DO UPDATE SET
                      executor_generation = excluded.executor_generation,
                      observation_id = excluded.observation_id,
                      agent_release_sha256_hex = excluded.agent_release_sha256_hex,
                      role = excluded.role,
                      capabilities_digest_hex = excluded.capabilities_digest_hex,
                      local_state = excluded.local_state,
                      agent_clock_ms = excluded.agent_clock_ms,
                      uptime_ms = excluded.uptime_ms,
                      spool_used_bytes = excluded.spool_used_bytes,
                      spool_limit_bytes = excluded.spool_limit_bytes,
                      receipt_outbox_files = excluded.receipt_outbox_files,
                      oldest_receipt_age_ms = excluded.oldest_receipt_age_ms,
                      observed_at_ms = excluded.observed_at_ms",
                )
                .bind(&[
                    JsValue::from_str(&executor_id),
                    value_u64(generation)?,
                    JsValue::from_str(&observation_id),
                    JsValue::from_str(&observation.agent_release_sha256_hex),
                    JsValue::from_str(&observation.role),
                    JsValue::from_str(&observation.capabilities_digest_hex),
                    JsValue::from_str(&observation.local_state),
                    value_u64(observation.agent_clock_ms)?,
                    value_u64(observation.uptime_ms)?,
                    value_u64(observation.spool_used_bytes)?,
                    value_u64(observation.spool_limit_bytes)?,
                    value_u64(observation.receipt_outbox_files)?,
                    value_u64(observation.oldest_receipt_age_ms)?,
                    value_u64(now_ms)?,
                    JsValue::from_str(&command_id),
                ])?,
            database
                .prepare(
                    "UPDATE executors
                        SET last_observed_at_ms = ?1, updated_at_ms = ?1
                      WHERE executor_id = ?2 AND generation = ?3
                        AND status IN ('ready', 'draining')
                        AND capabilities_digest_hex = ?4
                        AND EXISTS (
                          SELECT 1 FROM executor_observations_latest o
                           WHERE o.executor_id = ?2 AND o.executor_generation = ?3
                             AND o.observation_id = ?5 AND o.observed_at_ms = ?1
                        )",
                )
                .bind(&[
                    value_u64(now_ms)?,
                    JsValue::from_str(&executor_id),
                    value_u64(generation)?,
                    JsValue::from_str(&observation.capabilities_digest_hex),
                    JsValue::from_str(&observation_id),
                ])?,
            database
                .prepare(
                    "UPDATE agent_commands SET state = 'succeeded'
                      WHERE command_id = ?1 AND state IN ('accepted', 'running')
                        AND EXISTS (
                          SELECT 1 FROM command_results r
                           WHERE r.command_id = ?1 AND r.result_sha256_hex = ?2
                        )",
                )
                .bind(&[
                    JsValue::from_str(&command_id),
                    JsValue::from_str(&result_sha256_hex),
                ])?,
            database
                .prepare(
                    "INSERT INTO command_events
                     (command_event_id, command_id, executor_id, executor_generation,
                      sequence, event_kind, event_at_ms, actor, evidence_sha256_hex)
                     SELECT ?1, ?2, ?3, ?4, ?5, 'succeeded', ?6, ?3, ?7
                      WHERE EXISTS (
                        SELECT 1 FROM agent_commands c
                        JOIN command_results r USING (command_id)
                         WHERE c.command_id = ?2 AND c.state = 'succeeded'
                           AND r.result_sha256_hex = ?8
                      )",
                )
                .bind(&[
                    JsValue::from_str(&event_id),
                    JsValue::from_str(&command_id),
                    JsValue::from_str(&executor_id),
                    value_u64(generation)?,
                    value_u64(input.sequence)?,
                    value_u64(now_ms)?,
                    JsValue::from_str(&evidence),
                    JsValue::from_str(&result_sha256_hex),
                ])?,
        ])
        .await?;
    let Some(stored) = stored_result(database, &command_id).await? else {
        return error_response(
            "command_result_conflict",
            "Command result transition lost its precondition",
            409,
        );
    };
    json_response(&result_response(command_id, &stored)?, 200)
}

/// Authenticate and serve one executor command-log operation.
pub async fn signed(
    request: &mut Request,
    database: &D1Database,
    route: ExecutorCommandRoute,
    now_ms: u64,
) -> Result<Response> {
    let auth = verify_executor_request(request, database, now_ms).await?;
    let ExecutorAuthResult::Authenticated(auth) = auth else {
        return error_response("unauthorized", "Valid executor signature required", 401);
    };
    let route_executor = match &route {
        ExecutorCommandRoute::List(value)
        | ExecutorCommandRoute::Accept {
            executor_id: value, ..
        }
        | ExecutorCommandRoute::Running {
            executor_id: value, ..
        }
        | ExecutorCommandRoute::Result {
            executor_id: value, ..
        } => value,
    };
    if route_executor != &auth.executor_id {
        return error_response(
            "executor_identity_mismatch",
            "Signed executor does not own this command log",
            403,
        );
    }
    match route {
        ExecutorCommandRoute::List(executor_id) => {
            if !auth.body.is_empty() {
                return error_response("invalid_command_page", "GET body must be empty", 400);
            }
            list(request, database, executor_id, auth.executor_generation).await
        }
        ExecutorCommandRoute::Accept {
            executor_id,
            command_id,
        } => {
            accept(
                database,
                command_id,
                executor_id,
                auth.executor_generation,
                &auth.body,
                now_ms,
            )
            .await
        }
        ExecutorCommandRoute::Running {
            executor_id,
            command_id,
        } => {
            mark_running(
                database,
                command_id,
                executor_id,
                auth.executor_generation,
                &auth.body,
                now_ms,
            )
            .await
        }
        ExecutorCommandRoute::Result {
            executor_id,
            command_id,
        } => {
            submit_result(
                database,
                command_id,
                executor_id,
                auth.executor_generation,
                &auth.body,
                now_ms,
            )
            .await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn command(sequence: u64, id: &str, digest: &str) -> CommandRow {
        CommandRow {
            command_id: id.to_owned(),
            sequence,
            command_kind: "executor.observe".to_owned(),
            command_schema: 1,
            payload_json: "{}".to_owned(),
            payload_sha256_hex: digest.to_owned(),
            resource_generation: None,
            state: "queued".to_owned(),
            not_before_ms: 1,
            expires_at_ms: 2,
            created_at_ms: 1,
        }
    }

    #[test]
    fn page_root_binds_order_cursor_and_payload() {
        let digest_a = "a".repeat(64);
        let digest_b = "b".repeat(64);
        let commands = vec![
            command(8, "cmd_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", &digest_a),
            command(9, "cmd_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", &digest_b),
        ];
        let root = page_root("hawk", 3, 7, &commands);
        assert_eq!(root.len(), 64);
        assert_ne!(root, page_root("hawk", 3, 6, &commands));
        assert_ne!(root, page_root("hawk", 4, 7, &commands));
        let mut changed_kind = commands.clone();
        changed_kind[0].command_kind = "executor.repair".to_owned();
        assert_ne!(root, page_root("hawk", 3, 7, &changed_kind));
        let reversed = commands.into_iter().rev().collect::<Vec<_>>();
        assert_ne!(root, page_root("hawk", 3, 7, &reversed));
    }

    #[test]
    fn acceptance_identity_is_stable_and_evidence_bound() {
        let digest = "c".repeat(64);
        let id = acceptance_id(
            "cmd_cccccccccccccccccccccccccccccccccccccccc",
            "hawk",
            2,
            4,
            &digest,
        );
        assert_eq!(id.len(), "command_accept_".len() + 40);
        assert_eq!(
            id,
            acceptance_id(
                "cmd_cccccccccccccccccccccccccccccccccccccccc",
                "hawk",
                2,
                4,
                &digest,
            )
        );
        assert_ne!(
            id,
            acceptance_id(
                "cmd_cccccccccccccccccccccccccccccccccccccccc",
                "hawk",
                2,
                5,
                &digest,
            )
        );
    }
}
