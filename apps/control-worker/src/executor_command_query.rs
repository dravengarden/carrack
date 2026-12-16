//! Bounded operator projection of durable executor command state.

use serde::{Deserialize, Serialize};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

use crate::http::{error_response, no_store_headers};

const DEFAULT_LIMIT: u8 = 50;
const MAX_LIMIT: u8 = 100;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Deserialize, Serialize)]
struct CommandRow {
    command_id: String,
    sequence: u64,
    command_kind: String,
    command_schema: u64,
    resource_generation: Option<u64>,
    state: String,
    not_before_ms: u64,
    expires_at_ms: u64,
    created_at_ms: u64,
    created_by: String,
    audit_reason: String,
    accepted_at_ms: Option<u64>,
    outcome: Option<String>,
    result_schema: Option<String>,
    error_code: Option<String>,
    started_at_ms: Option<u64>,
    finished_at_ms: Option<u64>,
    result_accepted_at_ms: Option<u64>,
}

#[derive(Serialize)]
struct CommandPage {
    schema: &'static str,
    executor_id: String,
    executor_generation: u64,
    after: u64,
    through: u64,
    limit: u8,
    state: Option<String>,
    commands: Vec<CommandRow>,
}

fn valid_identifier(value: &str) -> bool {
    (3..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn valid_state(value: &str) -> bool {
    matches!(
        value,
        "queued"
            | "delivered"
            | "accepted"
            | "running"
            | "succeeded"
            | "failed"
            | "rejected"
            | "expired"
            | "cancelled"
    )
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

struct Query {
    executor_id: String,
    generation: u64,
    after: u64,
    limit: u8,
    state: Option<String>,
}

fn parse_query(request: &Request) -> Result<Option<Query>> {
    let url = request.url()?;
    let mut executor_id = None;
    let mut generation = None;
    let mut after = None;
    let mut limit = None;
    let mut state = None;
    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "executor_id" if executor_id.is_none() => executor_id = Some(value.into_owned()),
            "generation" if generation.is_none() => generation = value.parse::<u64>().ok(),
            "after" if after.is_none() => after = value.parse::<u64>().ok(),
            "limit" if limit.is_none() => limit = value.parse::<u8>().ok(),
            "state" if state.is_none() => state = Some(value.into_owned()),
            _ => return Ok(None),
        }
    }
    let Some(executor_id) = executor_id else {
        return Ok(None);
    };
    let Some(generation) = generation else {
        return Ok(None);
    };
    let after = after.unwrap_or(0);
    let limit = limit.unwrap_or(DEFAULT_LIMIT);
    if !valid_identifier(&executor_id)
        || generation == 0
        || generation > MAX_D1_SAFE_INTEGER
        || after > MAX_D1_SAFE_INTEGER
        || !(1..=MAX_LIMIT).contains(&limit)
        || state.as_deref().is_some_and(|value| !valid_state(value))
    {
        return Ok(None);
    }
    Ok(Some(Query {
        executor_id,
        generation,
        after,
        limit,
        state,
    }))
}

/// List one exact executor generation's command state without payload bodies.
///
/// # Errors
///
/// Returns a Workers runtime error for URL parsing, D1, or serialization.
pub async fn list(request: &Request, database: &D1Database) -> Result<Response> {
    let Some(query) = parse_query(request)? else {
        return error_response(
            "invalid_executor_command_query",
            "Executor command query is invalid",
            400,
        );
    };
    let sql = if query.state.is_some() {
        "SELECT c.command_id, c.sequence, c.command_kind, c.command_schema,
                c.resource_generation, c.state, c.not_before_ms, c.expires_at_ms,
                c.created_at_ms, c.created_by, c.audit_reason, c.accepted_at_ms,
                r.outcome, r.result_schema,
                json_extract(r.result_json, '$.code') AS error_code,
                r.started_at_ms, r.finished_at_ms,
                r.accepted_at_ms AS result_accepted_at_ms
           FROM agent_commands c LEFT JOIN command_results r USING (command_id)
          WHERE c.executor_id = ?1 AND c.executor_generation = ?2
            AND c.sequence > ?3 AND c.state = ?5
          ORDER BY c.sequence LIMIT ?4"
    } else {
        "SELECT c.command_id, c.sequence, c.command_kind, c.command_schema,
                c.resource_generation, c.state, c.not_before_ms, c.expires_at_ms,
                c.created_at_ms, c.created_by, c.audit_reason, c.accepted_at_ms,
                r.outcome, r.result_schema,
                json_extract(r.result_json, '$.code') AS error_code,
                r.started_at_ms, r.finished_at_ms,
                r.accepted_at_ms AS result_accepted_at_ms
           FROM agent_commands c LEFT JOIN command_results r USING (command_id)
          WHERE c.executor_id = ?1 AND c.executor_generation = ?2
            AND c.sequence > ?3
          ORDER BY c.sequence LIMIT ?4"
    };
    let mut bindings = vec![
        JsValue::from_str(&query.executor_id),
        value_u64(query.generation)?,
        value_u64(query.after)?,
        value_u64(u64::from(query.limit))?,
    ];
    if let Some(state) = &query.state {
        bindings.push(JsValue::from_str(state));
    }
    let commands = database
        .prepare(sql)
        .bind(&bindings)?
        .all()
        .await?
        .results::<CommandRow>()?;
    let through = commands
        .last()
        .map_or(query.after, |command| command.sequence);
    Ok(Response::from_json(&CommandPage {
        schema: "carrack-executor-command-page/v1",
        executor_id: query.executor_id,
        executor_generation: query.generation,
        after: query.after,
        through,
        limit: query.limit,
        state: query.state,
        commands,
    })?
    .with_headers(no_store_headers()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn states_and_identifiers_are_closed() {
        assert!(valid_identifier("tokyo-recorder-1"));
        assert!(!valid_identifier("../tokyo"));
        assert!(valid_state("rejected"));
        assert!(!valid_state("unknown"));
    }
}
