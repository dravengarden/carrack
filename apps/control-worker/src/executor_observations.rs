//! Signed latest executor observation ingestion.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

use crate::executor_auth::{ExecutorAuthMode, ExecutorAuthResult, verify_executor_request};
use crate::http::{error_response, no_store_headers};

const MAX_CLOCK_SKEW_MS: u64 = 5 * 60 * 1_000;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const UPSERT_OBSERVATION_SQL: &str = "
    INSERT INTO executor_observations_latest
    (executor_id, executor_generation, observation_id, observation_schema,
     agent_release_sha256_hex, role, capabilities_digest_hex, local_state,
     agent_clock_ms, uptime_ms, spool_used_bytes, spool_limit_bytes,
     receipt_outbox_files, oldest_receipt_age_ms, observed_at_ms)
    SELECT ?1, ?2, ?3, 1, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14
     WHERE EXISTS (
       SELECT 1 FROM executors e
       JOIN executor_keys k ON k.executor_id = e.executor_id
        AND k.executor_generation = e.generation
      WHERE e.executor_id = ?1 AND e.generation = ?2
        AND e.status IN ('ready', 'draining', 'offline') AND k.state = 'active'
        AND e.capabilities_digest_hex = ?6
     )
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
     observed_at_ms = excluded.observed_at_ms";
const UPDATE_EXECUTOR_SQL: &str = "
    UPDATE executors
       SET last_observed_at_ms = ?3, updated_at_ms = ?3,
           status = CASE
             WHEN ?4 = 'draining' THEN 'draining'
             WHEN status = 'offline' THEN 'ready'
             ELSE status
           END
     WHERE executor_id = ?1 AND generation = ?2
       AND status IN ('ready', 'draining', 'offline')
       AND capabilities_digest_hex = ?5
       AND EXISTS (
         SELECT 1 FROM executor_observations_latest o
          WHERE o.executor_id = ?1 AND o.executor_generation = ?2
            AND o.observation_id = ?6 AND o.observed_at_ms = ?3
       )";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecutorObservation {
    observation_schema: u8,
    agent_release_sha256_hex: String,
    role: String,
    capabilities_digest_hex: String,
    local_state: LocalState,
    agent_clock_ms: u64,
    uptime_ms: u64,
    spool_used_bytes: u64,
    spool_limit_bytes: u64,
    receipt_outbox_files: u64,
    oldest_receipt_age_ms: u64,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum LocalState {
    Active,
    Degraded,
    Draining,
}

impl LocalState {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Degraded => "degraded",
            Self::Draining => "draining",
        }
    }
}

#[derive(Deserialize)]
struct AcceptedRow {
    observation_id: String,
}

#[derive(Deserialize)]
struct ExecutorAuthorityRow {
    capabilities_digest_hex: String,
}

#[derive(Serialize)]
struct ObservationResponse {
    observation_id: String,
    accepted_at_ms: u64,
    heartbeat_after_seconds: u16,
}

fn valid_identifier(value: &str) -> bool {
    (3..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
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

fn valid_observation(observation: &ExecutorObservation) -> bool {
    observation.observation_schema == 1
        && valid_digest(&observation.agent_release_sha256_hex)
        && valid_identifier(&observation.role)
        && valid_digest(&observation.capabilities_digest_hex)
        && observation.spool_limit_bytes > 0
}

async fn authoritative_capability(
    database: &D1Database,
    executor_id: &str,
    generation: u64,
) -> Result<Option<String>> {
    Ok(database
        .prepare(
            "SELECT capabilities_digest_hex FROM executors
              WHERE executor_id = ?1 AND generation = ?2
                AND status IN ('ready', 'draining', 'offline')",
        )
        .bind(&[JsValue::from_str(executor_id), value_u64(generation)?])?
        .first::<ExecutorAuthorityRow>(None)
        .await?
        .map(|row| row.capabilities_digest_hex))
}

/// Authenticate and persist one bounded latest executor observation.
///
/// Detailed time series continue directly to R2; D1 retains only the latest
/// scheduling and liveness fact for an exact active generation.
///
/// # Errors
///
/// Returns a Workers runtime error for authentication storage, D1, or response
/// serialization failures.
#[expect(
    clippy::too_many_lines,
    reason = "the signed observation transaction keeps validation and both conditional D1 mutations visible"
)]
pub async fn report(
    request: &mut Request,
    database: &D1Database,
    path_executor_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let auth = verify_executor_request(request, database, now_ms).await?;
    let ExecutorAuthResult::Authenticated(auth) = auth else {
        return error_response(
            "executor_unauthorized",
            "Executor authentication failed",
            401,
        );
    };
    if auth.executor_id != path_executor_id {
        return error_response(
            "executor_identity_mismatch",
            "Signed executor does not match path",
            403,
        );
    }
    let Ok(observation) = serde_json::from_str::<ExecutorObservation>(&auth.body) else {
        return error_response(
            "invalid_executor_observation",
            "Executor observation is invalid",
            400,
        );
    };
    if !valid_observation(&observation) {
        return error_response(
            "invalid_executor_observation",
            "Executor observation is invalid",
            400,
        );
    }
    // V2 replay-bitmap heartbeats are immune to host clock skew (Spec Sections 3.1 & 3.2):
    // keep `agent_clock_ms` as the original host payload timestamp and use Worker receipt
    // time `now_ms` for liveness so an offline executor with drifted clock can self-recover.
    if auth.auth_mode == ExecutorAuthMode::V1Nonce
        && now_ms.abs_diff(observation.agent_clock_ms) > MAX_CLOCK_SKEW_MS
    {
        return error_response(
            "executor_clock_skew",
            "Executor clock is outside the accepted window",
            409,
        );
    }
    let authority =
        authoritative_capability(database, path_executor_id, auth.executor_generation).await?;
    let Some(authority) = authority else {
        return error_response(
            "executor_observation_rejected",
            "Executor generation is no longer active",
            409,
        );
    };
    if authority != observation.capabilities_digest_hex {
        return error_response(
            "executor_capabilities_mismatch",
            "Reported capabilities do not match control-plane authority",
            409,
        );
    }
    let observation_id = format!(
        "obs_{}",
        &hex::encode(Sha256::digest(auth.body.as_bytes()))[..40]
    );
    let statements = vec![
        database.prepare(UPSERT_OBSERVATION_SQL).bind(&[
            JsValue::from_str(path_executor_id),
            value_u64(auth.executor_generation)?,
            JsValue::from_str(&observation_id),
            JsValue::from_str(&observation.agent_release_sha256_hex),
            JsValue::from_str(&observation.role),
            JsValue::from_str(&observation.capabilities_digest_hex),
            JsValue::from_str(observation.local_state.as_str()),
            value_u64(observation.agent_clock_ms)?,
            value_u64(observation.uptime_ms)?,
            value_u64(observation.spool_used_bytes)?,
            value_u64(observation.spool_limit_bytes)?,
            value_u64(observation.receipt_outbox_files)?,
            value_u64(observation.oldest_receipt_age_ms)?,
            value_u64(now_ms)?,
        ])?,
        database.prepare(UPDATE_EXECUTOR_SQL).bind(&[
            JsValue::from_str(path_executor_id),
            value_u64(auth.executor_generation)?,
            value_u64(now_ms)?,
            JsValue::from_str(observation.local_state.as_str()),
            JsValue::from_str(&observation.capabilities_digest_hex),
            JsValue::from_str(&observation_id),
        ])?,
    ];
    database.batch(statements).await?;
    let accepted = database
        .prepare(
            "SELECT observation_id FROM executor_observations_latest
              WHERE executor_id = ?1 AND executor_generation = ?2
                AND observation_id = ?3 AND observed_at_ms = ?4
                AND EXISTS (
                  SELECT 1 FROM executors e WHERE e.executor_id = ?1
                    AND e.generation = ?2 AND e.last_observed_at_ms = ?4
                )",
        )
        .bind(&[
            JsValue::from_str(path_executor_id),
            value_u64(auth.executor_generation)?,
            JsValue::from_str(&observation_id),
            value_u64(now_ms)?,
        ])?
        .first::<AcceptedRow>(None)
        .await?;
    let Some(accepted) = accepted else {
        return error_response(
            "executor_observation_rejected",
            "Executor generation is no longer active",
            409,
        );
    };
    Ok(Response::from_json(&ObservationResponse {
        observation_id: accepted.observation_id,
        accepted_at_ms: now_ms,
        heartbeat_after_seconds: 60,
    })?
    .with_headers(no_store_headers()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation() -> ExecutorObservation {
        ExecutorObservation {
            observation_schema: 1,
            agent_release_sha256_hex: "11".repeat(32),
            role: "realtime-recorder".into(),
            capabilities_digest_hex: "22".repeat(32),
            local_state: LocalState::Active,
            agent_clock_ms: 1_000,
            uptime_ms: 900,
            spool_used_bytes: 1,
            spool_limit_bytes: 2,
            receipt_outbox_files: 0,
            oldest_receipt_age_ms: 0,
        }
    }

    #[test]
    fn observation_is_closed_bounded_and_clocked() {
        assert!(valid_observation(&observation()));
        let mut invalid = observation();
        invalid.spool_limit_bytes = 0;
        assert!(!valid_observation(&invalid));
        assert!(301_001_u64.abs_diff(observation().agent_clock_ms) > MAX_CLOCK_SKEW_MS);
        assert!(
            serde_json::from_str::<ExecutorObservation>(
                r#"{"observation_schema":1,"unknown":true}"#
            )
            .is_err()
        );
    }
}
