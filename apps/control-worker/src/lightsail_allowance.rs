//! Typed Lightsail allowance facts and bounded operator projection.

use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

use crate::http::{error_response, no_store_headers};

const MAX_BODY_BYTES: usize = 16 * 1024;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const IDEMPOTENCY_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PoolConfiguration {
    schema: String,
    allowance_pool_id: String,
    aws_account_id: String,
    aws_region: String,
    bundle_id: String,
    billing_month: String,
    included_transfer_bytes: u64,
    per_instance_monthly_transfer_bytes: u64,
    maximum_contributing_instances: u64,
    safety_basis_points: u64,
    safety_reserve_bytes: u64,
    model_revision: String,
    audit_reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReserveRevision {
    schema: String,
    expected_safety_reserve_bytes: u64,
    new_safety_reserve_bytes: u64,
    audit_reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContributorModelChange {
    schema: String,
    expected_per_instance_monthly_transfer_bytes: u64,
    expected_maximum_contributing_instances: u64,
    expected_included_transfer_bytes: u64,
    expected_model_revision: String,
    new_per_instance_monthly_transfer_bytes: u64,
    new_maximum_contributing_instances: u64,
    new_included_transfer_bytes: u64,
    new_model_revision: String,
    audit_reason: String,
}

#[derive(Deserialize)]
#[cfg_attr(test, derive(Clone))]
#[serde(deny_unknown_fields)]
struct Observation {
    schema: String,
    #[serde(rename = "observation_id")]
    identity: String,
    allowance_pool_id: String,
    source_kind: String,
    coverage_start_ms: u64,
    coverage_end_ms: u64,
    observed_at_ms: u64,
    network_in_bytes: u64,
    network_out_bytes: u64,
    contributed_instance_seconds: u64,
    earned_allowance_bytes: u64,
    safe_allowance_bytes: u64,
    #[serde(default)]
    overstated_withholding_bytes: Option<u64>,
    #[serde(default)]
    model_revision: Option<String>,
    #[serde(default)]
    model_generation: Option<u64>,
    billed_overage_microusd: Option<u64>,
    payload_digest_hex: String,
    producer_executor_id: Option<String>,
    producer_revision: String,
    audit_reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObservationReconciliationRequest {
    schema: String,
    #[serde(default)]
    lookup_observation_ids: Vec<String>,
    #[serde(default)]
    fence_observation_ids: Vec<String>,
    audit_reason: String,
}

#[derive(Deserialize)]
struct ObservationLookupRow {
    observation_id: String,
    observed_at_ms: u64,
    coverage_end_ms: u64,
    complete: u8,
}

#[derive(Deserialize)]
struct FenceDigestRow {
    request_sha256_hex: String,
}

#[derive(Deserialize)]
struct Replay {
    request_sha256_hex: String,
    response_status: u16,
    response_json: String,
}

#[derive(Deserialize)]
struct PoolFacts {
    included_transfer_bytes: u64,
    billing_month: String,
    per_instance_monthly_transfer_bytes: Option<u64>,
    maximum_contributing_instances: Option<u64>,
    safety_basis_points: Option<u64>,
    model_revision: String,
    model_generation: u64,
    state: String,
}

#[derive(Deserialize)]
struct ReserveRevisionFacts {
    included_transfer_bytes: u64,
    safety_reserve_bytes: u64,
    state: String,
    active_reservation_count: u64,
    uninitialized_observed_pool: u64,
}

#[derive(Deserialize)]
struct ModelRevisionFacts {
    per_instance_monthly_transfer_bytes: u64,
    maximum_contributing_instances: u64,
    included_transfer_bytes: u64,
    model_revision: String,
    state: String,
    active_reservation_count: u64,
    observation_count: u64,
}

#[derive(Deserialize)]
struct PreviousObservation {
    observation_id: String,
    coverage_start_ms: u64,
    coverage_end_ms: u64,
    observed_at_ms: u64,
    network_in_bytes: Option<u64>,
    network_out_bytes: Option<u64>,
    contributed_instance_seconds: Option<u64>,
    earned_allowance_bytes: Option<u64>,
    safe_allowance_bytes: Option<u64>,
    billed_overage_microusd: Option<u64>,
}

#[derive(Serialize, Deserialize)]
struct PoolView {
    allowance_pool_id: String,
    aws_account_id: String,
    aws_region: String,
    bundle_id: String,
    billing_month: String,
    included_transfer_bytes: u64,
    per_instance_monthly_transfer_bytes: Option<u64>,
    maximum_contributing_instances: Option<u64>,
    safety_basis_points: Option<u64>,
    safety_reserve_bytes: u64,
    #[serde(default)]
    overstated_withholding_bytes: u64,
    state: String,
    model_revision: String,
    model_generation: u64,
    created_at_ms: u64,
    updated_at_ms: u64,
    latest_observation_id: Option<String>,
    latest_observed_at_ms: Option<u64>,
    latest_coverage_end_ms: Option<u64>,
    latest_network_in_bytes: Option<u64>,
    latest_network_out_bytes: Option<u64>,
    latest_contributed_instance_seconds: Option<u64>,
    latest_earned_allowance_bytes: Option<u64>,
    latest_safe_allowance_bytes: Option<u64>,
    latest_billed_overage_microusd: Option<u64>,
    active_reserved_network_bytes: u64,
    active_reservation_count: u64,
    unsettled_settling_floor_ms: Option<u64>,
}

fn sha256_hex(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
}

#[expect(
    clippy::too_many_arguments,
    reason = "hashes all immutable contributor-model parameters and monotonic generation in one canonical digest"
)]
fn contributor_model_digest_hex(
    allowance_pool_id: &str,
    billing_month: &str,
    included_transfer_bytes: u64,
    per_instance_monthly_transfer_bytes: u64,
    maximum_contributing_instances: u64,
    safety_basis_points: u64,
    model_revision: &str,
    model_generation: u64,
) -> String {
    sha256_hex(format!(
        "carrack-lightsail-contributor-model/v1\0{allowance_pool_id}\0{billing_month}\0{included_transfer_bytes}\0{per_instance_monthly_transfer_bytes}\0{maximum_contributing_instances}\0{safety_basis_points}\0{model_revision}\0{model_generation}"
    ))
}

fn value_u64(value: u64) -> Result<JsValue> {
    if value > MAX_D1_SAFE_INTEGER {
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

fn valid_text(value: &str) -> bool {
    (8..=512).contains(&value.chars().count()) && !value.chars().any(char::is_control)
}

fn valid_billing_month(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 7
        && bytes[0..4].iter().all(u8::is_ascii_digit)
        && bytes[4] == b'-'
        && matches!(
            &bytes[5..7],
            b"01"
                | b"02"
                | b"03"
                | b"04"
                | b"05"
                | b"06"
                | b"07"
                | b"08"
                | b"09"
                | b"10"
                | b"11"
                | b"12"
        )
}

fn valid_pool(input: &PoolConfiguration) -> bool {
    input.schema == "carrack-lightsail-allowance-pool/v2"
        && valid_identifier(&input.allowance_pool_id)
        && input.aws_account_id.len() == 12
        && input
            .aws_account_id
            .bytes()
            .all(|byte| byte.is_ascii_digit())
        && valid_identifier(&input.aws_region)
        && valid_identifier(&input.bundle_id)
        && valid_billing_month(&input.billing_month)
        && (1..=MAX_D1_SAFE_INTEGER).contains(&input.included_transfer_bytes)
        && (1..=MAX_D1_SAFE_INTEGER).contains(&input.per_instance_monthly_transfer_bytes)
        && (1..=10_000).contains(&input.maximum_contributing_instances)
        && (1..=7_500).contains(&input.safety_basis_points)
        && input
            .per_instance_monthly_transfer_bytes
            .checked_mul(input.maximum_contributing_instances)
            == Some(input.included_transfer_bytes)
        && input.safety_reserve_bytes < input.included_transfer_bytes
        && valid_identifier(&input.model_revision)
        && valid_text(&input.audit_reason)
}

const OBSERVATION_SCHEMA_V1: &str = "carrack-lightsail-network-observation/v1";
const OBSERVATION_SCHEMA_V2: &str = "carrack-lightsail-network-observation/v2";
const OBSERVATION_SCHEMA_V3: &str = "carrack-lightsail-network-observation/v3";

fn valid_model_generation(generation: u64) -> bool {
    (1..=MAX_D1_SAFE_INTEGER).contains(&generation)
}

fn valid_observation(input: &Observation, now_ms: u64) -> bool {
    let positive_overage = input.billed_overage_microusd.unwrap_or(0) > 0;
    let schema_contract_ok = match input.schema.as_str() {
        OBSERVATION_SCHEMA_V3 => {
            input
                .overstated_withholding_bytes
                .is_some_and(|value| value <= input.safe_allowance_bytes)
                && input
                    .model_revision
                    .as_deref()
                    .is_some_and(valid_identifier)
                && input.model_generation.is_some_and(valid_model_generation)
        }
        OBSERVATION_SCHEMA_V2 => {
            // L4 & M1: Preserve wire compatibility with base v2 observers
            // (`cloudwatch`/`inventory`/`calibration` and positive-overage
            // freezes) omitting `model_generation` during rollout (storing NULL
            // metadata binding so dispatch and reserve lowering stay fenced),
            // while requiring `model_generation` on zero-overage billing so a
            // delayed billing request cannot install a stale cumulative head
            // after an A -> B -> A model revision cycle.
            let generation_ok = if input.source_kind == "billing" && !positive_overage {
                input.model_generation.is_some_and(valid_model_generation)
            } else {
                input.model_generation.is_none_or(valid_model_generation)
            };
            input
                .overstated_withholding_bytes
                .is_some_and(|value| value <= input.safe_allowance_bytes)
                && input
                    .model_revision
                    .as_deref()
                    .is_some_and(valid_identifier)
                && generation_ok
        }
        OBSERVATION_SCHEMA_V1 => {
            let withholding_ok = input
                .overstated_withholding_bytes
                .is_none_or(|value| value <= input.safe_allowance_bytes);
            // J3, J4, K5, L4 & M1: Preserve v1 mixed-version rollout across
            // cloudwatch, inventory, calibration, and positive-overage billing
            // freezes, while requiring BOTH `model_revision` and
            // `model_generation` on zero-overage billing so delayed v1 billing
            // cannot install a stale cumulative baseline after A -> B -> A.
            let model_ok = if input.source_kind == "billing" && !positive_overage {
                input
                    .model_revision
                    .as_deref()
                    .is_some_and(valid_identifier)
                    && input.model_generation.is_some_and(valid_model_generation)
            } else {
                input.model_revision.as_deref().is_none_or(valid_identifier)
                    && input.model_generation.is_none_or(valid_model_generation)
            };
            withholding_ok && model_ok
        }
        _ => false,
    };
    schema_contract_ok
        && valid_identifier(&input.identity)
        && valid_identifier(&input.allowance_pool_id)
        && matches!(
            input.source_kind.as_str(),
            "cloudwatch" | "billing" | "inventory" | "calibration"
        )
        && input.coverage_start_ms < input.coverage_end_ms
        && input.coverage_end_ms <= input.observed_at_ms
        && input.observed_at_ms <= now_ms.saturating_add(60_000)
        && input.network_in_bytes <= MAX_D1_SAFE_INTEGER
        && input.network_out_bytes <= MAX_D1_SAFE_INTEGER
        && input.contributed_instance_seconds <= MAX_D1_SAFE_INTEGER
        && input.earned_allowance_bytes <= MAX_D1_SAFE_INTEGER
        && input.safe_allowance_bytes <= input.earned_allowance_bytes
        && input
            .billed_overage_microusd
            .is_none_or(|value| value <= MAX_D1_SAFE_INTEGER)
        && valid_digest(&input.payload_digest_hex)
        && input
            .producer_executor_id
            .as_deref()
            .is_none_or(valid_identifier)
        && valid_identifier(&input.producer_revision)
        && valid_text(&input.audit_reason)
}

fn valid_reserve_revision(input: &ReserveRevision) -> bool {
    input.schema == "carrack-lightsail-allowance-reserve-revision/v1"
        && input.expected_safety_reserve_bytes <= MAX_D1_SAFE_INTEGER
        && input.new_safety_reserve_bytes <= MAX_D1_SAFE_INTEGER
        && input.new_safety_reserve_bytes != input.expected_safety_reserve_bytes
        && valid_text(&input.audit_reason)
}

fn valid_model_revision(input: &ContributorModelChange) -> bool {
    input.schema == "carrack-lightsail-allowance-model-revision/v1"
        && (1..=MAX_D1_SAFE_INTEGER).contains(&input.expected_per_instance_monthly_transfer_bytes)
        && (1..=10_000).contains(&input.expected_maximum_contributing_instances)
        && (1..=MAX_D1_SAFE_INTEGER).contains(&input.expected_included_transfer_bytes)
        && (1..=MAX_D1_SAFE_INTEGER).contains(&input.new_per_instance_monthly_transfer_bytes)
        && (1..=10_000).contains(&input.new_maximum_contributing_instances)
        && (1..=MAX_D1_SAFE_INTEGER).contains(&input.new_included_transfer_bytes)
        && input
            .expected_per_instance_monthly_transfer_bytes
            .checked_mul(input.expected_maximum_contributing_instances)
            == Some(input.expected_included_transfer_bytes)
        && input
            .new_per_instance_monthly_transfer_bytes
            .checked_mul(input.new_maximum_contributing_instances)
            == Some(input.new_included_transfer_bytes)
        && input.new_included_transfer_bytes != input.expected_included_transfer_bytes
        && valid_identifier(&input.expected_model_revision)
        && valid_identifier(&input.new_model_revision)
        && input.new_model_revision != input.expected_model_revision
        && valid_text(&input.audit_reason)
}

async fn replay(
    database: &D1Database,
    scope: &str,
    key: &str,
    request_hash: &str,
) -> Result<Option<Response>> {
    let Some(row) = database
        .prepare(
            "SELECT request_sha256_hex, response_status, response_json
               FROM idempotency_records
              WHERE scope = ?1 AND idempotency_key = ?2",
        )
        .bind(&[JsValue::from_str(scope), JsValue::from_str(key)])?
        .first::<Replay>(None)
        .await?
    else {
        return Ok(None);
    };
    if row.request_sha256_hex != request_hash {
        return error_response(
            "lightsail_allowance_idempotency_conflict",
            "Idempotency key belongs to another request",
            409,
        )
        .map(Some);
    }
    Ok(Some(
        Response::ok(row.response_json)?
            .with_status(row.response_status)
            .with_headers(no_store_headers()?),
    ))
}

async fn admission(
    request: &mut Request,
) -> Result<std::result::Result<(String, String, String), Response>> {
    let key = request
        .headers()
        .get("idempotency-key")?
        .unwrap_or_default();
    let content_type = request
        .headers()
        .get("content-type")?
        .and_then(|value| value.split(';').next().map(str::trim).map(str::to_owned));
    let body = request.text().await?;
    if !valid_identifier(&key)
        || content_type.as_deref() != Some("application/json")
        || body.len() > MAX_BODY_BYTES
    {
        return Ok(Err(error_response(
            "invalid_lightsail_allowance_request",
            "Lightsail allowance request is invalid",
            400,
        )?));
    }
    let request_hash = sha256_hex(&body);
    Ok(Ok((key, body, request_hash)))
}

/// Configure one immutable account/Region/bundle/month allowance pool.
#[expect(
    clippy::too_many_lines,
    reason = "immutable pool configuration, idempotency, and audit remain one transaction"
)]
pub async fn configure_pool(
    request: &mut Request,
    database: &D1Database,
    now_ms: u64,
) -> Result<Response> {
    const SCOPE: &str = "lightsail-allowance-pool-configure/v1";
    let (key, body, request_hash) = match admission(request).await? {
        Ok(value) => value,
        Err(response) => return Ok(response),
    };
    if let Some(response) = replay(database, SCOPE, &key, &request_hash).await? {
        return Ok(response);
    }
    let Ok(input) = serde_json::from_str::<PoolConfiguration>(&body) else {
        return error_response(
            "invalid_lightsail_allowance_pool",
            "Lightsail allowance pool is invalid",
            400,
        );
    };
    if !valid_pool(&input) {
        return error_response(
            "invalid_lightsail_allowance_pool",
            "Lightsail allowance pool is invalid",
            400,
        );
    }
    let response = json!({
        "allowance_pool_id": input.allowance_pool_id,
        "aws_account_id": input.aws_account_id,
        "aws_region": input.aws_region,
        "bundle_id": input.bundle_id,
        "billing_month": input.billing_month,
        "state": "open",
        "model_revision": input.model_revision
    })
    .to_string();
    let audit_id = format!("audit_{}", &sha256_hex(format!("{SCOPE}:{key}"))[..40]);
    let expires_at_ms = now_ms.saturating_add(IDEMPOTENCY_TTL_MS);
    let result = database
        .batch(vec![
            database
                .prepare(
                    "INSERT INTO lightsail_allowance_pools (
                         allowance_pool_id, aws_account_id, aws_region, bundle_id,
                         billing_month, included_transfer_bytes,
                         per_instance_monthly_transfer_bytes,
                         maximum_contributing_instances, safety_basis_points,
                         safety_reserve_bytes, state, model_revision,
                         created_at_ms, updated_at_ms
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
                               'open', ?11, ?12, ?12)",
                )
                .bind(&[
                    JsValue::from_str(&input.allowance_pool_id),
                    JsValue::from_str(&input.aws_account_id),
                    JsValue::from_str(&input.aws_region),
                    JsValue::from_str(&input.bundle_id),
                    JsValue::from_str(&input.billing_month),
                    value_u64(input.included_transfer_bytes)?,
                    value_u64(input.per_instance_monthly_transfer_bytes)?,
                    value_u64(input.maximum_contributing_instances)?,
                    value_u64(input.safety_basis_points)?,
                    value_u64(input.safety_reserve_bytes)?,
                    JsValue::from_str(&input.model_revision),
                    value_u64(now_ms)?,
                ])?,
            idempotency_statement(
                database,
                SCOPE,
                &key,
                &request_hash,
                &response,
                now_ms,
                expires_at_ms,
            )?,
            database
                .prepare(
                    "INSERT INTO audit_events (
                         audit_event_id, actor, action, resource_kind,
                         resource_id, detail_json, created_at_ms
                     ) VALUES (?1, 'control-api-token',
                               'configure_lightsail_allowance_pool',
                               'lightsail_allowance_pool', ?2, ?3, ?4)",
                )
                .bind(&[
                    JsValue::from_str(&audit_id),
                    JsValue::from_str(&input.allowance_pool_id),
                    JsValue::from_str(
                        &json!({
                            "schema": "carrack-lightsail-allowance-pool-configured/v1",
                            "model_revision": input.model_revision,
                            "audit_reason": input.audit_reason
                        })
                        .to_string(),
                    ),
                    value_u64(now_ms)?,
                ])?,
        ])
        .await;
    if result.is_err() {
        return error_response(
            "lightsail_allowance_pool_conflict",
            "Allowance pool identity or billing dimensions conflict",
            409,
        );
    }
    Ok(Response::ok(response)?
        .with_status(201)
        .with_headers(no_store_headers()?))
}

/// Revise one pool's operational reserve without rewriting its immutable
/// account, Region, bundle, month, quota, or observation facts.
///
/// The compare-and-swap value and the absence of active reservations prevent a
/// policy change from altering an accepted transfer decision. Every accepted
/// revision is retained in the audit log.
#[expect(
    clippy::too_many_lines,
    reason = "compare-and-swap policy revision, idempotency, and audit remain one bounded operation"
)]
pub async fn revise_reserve(
    request: &mut Request,
    database: &D1Database,
    pool_id: &str,
    now_ms: u64,
) -> Result<Response> {
    const SCOPE: &str = "lightsail-allowance-reserve-revise/v1";
    let (key, body, request_hash) = match admission(request).await? {
        Ok(value) => value,
        Err(response) => return Ok(response),
    };
    if let Some(response) = replay(database, SCOPE, &key, &request_hash).await? {
        return Ok(response);
    }
    let Ok(input) = serde_json::from_str::<ReserveRevision>(&body) else {
        return error_response(
            "invalid_lightsail_allowance_reserve_revision",
            "Lightsail allowance reserve revision is invalid",
            400,
        );
    };
    if !valid_identifier(pool_id) || !valid_reserve_revision(&input) {
        return error_response(
            "invalid_lightsail_allowance_reserve_revision",
            "Lightsail allowance reserve revision is invalid",
            400,
        );
    }
    let Some(facts) = database
        .prepare(
            "SELECT pool.included_transfer_bytes, pool.safety_reserve_bytes,
                    pool.state,
                    (SELECT COUNT(*) FROM allowance_reservations reservation
                      WHERE reservation.allowance_pool_id = pool.allowance_pool_id
                        AND reservation.state IN ('active', 'frozen')) active_reservation_count,
                    CASE WHEN EXISTS (
                        SELECT 1 FROM lightsail_network_observations obs
                         WHERE obs.allowance_pool_id = pool.allowance_pool_id
                           AND obs.complete = 1
                    ) AND NOT EXISTS (
                        SELECT 1 FROM lightsail_network_observations latest
                        JOIN lightsail_network_observation_metadata meta
                          ON meta.observation_id = latest.observation_id
                         WHERE latest.allowance_pool_id = pool.allowance_pool_id
                           AND latest.complete = 1
                           AND meta.overstated_withholding_bytes IS NOT NULL
                           AND meta.model_revision = pool.model_revision
                           AND meta.model_generation = pool.model_generation
                           AND latest.observed_at_ms
                               <= MIN(?2, CAST(unixepoch('subsec') * 1000 AS INTEGER))
                           AND NOT EXISTS (
                               SELECT 1 FROM lightsail_network_observations newer
                                WHERE newer.allowance_pool_id = pool.allowance_pool_id
                                  AND newer.complete = 1
                                  AND (
                                      newer.observed_at_ms > latest.observed_at_ms
                                      OR (
                                          newer.observed_at_ms = latest.observed_at_ms
                                          AND newer.observation_id > latest.observation_id
                                      )
                                  )
                           )
                    ) THEN 1 ELSE 0 END uninitialized_observed_pool
               FROM lightsail_allowance_pools pool
              WHERE pool.allowance_pool_id = ?1",
        )
        .bind(&[JsValue::from_str(pool_id), value_u64(now_ms)?])?
        .first::<ReserveRevisionFacts>(None)
        .await?
    else {
        return error_response(
            "lightsail_allowance_pool_not_found",
            "Allowance pool was not found",
            404,
        );
    };
    let lowering_uninitialized_observed_pool = input.new_safety_reserve_bytes
        < facts.safety_reserve_bytes
        && facts.uninitialized_observed_pool != 0;
    if facts.state != "open"
        || facts.active_reservation_count != 0
        || facts.safety_reserve_bytes != input.expected_safety_reserve_bytes
        || input.new_safety_reserve_bytes >= facts.included_transfer_bytes
        || lowering_uninitialized_observed_pool
    {
        return error_response(
            "lightsail_allowance_reserve_revision_conflict",
            "Allowance reserve revision preconditions are not satisfied",
            409,
        );
    }
    let response = json!({
        "allowance_pool_id": pool_id,
        "previous_safety_reserve_bytes": input.expected_safety_reserve_bytes,
        "safety_reserve_bytes": input.new_safety_reserve_bytes,
        "state": "revised"
    })
    .to_string();
    let audit_id = format!("audit_{}", &sha256_hex(format!("{SCOPE}:{key}"))[..40]);
    let statements = vec![
        database.prepare(REVISE_RESERVE_UPDATE_SQL).bind(&[
            JsValue::from_str(pool_id),
            value_u64(input.new_safety_reserve_bytes)?,
            value_u64(now_ms)?,
            value_u64(input.expected_safety_reserve_bytes)?,
        ])?,
        conditional_idempotency_statement(
            database,
            SCOPE,
            &key,
            &request_hash,
            200,
            &response,
            now_ms,
            now_ms.saturating_add(IDEMPOTENCY_TTL_MS),
        )?,
        database
            .prepare(
                "INSERT INTO audit_events (
                     audit_event_id, actor, action, resource_kind,
                     resource_id, detail_json, created_at_ms
                 )
                 SELECT ?1, 'control-api-token',
                        'revise_lightsail_allowance_reserve',
                        'lightsail_allowance_pool', ?2, ?3, ?4
                  WHERE changes() = 1",
            )
            .bind(&[
                JsValue::from_str(&audit_id),
                JsValue::from_str(pool_id),
                JsValue::from_str(
                    &json!({
                        "schema": "carrack-lightsail-allowance-reserve-revised/v1",
                        "previous_safety_reserve_bytes":
                            input.expected_safety_reserve_bytes,
                        "safety_reserve_bytes": input.new_safety_reserve_bytes,
                        "audit_reason": input.audit_reason
                    })
                    .to_string(),
                ),
                value_u64(now_ms)?,
            ])?,
    ];
    let Ok(counts) = crate::d1_compat::batch_changes(database, statements).await else {
        if let Some(replayed) = replay(database, SCOPE, &key, &request_hash).await? {
            return Ok(replayed);
        }
        return error_response(
            "lightsail_allowance_reserve_revision_conflict",
            "Allowance reserve revision conflicted",
            409,
        );
    };
    if counts.first().copied().unwrap_or(0) == 0 {
        if let Some(replayed) = replay(database, SCOPE, &key, &request_hash).await? {
            return Ok(replayed);
        }
        return error_response(
            "lightsail_allowance_reserve_revision_conflict",
            "Allowance reserve revision preconditions changed concurrently",
            409,
        );
    }
    Ok(Response::ok(response)?
        .with_status(200)
        .with_headers(no_store_headers()?))
}

/// Revise an unused monthly pool's contributor model under compare-and-swap.
///
/// Observations and active reservations freeze the model because changing it
/// afterward would reinterpret earned allowance or an accepted transfer.
#[expect(
    clippy::too_many_lines,
    reason = "compare-and-swap model revision, idempotency, and audit remain one bounded operation"
)]
pub async fn revise_model(
    request: &mut Request,
    database: &D1Database,
    pool_id: &str,
    now_ms: u64,
) -> Result<Response> {
    const SCOPE: &str = "lightsail-allowance-model-revise/v1";
    let (key, body, request_hash) = match admission(request).await? {
        Ok(value) => value,
        Err(response) => return Ok(response),
    };
    if let Some(response) = replay(database, SCOPE, &key, &request_hash).await? {
        return Ok(response);
    }
    let Ok(input) = serde_json::from_str::<ContributorModelChange>(&body) else {
        return error_response(
            "invalid_lightsail_allowance_model_revision",
            "Lightsail allowance model revision is invalid",
            400,
        );
    };
    if !valid_identifier(pool_id) || !valid_model_revision(&input) {
        return error_response(
            "invalid_lightsail_allowance_model_revision",
            "Lightsail allowance model revision is invalid",
            400,
        );
    }
    let Some(facts) = database
        .prepare(
            "SELECT pool.per_instance_monthly_transfer_bytes,
                    pool.maximum_contributing_instances,
                    pool.included_transfer_bytes, pool.model_revision, pool.state,
                    (SELECT COUNT(*) FROM allowance_reservations reservation
                      WHERE reservation.allowance_pool_id = pool.allowance_pool_id
                        AND reservation.state IN ('active', 'frozen')) active_reservation_count,
                    (SELECT COUNT(*) FROM lightsail_network_observations observation
                      WHERE observation.allowance_pool_id = pool.allowance_pool_id)
                        observation_count
               FROM lightsail_allowance_pools pool
              WHERE pool.allowance_pool_id = ?1",
        )
        .bind(&[JsValue::from_str(pool_id)])?
        .first::<ModelRevisionFacts>(None)
        .await?
    else {
        return error_response(
            "lightsail_allowance_pool_not_found",
            "Allowance pool was not found",
            404,
        );
    };
    if facts.state != "open"
        || facts.active_reservation_count != 0
        || facts.observation_count != 0
        || facts.per_instance_monthly_transfer_bytes
            != input.expected_per_instance_monthly_transfer_bytes
        || facts.maximum_contributing_instances != input.expected_maximum_contributing_instances
        || facts.included_transfer_bytes != input.expected_included_transfer_bytes
        || facts.model_revision != input.expected_model_revision
    {
        return error_response(
            "lightsail_allowance_model_revision_conflict",
            "Allowance model revision preconditions are not satisfied",
            409,
        );
    }
    let response = json!({
        "allowance_pool_id": pool_id,
        "previous_model_revision": input.expected_model_revision,
        "model_revision": input.new_model_revision,
        "per_instance_monthly_transfer_bytes": input.new_per_instance_monthly_transfer_bytes,
        "maximum_contributing_instances": input.new_maximum_contributing_instances,
        "included_transfer_bytes": input.new_included_transfer_bytes,
        "state": "revised"
    })
    .to_string();
    let audit_id = format!("audit_{}", &sha256_hex(format!("{SCOPE}:{key}"))[..40]);
    let statements = vec![
        database.prepare(REVISE_MODEL_UPDATE_SQL).bind(&[
            JsValue::from_str(pool_id),
            value_u64(input.new_per_instance_monthly_transfer_bytes)?,
            value_u64(input.new_maximum_contributing_instances)?,
            value_u64(input.new_included_transfer_bytes)?,
            JsValue::from_str(&input.new_model_revision),
            value_u64(now_ms)?,
            value_u64(input.expected_per_instance_monthly_transfer_bytes)?,
            value_u64(input.expected_maximum_contributing_instances)?,
            value_u64(input.expected_included_transfer_bytes)?,
            JsValue::from_str(&input.expected_model_revision),
        ])?,
        conditional_idempotency_statement(
            database,
            SCOPE,
            &key,
            &request_hash,
            200,
            &response,
            now_ms,
            now_ms.saturating_add(IDEMPOTENCY_TTL_MS),
        )?,
        database
            .prepare(
                "INSERT INTO audit_events (
                     audit_event_id, actor, action, resource_kind,
                     resource_id, detail_json, created_at_ms
                 )
                 SELECT ?1, 'control-api-token',
                        'revise_lightsail_allowance_model',
                        'lightsail_allowance_pool', ?2, ?3, ?4
                  WHERE changes() = 1",
            )
            .bind(&[
                JsValue::from_str(&audit_id),
                JsValue::from_str(pool_id),
                JsValue::from_str(
                    &json!({
                        "schema": "carrack-lightsail-allowance-model-revised/v1",
                        "previous_per_instance_monthly_transfer_bytes":
                            input.expected_per_instance_monthly_transfer_bytes,
                        "per_instance_monthly_transfer_bytes":
                            input.new_per_instance_monthly_transfer_bytes,
                        "previous_maximum_contributing_instances":
                            input.expected_maximum_contributing_instances,
                        "maximum_contributing_instances":
                            input.new_maximum_contributing_instances,
                        "previous_included_transfer_bytes":
                            input.expected_included_transfer_bytes,
                        "included_transfer_bytes": input.new_included_transfer_bytes,
                        "previous_model_revision": input.expected_model_revision,
                        "model_revision": input.new_model_revision,
                        "audit_reason": input.audit_reason
                    })
                    .to_string(),
                ),
                value_u64(now_ms)?,
            ])?,
    ];
    let Ok(counts) = crate::d1_compat::batch_changes(database, statements).await else {
        if let Some(replayed) = replay(database, SCOPE, &key, &request_hash).await? {
            return Ok(replayed);
        }
        return error_response(
            "lightsail_allowance_model_revision_conflict",
            "Allowance model revision conflicted",
            409,
        );
    };
    if counts.first().copied().unwrap_or(0) == 0 {
        if let Some(replayed) = replay(database, SCOPE, &key, &request_hash).await? {
            return Ok(replayed);
        }
        return error_response(
            "lightsail_allowance_model_revision_conflict",
            "Allowance model revision preconditions changed concurrently",
            409,
        );
    }
    Ok(Response::ok(response)?
        .with_status(200)
        .with_headers(no_store_headers()?))
}

fn idempotency_statement(
    database: &D1Database,
    scope: &str,
    key: &str,
    request_hash: &str,
    response: &str,
    now_ms: u64,
    expires_at_ms: u64,
) -> Result<worker::d1::D1PreparedStatement> {
    database
        .prepare(
            "INSERT INTO idempotency_records (
                 scope, idempotency_key, request_sha256_hex, response_status,
                 response_json, created_at_ms, expires_at_ms
             ) VALUES (?1, ?2, ?3, 201, ?4, ?5, ?6)",
        )
        .bind(&[
            JsValue::from_str(scope),
            JsValue::from_str(key),
            JsValue::from_str(request_hash),
            JsValue::from_str(response),
            value_u64(now_ms)?,
            value_u64(expires_at_ms)?,
        ])
}

#[expect(
    clippy::too_many_arguments,
    reason = "mirrors idempotency_statement with explicit status code for CAS-gated batch writes"
)]
fn conditional_idempotency_statement(
    database: &D1Database,
    scope: &str,
    key: &str,
    request_hash: &str,
    response_status: u16,
    response: &str,
    now_ms: u64,
    expires_at_ms: u64,
) -> Result<worker::d1::D1PreparedStatement> {
    database
        .prepare(
            "INSERT INTO idempotency_records (
                 scope, idempotency_key, request_sha256_hex, response_status,
                 response_json, created_at_ms, expires_at_ms
             )
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7
              WHERE changes() = 1",
        )
        .bind(&[
            JsValue::from_str(scope),
            JsValue::from_str(key),
            JsValue::from_str(request_hash),
            value_u64(u64::from(response_status))?,
            JsValue::from_str(response),
            value_u64(now_ms)?,
            value_u64(expires_at_ms)?,
        ])
}

const REVISE_RESERVE_UPDATE_SQL: &str = "UPDATE lightsail_allowance_pools
    SET safety_reserve_bytes = ?2, updated_at_ms = ?3
  WHERE allowance_pool_id = ?1
    AND safety_reserve_bytes = ?4
    AND state = 'open'
    AND NOT EXISTS (
        SELECT 1 FROM allowance_reservations reservation
         WHERE reservation.allowance_pool_id = ?1
           AND reservation.state IN ('active', 'frozen')
    )
    AND NOT EXISTS (
        SELECT 1 FROM lightsail_network_observations overage
         WHERE overage.allowance_pool_id = ?1
           AND COALESCE(overage.billed_overage_microusd, 0) > 0
    )
    AND (
        ?2 >= ?4
        OR NOT EXISTS (
            SELECT 1 FROM lightsail_network_observations obs
             WHERE obs.allowance_pool_id = ?1
               AND obs.complete = 1
        )
        OR EXISTS (
            SELECT 1 FROM lightsail_network_observations latest
            JOIN lightsail_network_observation_metadata meta
              ON meta.observation_id = latest.observation_id
             WHERE latest.allowance_pool_id = ?1
               AND latest.complete = 1
               AND meta.overstated_withholding_bytes IS NOT NULL
               AND meta.model_revision = lightsail_allowance_pools.model_revision
               AND meta.model_generation = lightsail_allowance_pools.model_generation
               AND latest.observed_at_ms
                   <= MIN(?3, CAST(unixepoch('subsec') * 1000 AS INTEGER))
               AND NOT EXISTS (
                   SELECT 1 FROM lightsail_network_observations newer
                    WHERE newer.allowance_pool_id = ?1
                      AND newer.complete = 1
                      AND (
                          newer.observed_at_ms > latest.observed_at_ms
                          OR (
                              newer.observed_at_ms = latest.observed_at_ms
                              AND newer.observation_id > latest.observation_id
                          )
                      )
               )
        )
    )";

const REVISE_MODEL_UPDATE_SQL: &str = "UPDATE lightsail_allowance_pools
    SET per_instance_monthly_transfer_bytes = ?2,
        maximum_contributing_instances = ?3,
        included_transfer_bytes = ?4,
        model_revision = ?5,
        model_generation = model_generation + 1,
        updated_at_ms = ?6
  WHERE allowance_pool_id = ?1
    AND per_instance_monthly_transfer_bytes = ?7
    AND maximum_contributing_instances = ?8
    AND included_transfer_bytes = ?9
    AND model_revision = ?10
    AND state = 'open'
    AND NOT EXISTS (
        SELECT 1 FROM allowance_reservations reservation
         WHERE reservation.allowance_pool_id = ?1
           AND reservation.state IN ('active', 'frozen')
    )
    AND NOT EXISTS (
        SELECT 1 FROM lightsail_network_observations observation
         WHERE observation.allowance_pool_id = ?1
    )";

const INSERT_MONOTONIC_OBSERVATION_SQL: &str = "INSERT INTO lightsail_network_observations (
    observation_id, allowance_pool_id, source_kind,
    coverage_start_ms, coverage_end_ms, observed_at_ms,
    complete, network_out_bytes, billed_overage_microusd,
    payload_digest_hex, producer_executor_id,
    producer_revision, network_in_bytes,
    earned_allowance_bytes, safe_allowance_bytes,
    contributed_instance_seconds
)
SELECT ?1, ?2, ?3, ?4, ?5, ?6, 1, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15
 WHERE EXISTS (
     SELECT 1 FROM lightsail_allowance_pools p
      WHERE p.allowance_pool_id = ?2
        AND p.state = 'open'
        AND p.billing_month = ?16
        AND p.included_transfer_bytes = ?17
        AND p.per_instance_monthly_transfer_bytes = ?18
        AND p.maximum_contributing_instances = ?19
        AND p.safety_basis_points = ?20
        AND p.model_revision = ?21
        AND p.model_generation = ?22
 )
   AND NOT EXISTS (
     SELECT 1 FROM lightsail_network_observations dup
      WHERE dup.observation_id = ?1
 )
   AND NOT EXISTS (
     SELECT 1 FROM idempotency_records fenced
      WHERE fenced.scope = 'lightsail-network-observation-fence/v1'
        AND (
            fenced.idempotency_key = ?2 || '/' || ?1
            OR (
                fenced.idempotency_key = ?1
                AND fenced.request_sha256_hex = ?23
                AND json_valid(fenced.response_json) = 1
                AND json_extract(fenced.response_json, '$.allowance_pool_id') = ?2
            )
        )
 )
   AND NOT EXISTS (
     SELECT 1 FROM lightsail_network_observations overage
      WHERE overage.allowance_pool_id = ?2
        AND COALESCE(overage.billed_overage_microusd, 0) > 0
 )
   AND NOT EXISTS (
     SELECT 1 FROM lightsail_network_observations existing
      WHERE existing.allowance_pool_id = ?2
        AND existing.complete = 1
        AND (
            existing.coverage_start_ms != ?4
            OR (
                1 = 1
                AND (
                    existing.coverage_end_ms > ?5
                    OR existing.observed_at_ms > ?6
                    OR (
                        existing.observed_at_ms = ?6
                        AND existing.observation_id >= ?1
                    )
                    OR COALESCE(existing.network_in_bytes, 0) > ?12
                    OR COALESCE(existing.network_out_bytes, 0) > ?7
                    OR COALESCE(existing.contributed_instance_seconds, 0) > ?15
                    OR COALESCE(existing.earned_allowance_bytes, 0) > ?13
                    OR COALESCE(existing.safe_allowance_bytes, 0) > ?14
                    OR COALESCE(existing.billed_overage_microusd, 0) > COALESCE(?8, 0)
                )
            )
        )
 )";

// Delayed positive billing overage evidence MUST persist and atomically freeze
// the pool even when a newer zero-overage CloudWatch head already exists.
// When the billing observation lags behind the cumulative head, it is recorded
// with complete = 0 so it never corrupts the monotonic cumulative head while
// still freezing the pool and triggering pool-wide overage guards.
const INSERT_POSITIVE_OVERAGE_OBSERVATION_SQL: &str = "INSERT INTO lightsail_network_observations (
    observation_id, allowance_pool_id, source_kind,
    coverage_start_ms, coverage_end_ms, observed_at_ms,
    complete, network_out_bytes, billed_overage_microusd,
    payload_digest_hex, producer_executor_id,
    producer_revision, network_in_bytes,
    earned_allowance_bytes, safe_allowance_bytes,
    contributed_instance_seconds
)
SELECT ?1, ?2, ?3, ?4, ?5, ?6,
       CASE
           WHEN (
               ?4 = CAST(strftime('%s', ?16 || '-01') AS INTEGER) * 1000
               OR EXISTS (
                   SELECT 1 FROM lightsail_network_observations prev_head
                    WHERE prev_head.allowance_pool_id = ?2
                      AND prev_head.complete = 1
                      AND prev_head.coverage_start_ms = ?4
               )
           )
           AND NOT EXISTS (
               SELECT 1 FROM lightsail_network_observations existing
                WHERE existing.allowance_pool_id = ?2
                  AND existing.complete = 1
                  AND (
                      existing.coverage_start_ms != ?4
                      OR existing.coverage_end_ms > ?5
                      OR existing.observed_at_ms > ?6
                      OR (
                          existing.observed_at_ms = ?6
                          AND existing.observation_id >= ?1
                      )
                      OR COALESCE(existing.network_in_bytes, 0) > ?12
                      OR COALESCE(existing.network_out_bytes, 0) > ?7
                      OR COALESCE(existing.contributed_instance_seconds, 0) > ?15
                      OR COALESCE(existing.earned_allowance_bytes, 0) > ?13
                      OR COALESCE(existing.safe_allowance_bytes, 0) > ?14
                      OR COALESCE(existing.billed_overage_microusd, 0) > COALESCE(?8, 0)
                  )
           )
           THEN 1
           ELSE 0
       END,
       ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15
 WHERE COALESCE(?8, 0) > 0
   AND EXISTS (
     SELECT 1 FROM lightsail_allowance_pools p
      WHERE p.allowance_pool_id = ?2
        AND p.state = 'open'
        AND p.billing_month = ?16
        AND p.included_transfer_bytes = ?17
        AND p.per_instance_monthly_transfer_bytes = ?18
        AND p.maximum_contributing_instances = ?19
        AND p.safety_basis_points = ?20
        AND p.model_revision = ?21
        AND p.model_generation = ?22
 )
   AND NOT EXISTS (
     SELECT 1 FROM lightsail_network_observations dup
      WHERE dup.observation_id = ?1
 )
   AND (
     (
         ?3 = 'billing'
         AND ?4 >= CAST(strftime('%s', ?16 || '-01') AS INTEGER) * 1000
         AND ?5 <= CAST(strftime('%s', ?16 || '-01', '+1 month') AS INTEGER) * 1000
     )
     OR NOT EXISTS (
         SELECT 1 FROM lightsail_network_observations existing
          WHERE existing.allowance_pool_id = ?2
            AND existing.complete = 1
            AND existing.coverage_start_ms != ?4
     )
 )";

const INSERT_OBSERVATION_METADATA_SQL: &str = "INSERT INTO lightsail_network_observation_metadata (
    observation_id,
    allowance_pool_id,
    overstated_withholding_bytes,
    model_revision,
    model_generation,
    contributor_model_digest_hex
)
SELECT ?1,
       ?2,
       COALESCE(
           ?3,
           (SELECT NULLIF(pp.overstated_withholding_bytes, 0)
              FROM lightsail_allowance_pools pp
             WHERE pp.allowance_pool_id = ?2)
       ),
       ?4,
       ?5,
       ?6
 WHERE changes() = 1";

const FREEZE_POOL_ON_OVERAGE_SQL: &str = "UPDATE lightsail_allowance_pools
   SET state = 'frozen',
       updated_at_ms = MAX(updated_at_ms, ?2)
 WHERE allowance_pool_id = ?1
   AND state = 'open'
   AND changes() = 1";

/// Pool-scoped permanent observation fence namespace in `idempotency_records`.
///
/// Rollout invariant (P1 & N4): production (`main`) has never written bare-ID
/// fence rows. Composite `{allowance_pool_id}/{observation_id}` keys are the
/// sole production write format, and enabling `:reconcile-observations` MUST
/// follow Worker-first deployment (deploy this Worker and drain pre-reconcile
/// Worker isolates before rolling out observers that invoke `:reconcile-observations`).
/// Verified legacy bare-ID reads (`O1`) and recovery audits (`P4`) are retained
/// defensively for any pre-cutover state.
const OBSERVATION_FENCE_SCOPE: &str = "lightsail-network-observation-fence/v1";
const OBSERVATION_RECONCILE_REQUEST_SCHEMA: &str = "carrack-lightsail-observation-reconcile/v1";
const OBSERVATION_RECONCILE_RESPONSE_SCHEMA: &str = "carrack-lightsail-observation-reconciled/v1";
const MAX_RECONCILE_LOOKUP_IDS: usize = 33;
const MAX_RECONCILE_FENCE_IDS: usize = 32;

/// N2: Pool-scoped composite key in `idempotency_records` for observation
/// fences. Both `allowance_pool_id` and `observation_id` pass `valid_identifier`
/// (`[a-z0-9._:-]`, never containing `/`), so `{pool_id}/{observation_id}` is
/// strictly injective and prevents reconciling one pool from fencing another.
fn observation_fence_key(allowance_pool_id: &str, observation_id: &str) -> String {
    format!("{allowance_pool_id}/{observation_id}")
}

fn observation_fence_digest_hex(allowance_pool_id: &str, observation_id: &str) -> String {
    sha256_hex(format!(
        "{OBSERVATION_FENCE_SCOPE}\0{allowance_pool_id}\0{observation_id}"
    ))
}

/// N1: Deterministic audit event ID derived solely from the pool ID, canonical
/// sorted fence target list, and trimmed operator reason so fences and their
/// audit record commit atomically in one D1 transaction without timestamp drift.
fn reconcile_fence_audit_event_id(
    allowance_pool_id: &str,
    canonical_fence_ids: &[String],
    audit_reason: &str,
) -> String {
    format!(
        "audit_{}",
        &sha256_hex(format!(
            "lightsail-reconcile/v1\0{allowance_pool_id}\0{}\0{}",
            canonical_fence_ids.join("\0"),
            audit_reason.trim()
        ))[..40]
    )
}

/// P4: Deterministic recovery audit event ID for a verified legacy bare-ID
/// fence whose original separate audit insert was interrupted before commit.
fn legacy_fence_recovery_audit_event_id(allowance_pool_id: &str, observation_id: &str) -> String {
    format!(
        "audit_{}",
        &sha256_hex(format!(
            "lightsail-reconcile-legacy-recovery/v1\0{allowance_pool_id}\0{observation_id}"
        ))[..40]
    )
}

/// P4 & Q2: Idempotently record recovery audit evidence inside the same D1 batch
/// whenever a verified pre-upgrade legacy bare-ID fence (`$.audit_event_id IS NULL`)
/// lacks an existing audit record that UNAMBIGUOUSLY proves it audited this
/// original fence:
/// - either an earlier deterministic legacy-recovery record for `(pool, obs_id, legacy.created_at_ms)`,
/// - or an original `carrack-lightsail-observations-fenced/v1` record with the
///   exact `legacy.created_at_ms` where `newly_fenced_count == json_array_length(fence_observation_ids)`
///   (proving every listed ID was actually newly fenced in that request).
///
/// Ambiguous legacy records (e.g. a later `[A, B]` request with `newly_fenced_count = 1`)
/// never suppress recovery of an unaudited fence `A`.
const RECOVER_LEGACY_FENCE_AUDIT_SQL: &str = "INSERT OR IGNORE INTO audit_events (
    audit_event_id, actor, action, resource_kind,
    resource_id, detail_json, created_at_ms
)
SELECT ?1, 'control-api-token',
       'reconcile_lightsail_network_observations',
       'lightsail_allowance_pool', ?2,
       json_object(
           'schema', 'carrack-lightsail-observations-fenced-legacy-recovery/v1',
           'allowance_pool_id', ?2,
           'newly_fenced_count', 0,
           'recovered_legacy_fence_count', 1,
           'fence_observation_ids', json_array(?3),
           'original_fence_created_at_ms', legacy.created_at_ms,
           'original_audit_reason', 'unknown_legacy_fence_reason',
           'recovery_audit_reason', ?5
       ),
       legacy.created_at_ms
  FROM idempotency_records legacy
 WHERE legacy.scope = 'lightsail-network-observation-fence/v1'
   AND legacy.idempotency_key = ?3
   AND legacy.request_sha256_hex = ?4
   AND json_valid(legacy.response_json) = 1
   AND json_extract(legacy.response_json, '$.allowance_pool_id') = ?2
   AND json_extract(legacy.response_json, '$.audit_event_id') IS NULL
   AND NOT EXISTS (
       SELECT 1
         FROM audit_events existing
        WHERE existing.action = 'reconcile_lightsail_network_observations'
          AND existing.resource_kind = 'lightsail_allowance_pool'
          AND existing.resource_id = ?2
          AND json_valid(existing.detail_json) = 1
          AND EXISTS (
              SELECT 1
                FROM json_each(existing.detail_json, '$.fence_observation_ids') item
               WHERE item.value = ?3
          )
          AND (
              (
                  json_extract(existing.detail_json, '$.schema')
                      = 'carrack-lightsail-observations-fenced-legacy-recovery/v1'
                  AND json_extract(existing.detail_json, '$.original_fence_created_at_ms')
                      = legacy.created_at_ms
              )
              OR (
                  existing.created_at_ms = legacy.created_at_ms
                  AND json_extract(existing.detail_json, '$.schema')
                      = 'carrack-lightsail-observations-fenced/v1'
                  AND json_extract(existing.detail_json, '$.newly_fenced_count')
                      = json_array_length(existing.detail_json, '$.fence_observation_ids')
                  AND NOT EXISTS (
                      SELECT 1
                        FROM idempotency_records comp
                       WHERE comp.scope = 'lightsail-network-observation-fence/v1'
                         AND comp.idempotency_key = ?2 || '/' || ?3
                         AND json_valid(comp.response_json) = 1
                         AND json_extract(comp.response_json, '$.audit_event_id')
                             = existing.audit_event_id
                  )
              )
          )
   )";

/// N1 & O2: Build the atomic `audit_events` insert executed inside the exact
/// same D1 batch transaction as `FENCE_OBSERVATION_SQL`. Gates strictly on the
/// fence rows tagged with this request's deterministic `audit_event_id` (`?1`)
/// and derives `newly_fenced_count` and `fence_observation_ids` directly from
/// those newly inserted rows so a same-millisecond no-op with a different
/// reason writes zero audit events.
fn build_fence_audit_sql(fence_key_count: usize) -> String {
    debug_assert!((1..=MAX_RECONCILE_FENCE_IDS).contains(&fence_key_count));
    let placeholders = (0..fence_key_count)
        .map(|index| format!("?{}", index + 5))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "INSERT OR IGNORE INTO audit_events (
             audit_event_id, actor, action, resource_kind,
             resource_id, detail_json, created_at_ms
         )
         SELECT ?1, 'control-api-token',
                'reconcile_lightsail_network_observations',
                'lightsail_allowance_pool', ?2,
                json_object(
                    'schema', 'carrack-lightsail-observations-fenced/v1',
                    'allowance_pool_id', ?2,
                    'newly_fenced_count', COUNT(*),
                    'fence_observation_ids', json(json_group_array(
                        json_extract(f.response_json, '$.observation_id')
                    )),
                    'audit_reason', ?3
                ),
                ?4
           FROM (
               SELECT f.response_json
                 FROM idempotency_records f
                WHERE f.scope = 'lightsail-network-observation-fence/v1'
                  AND f.idempotency_key IN ({placeholders})
                  AND json_valid(f.response_json) = 1
                  AND json_extract(f.response_json, '$.audit_event_id') = ?1
                ORDER BY f.idempotency_key ASC
           ) f
          HAVING COUNT(*) > 0"
    )
}

fn valid_unique_observation_ids(ids: &[String], max_len: usize) -> bool {
    if ids.len() > max_len {
        return false;
    }
    let mut seen = std::collections::BTreeSet::new();
    ids.iter()
        .all(|id| valid_identifier(id) && seen.insert(id.as_str()))
}

fn valid_reconcile_observations(input: &ObservationReconciliationRequest) -> bool {
    input.schema == OBSERVATION_RECONCILE_REQUEST_SCHEMA
        && valid_text(&input.audit_reason)
        && (!input.lookup_observation_ids.is_empty() || !input.fence_observation_ids.is_empty())
        && valid_unique_observation_ids(&input.lookup_observation_ids, MAX_RECONCILE_LOOKUP_IDS)
        && valid_unique_observation_ids(&input.fence_observation_ids, MAX_RECONCILE_FENCE_IDS)
}

/// M5, N2 & O1: Atomically fence one uncommitted superseded `observation_id`
/// for `allowance_pool_id` (`?6`) in D1's `idempotency_records` under a
/// pool-scoped composite key (`?6 || '/' || ?1`) with permanent expiry
/// (`MAX_D1_SAFE_INTEGER`). Never fences an observation already committed for
/// this pool, and avoids writing a duplicate fence when a verified legacy bare
/// fence for this exact pool already exists.
const FENCE_OBSERVATION_SQL: &str = "INSERT OR IGNORE INTO idempotency_records (
    scope, idempotency_key, request_sha256_hex, response_status,
    response_json, created_at_ms, expires_at_ms
)
SELECT 'lightsail-network-observation-fence/v1', ?6 || '/' || ?1, ?2, 409, ?3, ?4, ?5
 WHERE EXISTS (
     SELECT 1 FROM lightsail_allowance_pools p
      WHERE p.allowance_pool_id = ?6
 )
   AND NOT EXISTS (
     SELECT 1 FROM lightsail_network_observations obs
      WHERE obs.allowance_pool_id = ?6
        AND obs.observation_id = ?1
 )
   AND NOT EXISTS (
     SELECT 1 FROM idempotency_records legacy
      WHERE legacy.scope = 'lightsail-network-observation-fence/v1'
        AND legacy.idempotency_key = ?1
        AND legacy.request_sha256_hex = ?2
        AND json_valid(legacy.response_json) = 1
        AND json_extract(legacy.response_json, '$.allowance_pool_id') = ?6
 )";

async fn observation_is_fenced(
    database: &D1Database,
    allowance_pool_id: &str,
    observation_id: &str,
) -> Result<bool> {
    let fence_key = observation_fence_key(allowance_pool_id, observation_id);
    let expected_digest = observation_fence_digest_hex(allowance_pool_id, observation_id);
    let found = database
        .prepare(
            "SELECT 1 AS fenced
               FROM idempotency_records
              WHERE scope = ?1
                AND (
                    idempotency_key = ?2
                    OR (
                        idempotency_key = ?3
                        AND request_sha256_hex = ?4
                        AND json_valid(response_json) = 1
                        AND json_extract(response_json, '$.allowance_pool_id') = ?5
                    )
                )
              LIMIT 1",
        )
        .bind(&[
            JsValue::from_str(OBSERVATION_FENCE_SCOPE),
            JsValue::from_str(&fence_key),
            JsValue::from_str(observation_id),
            JsValue::from_str(&expected_digest),
            JsValue::from_str(allowance_pool_id),
        ])?
        .first::<u8>(Some("fenced"))
        .await?
        .is_some();
    Ok(found)
}

const UPDATE_POOL_OVERSTATED_WITHHOLDING_SQL: &str = "UPDATE lightsail_allowance_pools
   SET overstated_withholding_bytes = ?2,
       updated_at_ms = MAX(updated_at_ms, ?3)
 WHERE allowance_pool_id = ?1
   AND changes() = 1
   AND EXISTS (
       SELECT 1 FROM lightsail_network_observations obs
        WHERE obs.observation_id = ?4
          AND obs.allowance_pool_id = ?1
          AND obs.complete = 1
   )
   AND NOT EXISTS (
       SELECT 1 FROM lightsail_network_observations newer
        WHERE newer.allowance_pool_id = ?1
          AND newer.complete = 1
          AND (
              newer.observed_at_ms > ?5
              OR (newer.observed_at_ms = ?5 AND newer.observation_id > ?4)
          )
   )";

fn monotonic(previous: &PreviousObservation, current: &Observation) -> bool {
    let head_advances = previous.observed_at_ms < current.observed_at_ms
        || (previous.observed_at_ms == current.observed_at_ms
            && previous.observation_id < current.identity);
    head_advances
        && previous.coverage_start_ms == current.coverage_start_ms
        && previous.coverage_end_ms <= current.coverage_end_ms
        && previous
            .network_in_bytes
            .is_none_or(|value| value <= current.network_in_bytes)
        && previous
            .network_out_bytes
            .is_none_or(|value| value <= current.network_out_bytes)
        && previous
            .contributed_instance_seconds
            .is_none_or(|value| value <= current.contributed_instance_seconds)
        && previous
            .earned_allowance_bytes
            .is_none_or(|value| value <= current.earned_allowance_bytes)
        && previous
            .safe_allowance_bytes
            .is_none_or(|value| value <= current.safe_allowance_bytes)
        && previous
            .billed_overage_microusd
            .is_none_or(|value| value <= current.billed_overage_microusd.unwrap_or(0))
}

fn leap_year(year: u64) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

fn days_from_civil(year: i64, month: u8, day: u8) -> Option<i64> {
    let m = i64::from(month);
    let d = i64::from(day);
    let y = year - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era.checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)
}

fn billing_month_bounds_ms(month: &str) -> Option<(u64, u64)> {
    let year = month.get(..4)?.parse::<i64>().ok()?;
    let number = month.get(5..)?.parse::<u8>().ok()?;
    if !(1..=12).contains(&number) {
        return None;
    }
    let (next_year, next_month) = if number == 12 {
        (year.checked_add(1)?, 1)
    } else {
        (year, number + 1)
    };
    let start_days = days_from_civil(year, number, 1)?;
    let end_days = days_from_civil(next_year, next_month, 1)?;
    let start_ms = u64::try_from(start_days.checked_mul(86_400_000)?).ok()?;
    let end_ms = u64::try_from(end_days.checked_mul(86_400_000)?).ok()?;
    Some((start_ms, end_ms))
}

fn billing_month_seconds(month: &str) -> Option<u64> {
    let year = month.get(..4)?.parse::<u64>().ok()?;
    let number = month.get(5..)?.parse::<u8>().ok()?;
    let days = match number {
        2 if leap_year(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        _ => return None,
    };
    Some(days * 24 * 60 * 60)
}

fn exact_allowance(pool: &PoolFacts, observation: &Observation) -> Option<(u64, u64)> {
    let per_instance = pool.per_instance_monthly_transfer_bytes?;
    let basis_points = pool.safety_basis_points?;
    let month_seconds = billing_month_seconds(&pool.billing_month)?;
    let earned = u128::from(per_instance)
        .checked_mul(u128::from(observation.contributed_instance_seconds))?
        / u128::from(month_seconds);
    let earned = u64::try_from(earned).ok()?;
    let safe = u128::from(earned).checked_mul(u128::from(basis_points))? / 10_000;
    Some((earned, u64::try_from(safe).ok()?))
}

/// Append one complete, monotonic AWS allowance observation.
#[expect(
    clippy::too_many_lines,
    reason = "validation, monotonicity, append, idempotency, and audit remain adjacent"
)]
pub async fn observe(
    request: &mut Request,
    database: &D1Database,
    now_ms: u64,
) -> Result<Response> {
    const SCOPE: &str = "lightsail-network-observation/v1";
    let (key, body, request_hash) = match admission(request).await? {
        Ok(value) => value,
        Err(response) => return Ok(response),
    };
    if let Some(response) = replay(database, SCOPE, &key, &request_hash).await? {
        return Ok(response);
    }
    let Ok(input) = serde_json::from_str::<Observation>(&body) else {
        return error_response(
            "invalid_lightsail_network_observation",
            "Lightsail network observation is invalid",
            400,
        );
    };
    if !valid_observation(&input, now_ms) {
        return error_response(
            "invalid_lightsail_network_observation",
            "Lightsail network observation is invalid",
            400,
        );
    }
    if input.billed_overage_microusd.unwrap_or(0) == 0
        && observation_is_fenced(database, &input.allowance_pool_id, &input.identity).await?
    {
        return error_response(
            "lightsail_network_observation_fenced",
            "Superseded Lightsail network observation has been fenced",
            409,
        );
    }
    let pool = database
        .prepare(
            "SELECT included_transfer_bytes, billing_month,
                    per_instance_monthly_transfer_bytes,
                    maximum_contributing_instances, safety_basis_points,
                    model_revision, model_generation, state
               FROM lightsail_allowance_pools WHERE allowance_pool_id = ?1",
        )
        .bind(&[JsValue::from_str(&input.allowance_pool_id)])?
        .first::<PoolFacts>(None)
        .await?;
    let Some(pool) = pool else {
        return error_response(
            "lightsail_allowance_pool_not_found",
            "Allowance pool does not exist",
            404,
        );
    };
    let exact = exact_allowance(&pool, &input);
    let (Some(per_instance), Some(max_instances), Some(safety_bps)) = (
        pool.per_instance_monthly_transfer_bytes,
        pool.maximum_contributing_instances,
        pool.safety_basis_points,
    ) else {
        return error_response(
            "lightsail_network_observation_pool_mismatch",
            "Observation exceeds or cannot update the allowance pool",
            409,
        );
    };
    let expected_model_revision = input
        .model_revision
        .as_deref()
        .unwrap_or(&pool.model_revision);
    let expected_model_generation = input.model_generation.unwrap_or(pool.model_generation);
    if pool.state != "open"
        || expected_model_revision != pool.model_revision
        || expected_model_generation != pool.model_generation
        || exact != Some((input.earned_allowance_bytes, input.safe_allowance_bytes))
        || input.earned_allowance_bytes > pool.included_transfer_bytes
    {
        return error_response(
            "lightsail_network_observation_pool_mismatch",
            "Observation exceeds or cannot update the allowance pool",
            409,
        );
    }
    let positive_overage = input.billed_overage_microusd.unwrap_or(0) > 0;
    let Some((month_start_ms, month_end_ms)) = billing_month_bounds_ms(&pool.billing_month) else {
        return error_response(
            "lightsail_network_observation_pool_mismatch",
            "Allowance pool billing month is invalid",
            409,
        );
    };
    let positive_billing_overage = positive_overage && input.source_kind == "billing";
    if positive_billing_overage
        && (input.coverage_start_ms < month_start_ms || input.coverage_end_ms > month_end_ms)
    {
        return error_response(
            "lightsail_network_observation_regression",
            "Billing overage observation coverage falls outside the pool billing month",
            409,
        );
    }
    let previous = database
        .prepare(
            "SELECT observation_id, coverage_start_ms, coverage_end_ms, observed_at_ms,
                    network_in_bytes, network_out_bytes, contributed_instance_seconds,
                    earned_allowance_bytes, safe_allowance_bytes, billed_overage_microusd
               FROM lightsail_network_observations
              WHERE allowance_pool_id = ?1
                AND complete = 1
              ORDER BY observed_at_ms DESC, observation_id DESC LIMIT 1",
        )
        .bind(&[JsValue::from_str(&input.allowance_pool_id)])?
        .first::<PreviousObservation>(None)
        .await?;
    if let Some(prev) = previous.as_ref() {
        if !positive_billing_overage && prev.coverage_start_ms != input.coverage_start_ms {
            return error_response(
                "lightsail_network_observation_regression",
                "Allowance observation coverage start mismatched",
                409,
            );
        }
        if !positive_overage && !monotonic(prev, &input) {
            return error_response(
                "lightsail_network_observation_regression",
                "Allowance observation counters or coverage regressed",
                409,
            );
        }
    }
    if let Some(executor_id) = input.producer_executor_id.as_deref() {
        let exists = database
            .prepare("SELECT 1 AS present FROM executors WHERE executor_id = ?1")
            .bind(&[JsValue::from_str(executor_id)])?
            .first::<u8>(Some("present"))
            .await?
            .is_some();
        if !exists {
            return error_response(
                "lightsail_network_observation_producer_not_found",
                "Producer executor does not exist",
                409,
            );
        }
    }
    let advances_head = previous.as_ref().map_or_else(
        || !positive_billing_overage || input.coverage_start_ms == month_start_ms,
        |prev| prev.coverage_start_ms == input.coverage_start_ms && monotonic(prev, &input),
    );
    let full_model_bound = input.model_revision.is_some() && input.model_generation.is_some();
    let bound_model_revision = full_model_bound
        .then_some(input.model_revision.as_deref())
        .flatten();
    let bound_model_generation = full_model_bound.then_some(input.model_generation).flatten();
    let bound_model_digest = full_model_bound.then(|| {
        contributor_model_digest_hex(
            &input.allowance_pool_id,
            &pool.billing_month,
            pool.included_transfer_bytes,
            per_instance,
            max_instances,
            safety_bps,
            expected_model_revision,
            expected_model_generation,
        )
    });
    let response = json!({
        "observation_id": input.identity,
        "allowance_pool_id": input.allowance_pool_id,
        "coverage_start_ms": input.coverage_start_ms,
        "coverage_end_ms": input.coverage_end_ms,
        "observed_at_ms": input.observed_at_ms,
        "complete": !positive_overage || advances_head,
        "pool_frozen": positive_overage,
        "overstated_withholding_bytes": input.overstated_withholding_bytes,
        "model_revision": bound_model_revision,
        "model_generation": bound_model_generation,
        "payload_digest_hex": input.payload_digest_hex
    })
    .to_string();
    let audit_id = format!("audit_{}", &sha256_hex(format!("{SCOPE}:{key}"))[..40]);
    let mut insert_binds = vec![
        JsValue::from_str(&input.identity),
        JsValue::from_str(&input.allowance_pool_id),
        JsValue::from_str(&input.source_kind),
        value_u64(input.coverage_start_ms)?,
        value_u64(input.coverage_end_ms)?,
        value_u64(input.observed_at_ms)?,
        value_u64(input.network_out_bytes)?,
        input
            .billed_overage_microusd
            .map_or(Ok(JsValue::NULL), value_u64)?,
        JsValue::from_str(&input.payload_digest_hex),
        input
            .producer_executor_id
            .as_deref()
            .map_or(JsValue::NULL, JsValue::from_str),
        JsValue::from_str(&input.producer_revision),
        value_u64(input.network_in_bytes)?,
        value_u64(input.earned_allowance_bytes)?,
        value_u64(input.safe_allowance_bytes)?,
        value_u64(input.contributed_instance_seconds)?,
        JsValue::from_str(&pool.billing_month),
        value_u64(pool.included_transfer_bytes)?,
        value_u64(per_instance)?,
        value_u64(max_instances)?,
        value_u64(safety_bps)?,
        JsValue::from_str(expected_model_revision),
        value_u64(expected_model_generation)?,
    ];
    let insert_sql = if positive_overage {
        INSERT_POSITIVE_OVERAGE_OBSERVATION_SQL
    } else {
        let expected_fence_digest =
            observation_fence_digest_hex(&input.allowance_pool_id, &input.identity);
        insert_binds.push(JsValue::from_str(&expected_fence_digest));
        INSERT_MONOTONIC_OBSERVATION_SQL
    };
    let mut statements = vec![
        database.prepare(insert_sql).bind(&insert_binds)?,
        database.prepare(INSERT_OBSERVATION_METADATA_SQL).bind(&[
            JsValue::from_str(&input.identity),
            JsValue::from_str(&input.allowance_pool_id),
            input
                .overstated_withholding_bytes
                .map_or(Ok(JsValue::NULL), value_u64)?,
            bound_model_revision.map_or(JsValue::NULL, JsValue::from_str),
            bound_model_generation.map_or(Ok(JsValue::NULL), value_u64)?,
            bound_model_digest
                .as_deref()
                .map_or(JsValue::NULL, JsValue::from_str),
        ])?,
        conditional_idempotency_statement(
            database,
            SCOPE,
            &key,
            &request_hash,
            201,
            &response,
            now_ms,
            now_ms.saturating_add(IDEMPOTENCY_TTL_MS),
        )?,
        database
            .prepare(
                "INSERT INTO audit_events (
                     audit_event_id, actor, action, resource_kind,
                     resource_id, detail_json, created_at_ms
                 )
                 SELECT ?1, 'control-api-token',
                        'observe_lightsail_network_allowance',
                        'lightsail_allowance_pool', ?2, ?3, ?4
                  WHERE changes() = 1",
            )
            .bind(&[
                JsValue::from_str(&audit_id),
                JsValue::from_str(&input.allowance_pool_id),
                JsValue::from_str(
                    &json!({
                        "schema": "carrack-lightsail-network-observed/v1",
                        "observation_id": input.identity,
                        "payload_digest_hex": input.payload_digest_hex,
                        "producer_revision": input.producer_revision,
                        "overstated_withholding_bytes": input.overstated_withholding_bytes,
                        "model_revision": bound_model_revision,
                        "model_generation": bound_model_generation,
                        "contributor_model_digest_hex": bound_model_digest,
                        "audit_reason": input.audit_reason
                    })
                    .to_string(),
                ),
                value_u64(now_ms)?,
            ])?,
    ];
    if positive_overage {
        statements.push(database.prepare(FREEZE_POOL_ON_OVERAGE_SQL).bind(&[
            JsValue::from_str(&input.allowance_pool_id),
            value_u64(now_ms)?,
        ])?);
    }
    if let Some(withheld_bytes) = input.overstated_withholding_bytes {
        statements.push(
            database
                .prepare(UPDATE_POOL_OVERSTATED_WITHHOLDING_SQL)
                .bind(&[
                    JsValue::from_str(&input.allowance_pool_id),
                    value_u64(withheld_bytes)?,
                    value_u64(now_ms)?,
                    JsValue::from_str(&input.identity),
                    value_u64(input.observed_at_ms)?,
                ])?,
        );
    }
    let changes = crate::d1_compat::batch_changes(database, statements).await;
    let Ok(counts) = changes else {
        if let Ok(Some(replayed)) = replay(database, SCOPE, &key, &request_hash).await {
            return Ok(replayed);
        }
        return error_response(
            "lightsail_network_observation_ambiguous",
            "Observation persistence outcome is ambiguous; retry with the same idempotency key",
            503,
        );
    };
    if counts.first().copied().unwrap_or(0) == 0 {
        if let Some(replayed) = replay(database, SCOPE, &key, &request_hash).await? {
            return Ok(replayed);
        }
        if !positive_overage
            && observation_is_fenced(database, &input.allowance_pool_id, &input.identity).await?
        {
            return error_response(
                "lightsail_network_observation_fenced",
                "Superseded Lightsail network observation has been fenced",
                409,
            );
        }
        return error_response(
            "lightsail_network_observation_regression",
            "Allowance observation head or counters conflicted concurrently",
            409,
        );
    }
    Ok(Response::ok(response)?
        .with_status(201)
        .with_headers(no_store_headers()?))
}

/// M3 & M5: Authoritatively look up immutable observation timestamps by ID
/// and/or atomically fence uncommitted superseded in-flight observation IDs in
/// D1, returning the pool's primary-consistent head and exact per-ID outcomes.
#[expect(
    clippy::too_many_lines,
    reason = "bounded validation, atomic D1 fencing batch, primary-consistent head read, and per-ID status assembly stay cohesive"
)]
pub async fn reconcile_observations(
    request: &mut Request,
    database: &D1Database,
    allowance_pool_id: &str,
    now_ms: u64,
) -> Result<Response> {
    if !valid_identifier(allowance_pool_id) {
        return error_response(
            "invalid_lightsail_allowance_request",
            "Allowance pool identifier is invalid",
            400,
        );
    }
    let content_type = request
        .headers()
        .get("content-type")?
        .and_then(|value| value.split(';').next().map(str::trim).map(str::to_owned));
    let body = request.text().await?;
    if content_type.as_deref() != Some("application/json") || body.len() > MAX_BODY_BYTES {
        return error_response(
            "invalid_lightsail_allowance_request",
            "Lightsail observation reconciliation request is invalid",
            400,
        );
    }
    let Ok(input) = serde_json::from_str::<ObservationReconciliationRequest>(&body) else {
        return error_response(
            "invalid_lightsail_allowance_request",
            "Lightsail observation reconciliation request is invalid",
            400,
        );
    };
    if !valid_reconcile_observations(&input) {
        return error_response(
            "invalid_lightsail_allowance_request",
            "Lightsail observation reconciliation request is invalid",
            400,
        );
    }
    let pool_exists = database
        .prepare(
            "SELECT 1 AS present
               FROM lightsail_allowance_pools
              WHERE allowance_pool_id = ?1",
        )
        .bind(&[JsValue::from_str(allowance_pool_id)])?
        .first::<u8>(Some("present"))
        .await?
        .is_some();
    if !pool_exists {
        return error_response(
            "lightsail_allowance_pool_not_found",
            "Allowance pool does not exist",
            404,
        );
    }

    if !input.fence_observation_ids.is_empty() {
        let mut canonical_fence_ids = input.fence_observation_ids.clone();
        canonical_fence_ids.sort();
        let audit_id = reconcile_fence_audit_event_id(
            allowance_pool_id,
            &canonical_fence_ids,
            &input.audit_reason,
        );
        let mut statements = Vec::with_capacity(canonical_fence_ids.len() * 2 + 1);
        let mut audit_binds = Vec::with_capacity(canonical_fence_ids.len() + 4);
        let trimmed_reason = input.audit_reason.trim();
        audit_binds.push(JsValue::from_str(&audit_id));
        audit_binds.push(JsValue::from_str(allowance_pool_id));
        audit_binds.push(JsValue::from_str(trimmed_reason));
        audit_binds.push(value_u64(now_ms)?);

        for obs_id in &canonical_fence_ids {
            let digest = observation_fence_digest_hex(allowance_pool_id, obs_id);
            let fence_body = json!({
                "error": {
                    "code": "lightsail_network_observation_fenced",
                    "message": "Superseded Lightsail network observation has been fenced"
                },
                "allowance_pool_id": allowance_pool_id,
                "observation_id": obs_id,
                "audit_event_id": audit_id
            })
            .to_string();
            statements.push(database.prepare(FENCE_OBSERVATION_SQL).bind(&[
                JsValue::from_str(obs_id),
                JsValue::from_str(&digest),
                JsValue::from_str(&fence_body),
                value_u64(now_ms)?,
                value_u64(MAX_D1_SAFE_INTEGER)?,
                JsValue::from_str(allowance_pool_id),
            ])?);
            let recovery_audit_id = legacy_fence_recovery_audit_event_id(allowance_pool_id, obs_id);
            statements.push(database.prepare(RECOVER_LEGACY_FENCE_AUDIT_SQL).bind(&[
                JsValue::from_str(&recovery_audit_id),
                JsValue::from_str(allowance_pool_id),
                JsValue::from_str(obs_id),
                JsValue::from_str(&digest),
                JsValue::from_str(trimmed_reason),
            ])?);
            let fence_key = observation_fence_key(allowance_pool_id, obs_id);
            audit_binds.push(JsValue::from_str(&fence_key));
        }
        // N1, O2 & P4: Commit the deterministic new-fence audit event (and any
        // legacy bare-fence recovery audit rows) in the EXACT same D1 batch
        // transaction as the fence writes.
        let audit_sql = build_fence_audit_sql(canonical_fence_ids.len());
        statements.push(database.prepare(&audit_sql).bind(&audit_binds)?);
        let _ = crate::d1_compat::batch_changes(database, statements).await?;
    }

    let latest = database
        .prepare(
            "SELECT observation_id, observed_at_ms, coverage_end_ms, complete
               FROM lightsail_network_observations
              WHERE allowance_pool_id = ?1
                AND complete = 1
              ORDER BY observed_at_ms DESC, observation_id DESC
              LIMIT 1",
        )
        .bind(&[JsValue::from_str(allowance_pool_id)])?
        .first::<ObservationLookupRow>(None)
        .await?;

    let mut looked_up = Vec::with_capacity(input.lookup_observation_ids.len());
    for obs_id in &input.lookup_observation_ids {
        let row = database
            .prepare(
                "SELECT observation_id, observed_at_ms, coverage_end_ms, complete
                   FROM lightsail_network_observations
                  WHERE allowance_pool_id = ?1
                    AND observation_id = ?2",
            )
            .bind(&[
                JsValue::from_str(allowance_pool_id),
                JsValue::from_str(obs_id),
            ])?
            .first::<ObservationLookupRow>(None)
            .await?;
        if let Some(found) = row {
            looked_up.push(json!({
                "observation_id": found.observation_id,
                "status": "committed",
                "observed_at_ms": found.observed_at_ms,
                "coverage_end_ms": found.coverage_end_ms,
                "complete": found.complete == 1
            }));
        } else {
            looked_up.push(json!({
                "observation_id": obs_id,
                "status": "not_found"
            }));
        }
    }

    let mut fenced = Vec::with_capacity(input.fence_observation_ids.len());
    for obs_id in &input.fence_observation_ids {
        let row = database
            .prepare(
                "SELECT observation_id, observed_at_ms, coverage_end_ms, complete
                   FROM lightsail_network_observations
                  WHERE allowance_pool_id = ?1
                    AND observation_id = ?2",
            )
            .bind(&[
                JsValue::from_str(allowance_pool_id),
                JsValue::from_str(obs_id),
            ])?
            .first::<ObservationLookupRow>(None)
            .await?;
        if let Some(found) = row {
            fenced.push(json!({
                "observation_id": found.observation_id,
                "status": "committed",
                "observed_at_ms": found.observed_at_ms,
                "coverage_end_ms": found.coverage_end_ms,
                "complete": found.complete == 1
            }));
            continue;
        }
        let expected_digest = observation_fence_digest_hex(allowance_pool_id, obs_id);
        let fence_key = observation_fence_key(allowance_pool_id, obs_id);
        let fence_row = database
            .prepare(
                "SELECT request_sha256_hex
                   FROM idempotency_records
                  WHERE scope = ?1
                    AND (
                        idempotency_key = ?2
                        OR (
                            idempotency_key = ?3
                            AND request_sha256_hex = ?4
                            AND json_valid(response_json) = 1
                            AND json_extract(response_json, '$.allowance_pool_id') = ?5
                        )
                    )
                  LIMIT 1",
            )
            .bind(&[
                JsValue::from_str(OBSERVATION_FENCE_SCOPE),
                JsValue::from_str(&fence_key),
                JsValue::from_str(obs_id),
                JsValue::from_str(&expected_digest),
                JsValue::from_str(allowance_pool_id),
            ])?
            .first::<FenceDigestRow>(None)
            .await?;
        if fence_row.is_some_and(|r| r.request_sha256_hex == expected_digest) {
            fenced.push(json!({
                "observation_id": obs_id,
                "status": "fenced"
            }));
        } else {
            fenced.push(json!({
                "observation_id": obs_id,
                "status": "conflict"
            }));
        }
    }

    let headers = no_store_headers()?;
    Ok(Response::from_json(&json!({
        "schema": OBSERVATION_RECONCILE_RESPONSE_SCHEMA,
        "allowance_pool_id": allowance_pool_id,
        "latest_observation_id": latest.as_ref().map(|r| r.observation_id.as_str()),
        "latest_observed_at_ms": latest.as_ref().map(|r| r.observed_at_ms),
        "latest_coverage_end_ms": latest.as_ref().map(|r| r.coverage_end_ms),
        "looked_up": looked_up,
        "fenced": fenced
    }))?
    .with_headers(headers))
}

/// Return bounded pool, latest-observation, and active-reservation facts.
pub async fn list(database: &D1Database) -> Result<Response> {
    let rows = database
        .prepare(
            "SELECT pool.allowance_pool_id, pool.aws_account_id, pool.aws_region,
                    pool.bundle_id, pool.billing_month,
                    pool.included_transfer_bytes,
                    pool.per_instance_monthly_transfer_bytes,
                    pool.maximum_contributing_instances,
                    pool.safety_basis_points, pool.safety_reserve_bytes,
                    COALESCE(
                        observation_meta.overstated_withholding_bytes,
                        pool.overstated_withholding_bytes
                    ) overstated_withholding_bytes,
                    pool.state, pool.model_revision, pool.model_generation, pool.created_at_ms,
                    pool.updated_at_ms,
                    observation.observation_id latest_observation_id,
                    observation.observed_at_ms latest_observed_at_ms,
                    observation.coverage_end_ms latest_coverage_end_ms,
                    observation.network_in_bytes latest_network_in_bytes,
                    observation.network_out_bytes latest_network_out_bytes,
                    observation.contributed_instance_seconds
                        latest_contributed_instance_seconds,
                    observation.earned_allowance_bytes
                        latest_earned_allowance_bytes,
                    observation.safe_allowance_bytes latest_safe_allowance_bytes,
                    COALESCE((
                        SELECT MAX(overage.billed_overage_microusd)
                          FROM lightsail_network_observations overage
                         WHERE overage.allowance_pool_id = pool.allowance_pool_id
                           AND overage.billed_overage_microusd IS NOT NULL
                    ), observation.billed_overage_microusd)
                        latest_billed_overage_microusd,
                    COALESCE(reservation.active_reserved_network_bytes, 0)
                        active_reserved_network_bytes,
                    COALESCE(reservation.active_reservation_count, 0)
                        active_reservation_count,
                    reservation.unsettled_settling_floor_ms
               FROM lightsail_allowance_pools pool
               LEFT JOIN lightsail_network_observations observation
                 ON observation.observation_id = (
                    SELECT latest.observation_id
                      FROM lightsail_network_observations latest
                     WHERE latest.allowance_pool_id = pool.allowance_pool_id
                       AND latest.complete = 1
                     ORDER BY latest.observed_at_ms DESC,
                              latest.observation_id DESC
                     LIMIT 1
                )
               LEFT JOIN lightsail_network_observation_metadata observation_meta
                 ON observation_meta.observation_id = observation.observation_id
               LEFT JOIN (
                    SELECT r.allowance_pool_id,
                           SUM(r.reserved_network_bytes)
                               active_reserved_network_bytes,
                           COUNT(*) active_reservation_count,
                           MAX(
                               CASE
                                   WHEN EXISTS (
                                       SELECT 1 FROM task_attempts crossed
                                        WHERE crossed.task_id = t.task_id
                                          AND MAX(COALESCE(crossed.max_granted_lease_expires_at_ms, crossed.lease_expires_at_ms), crossed.lease_expires_at_ms)
                                              > CAST(strftime('%s', p0.billing_month || '-01', '+1 month') AS INTEGER) * 1000
                                   ) THEN NULL
                                   WHEN t.task_kind = 'backup.repair' THEN
                                       COALESCE((
                                           SELECT MAX(MAX(COALESCE(a.max_granted_lease_expires_at_ms, a.lease_expires_at_ms), a.lease_expires_at_ms))
                                             FROM task_attempts a
                                            WHERE a.task_id = t.task_id
                                       ), t.updated_at_ms) + 1200000
                                   ELSE
                                       COALESCE((
                                           SELECT MAX(MAX(COALESCE(a.max_granted_lease_expires_at_ms, a.lease_expires_at_ms), a.lease_expires_at_ms))
                                             FROM task_attempts a
                                            WHERE a.task_id = t.task_id
                                       ), t.updated_at_ms)
                               END
                           ) unsettled_settling_floor_ms
                      FROM allowance_reservations r
                      JOIN lightsail_allowance_pools p0
                        ON p0.allowance_pool_id = r.allowance_pool_id
                      JOIN tasks t ON t.task_id = r.task_id
                     WHERE r.state = 'active'
                     GROUP BY r.allowance_pool_id
               ) reservation
                 ON reservation.allowance_pool_id = pool.allowance_pool_id
              ORDER BY pool.billing_month DESC, pool.aws_region, pool.bundle_id
              LIMIT 100",
        )
        .all()
        .await?
        .results::<PoolView>()?;
    let headers = no_store_headers()?;
    Ok(Response::from_json(&json!({
        "allowance_pools": rows,
        "supported_observation_schemas": [OBSERVATION_SCHEMA_V1, OBSERVATION_SCHEMA_V2, OBSERVATION_SCHEMA_V3],
        "supports_observation_reconcile": true,
        "page_limit": 100
    }))?
    .with_headers(headers))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_contract_is_strict() {
        let input: PoolConfiguration = serde_json::from_str(
            r#"{"schema":"carrack-lightsail-allowance-pool/v2",
            "allowance_pool_id":"tokyo-nano-2026-07",
            "aws_account_id":"123456789012","aws_region":"ap-northeast-1",
            "bundle_id":"nano_3_0","billing_month":"2026-07",
            "included_transfer_bytes":1000000,
            "per_instance_monthly_transfer_bytes":500000,
            "maximum_contributing_instances":2,"safety_basis_points":7000,
            "safety_reserve_bytes":100000,
            "model_revision":"lightsail-v1",
            "audit_reason":"Configure exact monthly allowance pool"}"#,
        )
        .unwrap();
        assert!(valid_pool(&input));
    }

    #[test]
    fn model_revision_contract_requires_exact_totals() {
        let mut input: ContributorModelChange = serde_json::from_str(
            r#"{"schema":"carrack-lightsail-allowance-model-revision/v1",
            "expected_per_instance_monthly_transfer_bytes":1024000000000,
            "expected_maximum_contributing_instances":2,
            "expected_included_transfer_bytes":2048000000000,
            "expected_model_revision":"aws-lightsail-bundle-v1",
            "new_per_instance_monthly_transfer_bytes":1024000000000,
            "new_maximum_contributing_instances":5,
            "new_included_transfer_bytes":5120000000000,
            "new_model_revision":"aws-lightsail-bundle-v2",
            "audit_reason":"Expand the exact August Virginia contributor model"}"#,
        )
        .unwrap();
        assert!(valid_model_revision(&input));
        input.new_included_transfer_bytes -= 1;
        assert!(!valid_model_revision(&input));
    }

    #[test]
    fn observation_regression_is_rejected() {
        let previous = PreviousObservation {
            observation_id: "observation-prev".to_owned(),
            coverage_start_ms: 1,
            coverage_end_ms: 10,
            observed_at_ms: 11,
            network_in_bytes: Some(100),
            network_out_bytes: Some(200),
            contributed_instance_seconds: Some(10),
            earned_allowance_bytes: Some(1_000),
            safe_allowance_bytes: Some(700),
            billed_overage_microusd: Some(0),
        };
        let current = Observation {
            schema: "carrack-lightsail-network-observation/v1".to_owned(),
            identity: "observation-next".to_owned(),
            allowance_pool_id: "pool".to_owned(),
            source_kind: "cloudwatch".to_owned(),
            coverage_start_ms: 1,
            coverage_end_ms: 20,
            observed_at_ms: 21,
            network_in_bytes: 99,
            network_out_bytes: 201,
            contributed_instance_seconds: 20,
            earned_allowance_bytes: 1_100,
            safe_allowance_bytes: 770,
            overstated_withholding_bytes: None,
            model_revision: Some("m1".to_owned()),
            model_generation: Some(1),
            billed_overage_microusd: Some(0),
            payload_digest_hex: "ab".repeat(32),
            producer_executor_id: None,
            producer_revision: "observer-v1".to_owned(),
            audit_reason: "Observe exact cumulative network counters".to_owned(),
        };
        assert!(!monotonic(&previous, &current));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "tests exact allowance math alongside staged v1/v2 observation contract and billing model fence"
    )]
    fn allowance_is_recomputed_from_control_plane_policy() {
        let pool = PoolFacts {
            included_transfer_bytes: 2_000_000,
            billing_month: "2028-02".to_owned(),
            per_instance_monthly_transfer_bytes: Some(1_000_000),
            maximum_contributing_instances: Some(2),
            safety_basis_points: Some(7_000),
            model_revision: "m1".to_owned(),
            model_generation: 1,
            state: "open".to_owned(),
        };
        let mut observation = Observation {
            schema: "carrack-lightsail-network-observation/v1".to_owned(),
            identity: "observation-next".to_owned(),
            allowance_pool_id: "pool".to_owned(),
            source_kind: "cloudwatch".to_owned(),
            coverage_start_ms: 1,
            coverage_end_ms: 20,
            observed_at_ms: 21,
            network_in_bytes: 100,
            network_out_bytes: 201,
            contributed_instance_seconds: 1_252_800,
            earned_allowance_bytes: 500_000,
            safe_allowance_bytes: 350_000,
            overstated_withholding_bytes: Some(0),
            model_revision: Some("m1".to_owned()),
            model_generation: Some(1),
            billed_overage_microusd: Some(0),
            payload_digest_hex: "a".repeat(64),
            producer_executor_id: None,
            producer_revision: "runtime-v1".to_owned(),
            audit_reason: "Observe complete cumulative runtime allowance".to_owned(),
        };
        assert_eq!(
            exact_allowance(&pool, &observation),
            Some((500_000, 350_000))
        );
        observation.safe_allowance_bytes += 1;
        assert_ne!(
            exact_allowance(&pool, &observation),
            Some((
                observation.earned_allowance_bytes,
                observation.safe_allowance_bytes
            ))
        );

        // G1: Validate an exact observer-generated observation JSON (including
        // `carrack-lightsail-allowance-observer-v0.1.0`, `lno_...`, and null executor).
        let generated_json = r#"{
            "schema": "carrack-lightsail-network-observation/v1",
            "observation_id": "lno_0123456789abcdef0123456789abcdef01234567",
            "allowance_pool_id": "pool",
            "source_kind": "cloudwatch",
            "coverage_start_ms": 1,
            "coverage_end_ms": 20,
            "observed_at_ms": 20,
            "network_in_bytes": 100,
            "network_out_bytes": 201,
            "contributed_instance_seconds": 1252800,
            "earned_allowance_bytes": 500000,
            "safe_allowance_bytes": 350000,
            "overstated_withholding_bytes": 0,
            "model_revision": "rev-1",
            "model_generation": 1,
            "billed_overage_microusd": 0,
            "payload_digest_hex": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "producer_executor_id": null,
            "producer_revision": "carrack-lightsail-allowance-observer-v0.1.0",
            "audit_reason": "Observe complete cumulative Lightsail transfer allowance"
        }"#;
        let parsed: Observation = serde_json::from_str(generated_json).unwrap();
        assert!(valid_observation(&parsed, 25));
        assert_eq!(exact_allowance(&pool, &parsed), Some((500_000, 350_000)));
        assert!(
            !valid_identifier("carrack-lightsail-allowance-observer/0.1.0"),
            "G1: slash in producer_revision must remain rejected by Worker validator"
        );
        // J3, K4, K5 & L4: v3 requires model_revision, model_generation, and
        // overstated_withholding_bytes across all 4 source kinds; v2 preserves
        // rollout compatibility with base observers omitting model_generation
        // (persisted with NULL metadata binding so dispatch/reserve lowering stay fenced).
        let mut v3_obs = parsed.clone();
        v3_obs.schema = OBSERVATION_SCHEMA_V3.to_owned();
        assert!(valid_observation(&v3_obs, 25));
        for kind in ["cloudwatch", "billing", "inventory", "calibration"] {
            let mut k = v3_obs.clone();
            k.source_kind = kind.to_owned();
            assert!(
                valid_observation(&k, 25),
                "L4: v3 must preserve source_kind={kind}"
            );
        }
        let mut v3_missing_model = v3_obs.clone();
        v3_missing_model.model_revision = None;
        assert!(
            !valid_observation(&v3_missing_model, 25),
            "L4: v3 observation omitting model_revision must be rejected"
        );
        let mut v3_missing_gen = v3_obs.clone();
        v3_missing_gen.model_generation = None;
        assert!(
            !valid_observation(&v3_missing_gen, 25),
            "K5/L4: v3 observation omitting model_generation must be rejected"
        );
        let mut v3_long_rev = v3_obs.clone();
        v3_long_rev.model_revision = Some("r".repeat(128));
        assert!(
            valid_observation(&v3_long_rev, 25),
            "K4: v3 observation must accept 128-character model_revision"
        );
        let mut v3_missing_withholding = v3_obs;
        v3_missing_withholding.overstated_withholding_bytes = None;
        assert!(
            !valid_observation(&v3_missing_withholding, 25),
            "L4: v3 observation omitting overstated_withholding_bytes must be rejected"
        );

        let mut v2_obs = parsed.clone();
        v2_obs.schema = OBSERVATION_SCHEMA_V2.to_owned();
        v2_obs.model_generation = None;
        assert!(
            valid_observation(&v2_obs, 25),
            "L4: v2 observation omitting model_generation must remain accepted during rollout"
        );
        let mut v2_missing_model = v2_obs.clone();
        v2_missing_model.model_revision = None;
        assert!(
            !valid_observation(&v2_missing_model, 25),
            "J3: v2 observation omitting model_revision must be rejected"
        );
        let mut v2_missing_withholding = v2_obs.clone();
        v2_missing_withholding.overstated_withholding_bytes = None;
        assert!(
            !valid_observation(&v2_missing_withholding, 25),
            "J3: v2 observation omitting overstated_withholding_bytes must be rejected"
        );
        let mut v2_billing_zero_genless = v2_obs.clone();
        v2_billing_zero_genless.source_kind = "billing".to_owned();
        v2_billing_zero_genless.billed_overage_microusd = Some(0);
        v2_billing_zero_genless.model_generation = None;
        assert!(
            !valid_observation(&v2_billing_zero_genless, 25),
            "M1: generation-less v2 zero-overage billing must be rejected"
        );
        v2_billing_zero_genless.model_generation = Some(1);
        assert!(
            valid_observation(&v2_billing_zero_genless, 25),
            "M1: generation-bound v2 zero-overage billing must be accepted"
        );
        v2_billing_zero_genless.model_generation = None;
        v2_billing_zero_genless.billed_overage_microusd = Some(500);
        assert!(
            valid_observation(&v2_billing_zero_genless, 25),
            "M1: positive-overage v2 billing freeze evidence without model_generation must remain accepted"
        );
        let mut v2_zero_gen = v2_obs;
        v2_zero_gen.model_generation = Some(0);
        assert!(
            !valid_observation(&v2_zero_gen, 25),
            "L4: v2 observation with invalid model_generation=0 must be rejected"
        );

        // J3 & J4: v1 accepts legacy revision-less cloudwatch/inventory/calibration
        // (persisted with model_revision=NULL so admission fences them) while
        // restricting revision-less billing strictly to positive-overage freezes.
        for kind in ["cloudwatch", "inventory", "calibration"] {
            let mut legacy_v1 = parsed.clone();
            legacy_v1.schema = OBSERVATION_SCHEMA_V1.to_owned();
            legacy_v1.source_kind = kind.to_owned();
            legacy_v1.model_revision = None;
            legacy_v1.overstated_withholding_bytes = None;
            assert!(
                valid_observation(&legacy_v1, 25),
                "J3: legacy v1 {kind} without model_revision must remain accepted during mixed-version rollout"
            );
        }
        let mut billing_zero = parsed;
        billing_zero.schema = OBSERVATION_SCHEMA_V1.to_owned();
        billing_zero.source_kind = "billing".to_owned();
        billing_zero.model_revision = None;
        billing_zero.billed_overage_microusd = Some(0);
        assert!(
            !valid_observation(&billing_zero, 25),
            "J4: revision-less zero-overage billing must be rejected"
        );
        billing_zero.model_revision = Some("rev-1".to_owned());
        billing_zero.model_generation = None;
        assert!(
            !valid_observation(&billing_zero, 25),
            "M1: generation-less v1 zero-overage billing must be rejected"
        );
        billing_zero.model_generation = Some(1);
        assert!(
            valid_observation(&billing_zero, 25),
            "M1: generation-bound v1 zero-overage billing must be accepted"
        );
        billing_zero.model_revision = None;
        billing_zero.model_generation = None;
        billing_zero.billed_overage_microusd = Some(500);
        assert!(
            valid_observation(&billing_zero, 25),
            "J4/M1: revision-less positive-overage billing freeze evidence must remain accepted"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "SQLite fixture exercises F4 delayed billing freeze, F5 model pinning, and F10 CAS-bound idempotency"
    )]
    fn tied_timestamp_lower_id_overage_is_rejected_and_monotonic_overage_freezes_pool() {
        use rusqlite::{Connection, params};

        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE lightsail_allowance_pools (
                 allowance_pool_id TEXT PRIMARY KEY,
                 billing_month TEXT NOT NULL,
                 included_transfer_bytes INTEGER NOT NULL,
                 per_instance_monthly_transfer_bytes INTEGER,
                 maximum_contributing_instances INTEGER,
                 safety_basis_points INTEGER,
                 overstated_withholding_bytes INTEGER NOT NULL DEFAULT 0,
                 model_revision TEXT NOT NULL,
                 model_generation INTEGER NOT NULL DEFAULT 1,
                 state TEXT NOT NULL,
                 updated_at_ms INTEGER NOT NULL
             );
             CREATE TABLE lightsail_network_observations (
                 observation_id TEXT PRIMARY KEY,
                 allowance_pool_id TEXT NOT NULL,
                 source_kind TEXT NOT NULL,
                 coverage_start_ms INTEGER NOT NULL,
                 coverage_end_ms INTEGER NOT NULL,
                 observed_at_ms INTEGER NOT NULL,
                 complete INTEGER NOT NULL,
                 network_out_bytes INTEGER,
                 billed_overage_microusd INTEGER,
                 payload_digest_hex TEXT NOT NULL,
                 producer_executor_id TEXT,
                 producer_revision TEXT NOT NULL,
                 network_in_bytes INTEGER,
                 earned_allowance_bytes INTEGER,
                 safe_allowance_bytes INTEGER,
                 contributed_instance_seconds INTEGER
             );
             CREATE TABLE idempotency_records (
                 scope TEXT NOT NULL,
                 idempotency_key TEXT NOT NULL,
                 request_sha256_hex TEXT NOT NULL,
                 response_status INTEGER NOT NULL,
                 response_json TEXT NOT NULL,
                 created_at_ms INTEGER NOT NULL,
                 expires_at_ms INTEGER NOT NULL,
                 PRIMARY KEY (scope, idempotency_key)
             );",
        )
        .unwrap();
        db.execute(
            "INSERT INTO lightsail_allowance_pools VALUES
               ('pool-1', '2026-11', 2000000, 1000000, 2, 7000, 0, 'm1', 1, 'open', 100),
               ('pool-2', '2026-11', 2000000, 1000000, 2, 7000, 0, 'm2', 1, 'open', 100)",
            [],
        )
        .unwrap();
        let digest = "ab".repeat(32);

        // F5: First observation validated under superseded model_revision 'm1' MUST be rejected when pool is 'm2'.
        assert_eq!(
            db.execute(
                INSERT_MONOTONIC_OBSERVATION_SQL,
                params![
                    "obs-stale-model",
                    "pool-2",
                    "cloudwatch",
                    1_i64,
                    900_i64,
                    1000_i64,
                    100_i64,
                    0_i64,
                    digest,
                    Option::<String>::None,
                    "rev-1",
                    100_i64,
                    1000_i64,
                    700_i64,
                    100_i64,
                    "2026-11",
                    2_000_000_i64,
                    1_000_000_i64,
                    2_i64,
                    7_000_i64,
                    "m1",
                    1_i64,
                    observation_fence_digest_hex("pool-2", "obs-stale-model")
                ],
            )
            .unwrap(),
            0,
            "first observation pinned to superseded model_revision must not commit"
        );

        // Initial zero-overage CloudWatch head at t=1000 with ID "obs-z".
        assert_eq!(
            db.execute(
                INSERT_MONOTONIC_OBSERVATION_SQL,
                params![
                    "obs-z",
                    "pool-1",
                    "cloudwatch",
                    1_i64,
                    900_i64,
                    1000_i64,
                    100_i64,
                    0_i64,
                    digest,
                    Option::<String>::None,
                    "rev-1",
                    100_i64,
                    1000_i64,
                    700_i64,
                    100_i64,
                    "2026-11",
                    2_000_000_i64,
                    1_000_000_i64,
                    2_i64,
                    7_000_i64,
                    "m1",
                    1_i64,
                    observation_fence_digest_hex("pool-1", "obs-z")
                ],
            )
            .unwrap(),
            1
        );

        // F10: Duplicate observation_id with a different idempotency key inserts 0 rows and
        // `WHERE changes() = 1` prevents recording a false 201 idempotency row!
        assert_eq!(
            db.execute(
                INSERT_MONOTONIC_OBSERVATION_SQL,
                params![
                    "obs-z",
                    "pool-1",
                    "cloudwatch",
                    1_i64,
                    900_i64,
                    1000_i64,
                    100_i64,
                    0_i64,
                    digest,
                    Option::<String>::None,
                    "rev-1",
                    100_i64,
                    1000_i64,
                    700_i64,
                    100_i64,
                    "2026-11",
                    2_000_000_i64,
                    1_000_000_i64,
                    2_i64,
                    7_000_i64,
                    "m1",
                    1_i64,
                    observation_fence_digest_hex("pool-1", "obs-z")
                ],
            )
            .unwrap(),
            0
        );
        assert_eq!(
            db.execute(
                "INSERT INTO idempotency_records (
                     scope, idempotency_key, request_sha256_hex, response_status,
                     response_json, created_at_ms, expires_at_ms
                 ) SELECT 's', 'different-key', 'hash', 201, '{}', 1001, 2000 WHERE changes() = 1",
                [],
            )
            .unwrap(),
            0,
            "rejected duplicate observation must never commit a 201 idempotency record"
        );

        // Zero-overage tied timestamp with lower ID ("obs-a") MUST still be rejected.
        assert_eq!(
            db.execute(
                INSERT_MONOTONIC_OBSERVATION_SQL,
                params![
                    "obs-a",
                    "pool-1",
                    "cloudwatch",
                    1_i64,
                    900_i64,
                    1000_i64,
                    100_i64,
                    0_i64,
                    digest,
                    Option::<String>::None,
                    "rev-1",
                    100_i64,
                    1000_i64,
                    700_i64,
                    100_i64,
                    "2026-11",
                    2_000_000_i64,
                    1_000_000_i64,
                    2_i64,
                    7_000_i64,
                    "m1",
                    1_i64,
                    observation_fence_digest_hex("pool-1", "obs-a")
                ],
            )
            .unwrap(),
            0
        );

        // R2-7 & F4: Delayed positive billing observation for a subperiod inside 2026-11
        // whose coverage_start_ms differs from the cumulative CloudWatch head MUST STILL
        // persist (with complete=0) AND atomically freeze the pool!
        let nov_start_ms: i64 = db
            .query_row(
                "SELECT CAST(strftime('%s', '2026-11-01') AS INTEGER) * 1000",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            db.execute(
                INSERT_POSITIVE_OVERAGE_OBSERVATION_SQL,
                params![
                    "obs-billing-delayed",
                    "pool-1",
                    "billing",
                    nov_start_ms + 86_400_000,
                    nov_start_ms + 172_800_000,
                    950_i64,
                    80_i64,
                    500_i64,
                    digest,
                    Option::<String>::None,
                    "rev-1",
                    80_i64,
                    1000_i64,
                    700_i64,
                    100_i64,
                    "2026-11",
                    2_000_000_i64,
                    1_000_000_i64,
                    2_i64,
                    7_000_i64,
                    "m1",
                    1_i64
                ],
            )
            .unwrap(),
            1,
            "delayed positive billing overage must persist independently of cumulative CloudWatch head"
        );
        assert_eq!(
            db.execute(FREEZE_POOL_ON_OVERAGE_SQL, params!["pool-1", 1001_i64])
                .unwrap(),
            1,
            "persisted delayed positive billing evidence must atomically freeze the pool"
        );
        let (complete_flag, overage_val): (i64, i64) = db
            .query_row(
                "SELECT complete, billed_overage_microusd
                   FROM lightsail_network_observations
                  WHERE observation_id = 'obs-billing-delayed'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(complete_flag, 0);
        assert_eq!(overage_val, 500);
        let state: String = db
            .query_row(
                "SELECT state FROM lightsail_allowance_pools WHERE allowance_pool_id = 'pool-1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(state, "frozen");
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "SQLite fixture exercises both reserve and model CAS zero-change idempotency and audit gating"
    )]
    fn revise_reserve_and_model_cas_zero_changes_skip_idempotency_and_audit() {
        use rusqlite::{Connection, params};
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE lightsail_allowance_pools (
                 allowance_pool_id TEXT PRIMARY KEY,
                 included_transfer_bytes INTEGER NOT NULL,
                 per_instance_monthly_transfer_bytes INTEGER NOT NULL,
                 maximum_contributing_instances INTEGER NOT NULL,
                 safety_reserve_bytes INTEGER NOT NULL,
                 state TEXT NOT NULL,
                 model_revision TEXT NOT NULL,
                 model_generation INTEGER NOT NULL DEFAULT 1,
                 updated_at_ms INTEGER NOT NULL
             );
             CREATE TABLE allowance_reservations (
                 reservation_id TEXT PRIMARY KEY,
                 allowance_pool_id TEXT NOT NULL,
                 state TEXT NOT NULL
             );
             CREATE TABLE lightsail_network_observations (
                 observation_id TEXT PRIMARY KEY,
                 allowance_pool_id TEXT NOT NULL,
                 observed_at_ms INTEGER NOT NULL DEFAULT 0,
                 complete INTEGER NOT NULL DEFAULT 1,
                 billed_overage_microusd INTEGER
             );
             CREATE TABLE lightsail_network_observation_metadata (
                 observation_id TEXT PRIMARY KEY,
                 allowance_pool_id TEXT NOT NULL,
                 overstated_withholding_bytes INTEGER,
                 model_revision TEXT,
                 model_generation INTEGER,
                 contributor_model_digest_hex TEXT
             );
             CREATE TABLE idempotency_records (
                 idempotency_key TEXT NOT NULL,
                 scope TEXT NOT NULL,
                 request_sha256_hex TEXT NOT NULL,
                 response_status INTEGER NOT NULL,
                 response_json TEXT NOT NULL,
                 created_at_ms INTEGER NOT NULL,
                 expires_at_ms INTEGER NOT NULL,
                 PRIMARY KEY (scope, idempotency_key)
             );
             CREATE TABLE audit_events (
                 audit_event_id TEXT PRIMARY KEY,
                 actor TEXT NOT NULL,
                 action TEXT NOT NULL,
                 resource_kind TEXT NOT NULL,
                 resource_id TEXT NOT NULL,
                 detail_json TEXT NOT NULL,
                 created_at_ms INTEGER NOT NULL
             );",
        )
        .unwrap();
        db.execute(
            "INSERT INTO lightsail_allowance_pools VALUES ('pool-1', 2000000, 1000000, 2, 100000, 'open', 'm1', 1, 10)",
            [],
        )
        .unwrap();
        // Concurrent active reservation appears before CAS write.
        db.execute(
            "INSERT INTO allowance_reservations VALUES ('res-race', 'pool-1', 'active')",
            [],
        )
        .unwrap();

        let idem_sql = "INSERT INTO idempotency_records
            (idempotency_key, scope, request_sha256_hex, response_status, response_json, created_at_ms, expires_at_ms)
         SELECT ?1, ?2, ?3, 200, '{}', 20, 1000
          WHERE changes() = 1";
        let audit_sql = "INSERT INTO audit_events
            (audit_event_id, actor, action, resource_kind, resource_id, detail_json, created_at_ms)
         SELECT ?1, 'control-api-token', ?2, 'lightsail_allowance_pool', 'pool-1', '{}', 20
          WHERE changes() = 1";

        // 1. revise_reserve CAS fails (0 rows) -> 0 idempotency, 0 audit rows.
        assert_eq!(
            db.execute(
                REVISE_RESERVE_UPDATE_SQL,
                params!["pool-1", 50_000_i64, 20_i64, 100_000_i64]
            )
            .unwrap(),
            0
        );
        assert_eq!(
            db.execute(
                idem_sql,
                params!["k-res", "revise-reserve", "aa".repeat(32)]
            )
            .unwrap(),
            0
        );
        assert_eq!(
            db.execute(
                audit_sql,
                params!["aud-res", "revise_lightsail_allowance_reserve"]
            )
            .unwrap(),
            0
        );

        // 2. revise_model CAS fails (0 rows) -> 0 idempotency, 0 audit rows.
        assert_eq!(
            db.execute(
                REVISE_MODEL_UPDATE_SQL,
                params![
                    "pool-1",
                    500_000_i64,
                    2_i64,
                    1_000_000_i64,
                    "m2",
                    20_i64,
                    1_000_000_i64,
                    2_i64,
                    2_000_000_i64,
                    "m1"
                ],
            )
            .unwrap(),
            0
        );
        assert_eq!(
            db.execute(idem_sql, params!["k-mod", "revise-model", "bb".repeat(32)])
                .unwrap(),
            0
        );
        assert_eq!(
            db.execute(
                audit_sql,
                params!["aud-mod", "revise_lightsail_allowance_model"]
            )
            .unwrap(),
            0
        );

        let idem_count: i64 = db
            .query_row("SELECT COUNT(*) FROM idempotency_records", [], |r| r.get(0))
            .unwrap();
        let audit_count: i64 = db
            .query_row("SELECT COUNT(*) FROM audit_events", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            idem_count, 0,
            "F9: lost CAS must not persist success idempotency record"
        );
        assert_eq!(audit_count, 0, "F9: lost CAS must not persist audit event");

        // Once reservation is released, CAS succeeds (1 -> 1 -> 1).
        db.execute("UPDATE allowance_reservations SET state = 'released' WHERE reservation_id = 'res-race'", []).unwrap();
        assert_eq!(
            db.execute(
                REVISE_RESERVE_UPDATE_SQL,
                params!["pool-1", 50_000_i64, 30_i64, 100_000_i64]
            )
            .unwrap(),
            1
        );
        assert_eq!(
            db.execute(
                idem_sql,
                params!["k-res-ok", "revise-reserve", "cc".repeat(32)]
            )
            .unwrap(),
            1
        );
        assert_eq!(
            db.execute(
                audit_sql,
                params!["aud-res-ok", "revise_lightsail_allowance_reserve"]
            )
            .unwrap(),
            1
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "SQLite fixture verifies atomic D1 withholding across active reservations and reserve revisions"
    )]
    fn h2_h6_atomic_overstated_withholding_survives_reserve_lowering_and_does_not_deadlock_active_reservations()
     {
        use rusqlite::{Connection, params};

        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE lightsail_allowance_pools (
                 allowance_pool_id TEXT PRIMARY KEY,
                 billing_month TEXT NOT NULL,
                 included_transfer_bytes INTEGER NOT NULL,
                 per_instance_monthly_transfer_bytes INTEGER NOT NULL,
                 maximum_contributing_instances INTEGER NOT NULL,
                 safety_basis_points INTEGER NOT NULL,
                 safety_reserve_bytes INTEGER NOT NULL,
                 overstated_withholding_bytes INTEGER NOT NULL DEFAULT 0,
                 state TEXT NOT NULL,
                 model_revision TEXT NOT NULL,
                 model_generation INTEGER NOT NULL DEFAULT 1,
                 updated_at_ms INTEGER NOT NULL
             );
             CREATE TABLE lightsail_network_observations (
                 observation_id TEXT PRIMARY KEY,
                 allowance_pool_id TEXT NOT NULL,
                 source_kind TEXT NOT NULL,
                 coverage_start_ms INTEGER NOT NULL,
                 coverage_end_ms INTEGER NOT NULL,
                 observed_at_ms INTEGER NOT NULL,
                 complete INTEGER NOT NULL,
                 network_out_bytes INTEGER,
                 billed_overage_microusd INTEGER,
                 payload_digest_hex TEXT NOT NULL,
                 producer_executor_id TEXT,
                 producer_revision TEXT NOT NULL,
                 network_in_bytes INTEGER,
                 earned_allowance_bytes INTEGER,
                 safe_allowance_bytes INTEGER,
                 contributed_instance_seconds INTEGER
             );
             CREATE TABLE lightsail_network_observation_metadata (
                 observation_id TEXT PRIMARY KEY,
                 allowance_pool_id TEXT NOT NULL,
                 overstated_withholding_bytes INTEGER,
                 model_revision TEXT CHECK (model_revision IS NULL OR length(model_revision) BETWEEN 1 AND 128),
                 model_generation INTEGER CHECK (model_generation IS NULL OR model_generation >= 1),
                 contributor_model_digest_hex TEXT CHECK (contributor_model_digest_hex IS NULL OR length(contributor_model_digest_hex) = 64)
             );
             CREATE TABLE allowance_reservations (
                 reservation_id TEXT PRIMARY KEY,
                 allowance_pool_id TEXT NOT NULL,
                 reserved_network_bytes INTEGER NOT NULL,
                 state TEXT NOT NULL
             );
             CREATE TABLE idempotency_records (
                 scope TEXT NOT NULL,
                 idempotency_key TEXT NOT NULL,
                 request_sha256_hex TEXT NOT NULL,
                 response_status INTEGER NOT NULL,
                 response_json TEXT NOT NULL,
                 created_at_ms INTEGER NOT NULL,
                 expires_at_ms INTEGER NOT NULL,
                 PRIMARY KEY (scope, idempotency_key)
             );
             CREATE TABLE audit_events (
                 audit_event_id TEXT PRIMARY KEY,
                 actor TEXT NOT NULL,
                 action TEXT NOT NULL,
                 resource_kind TEXT NOT NULL,
                 resource_id TEXT NOT NULL,
                 detail_json TEXT NOT NULL,
                 created_at_ms INTEGER NOT NULL
             );",
        )
        .unwrap();
        db.execute(
            "INSERT INTO lightsail_allowance_pools VALUES
               ('pool-1', '2026-11', 2000000, 1000000, 2, 7000, 100000, 0, 'open', 'm1', 1, 10)",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO allowance_reservations VALUES ('res-1', 'pool-1', 50000, 'active')",
            [],
        )
        .unwrap();
        let digest = "cd".repeat(32);

        // H6: Appending an observation carrying overstated_withholding_bytes=120000
        // MUST succeed atomically even while res-1 is active, recording verified
        // coverage and applying withholding in D1!
        assert_eq!(
            db.execute(
                INSERT_MONOTONIC_OBSERVATION_SQL,
                params![
                    "lno_001",
                    "pool-1",
                    "cloudwatch",
                    1_i64,
                    900_i64,
                    1000_i64,
                    100_i64,
                    0_i64,
                    digest,
                    Option::<String>::None,
                    "carrack-lightsail-allowance-observer-v0.1.0",
                    100_i64,
                    500_000_i64,
                    350_000_i64,
                    600_i64,
                    "2026-11",
                    2_000_000_i64,
                    1_000_000_i64,
                    2_i64,
                    7_000_i64,
                    "m1",
                    1_i64,
                    observation_fence_digest_hex("pool-1", "lno_001")
                ],
            )
            .unwrap(),
            1
        );
        let d_m1 = contributor_model_digest_hex(
            "pool-1", "2026-11", 2_000_000, 1_000_000, 2, 7_000, "m1", 1,
        );
        assert_eq!(
            db.execute(
                INSERT_OBSERVATION_METADATA_SQL,
                params![
                    "lno_001",
                    "pool-1",
                    Some(120_000_i64),
                    Some("m1"),
                    Some(1_i64),
                    Some(d_m1)
                ],
            )
            .unwrap(),
            1
        );
        assert_eq!(
            db.execute(
                UPDATE_POOL_OVERSTATED_WITHHOLDING_SQL,
                params!["pool-1", 120_000_i64, 1000_i64, "lno_001", 1000_i64],
            )
            .unwrap(),
            1
        );

        // H2: Even after res-1 settles and operator lowers safety_reserve_bytes to 0 via
        // revise-reserve, overstated_withholding_bytes MUST remain 120000!
        db.execute(
            "UPDATE allowance_reservations SET state = 'released' WHERE reservation_id = 'res-1'",
            [],
        )
        .unwrap();
        assert_eq!(
            db.execute(
                REVISE_RESERVE_UPDATE_SQL,
                params!["pool-1", 0_i64, 2000_i64, 100_000_i64],
            )
            .unwrap(),
            1
        );
        let (reserve, withheld): (i64, i64) = db
            .query_row(
                "SELECT safety_reserve_bytes, overstated_withholding_bytes
                   FROM lightsail_allowance_pools WHERE allowance_pool_id = 'pool-1'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(reserve, 0);
        assert_eq!(
            withheld, 120_000,
            "H2: lowering safety_reserve_bytes must never drop D1 overstated_withholding_bytes"
        );

        // A rejected duplicate observation (changes() == 0) MUST NOT overwrite
        // overstated_withholding_bytes even when lno_001 already exists in D1!
        assert_eq!(
            db.execute(
                INSERT_MONOTONIC_OBSERVATION_SQL,
                params![
                    "lno_001",
                    "pool-1",
                    "cloudwatch",
                    1_i64,
                    900_i64,
                    1000_i64,
                    100_i64,
                    0_i64,
                    digest,
                    Option::<String>::None,
                    "carrack-lightsail-allowance-observer-v0.1.0",
                    100_i64,
                    500_000_i64,
                    350_000_i64,
                    600_i64,
                    "2026-11",
                    2_000_000_i64,
                    1_000_000_i64,
                    2_i64,
                    7_000_i64,
                    "m1",
                    1_i64,
                    observation_fence_digest_hex("pool-1", "lno_001")
                ],
            )
            .unwrap(),
            0
        );
        assert_eq!(
            db.execute(
                UPDATE_POOL_OVERSTATED_WITHHOLDING_SQL,
                params!["pool-1", 0_i64, 3000_i64, "lno_001", 1000_i64],
            )
            .unwrap(),
            0,
            "rejected duplicate observation (changes() == 0) must not mutate overstated_withholding_bytes"
        );
        let still_withheld: i64 = db
            .query_row(
                "SELECT overstated_withholding_bytes FROM lightsail_allowance_pools WHERE allowance_pool_id = 'pool-1'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(still_withheld, 120_000);

        // I5: A pre-rollout observed pool whose latest complete observation has
        // overstated_withholding_bytes = NULL MUST allow raising reserve, MUST
        // block lowering reserve, and MUST allow lowering once a validated
        // observation populates overstated_withholding_bytes IS NOT NULL!
        db.execute(
            "INSERT INTO lightsail_allowance_pools VALUES
               ('pool-legacy', '2026-11', 2000000, 1000000, 2, 7000, 250000, 0, 'open', 'm1', 1, 10)",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO lightsail_network_observations (
                 observation_id, allowance_pool_id, source_kind, coverage_start_ms,
                 coverage_end_ms, observed_at_ms, complete, network_out_bytes,
                 billed_overage_microusd, payload_digest_hex, producer_executor_id,
                 producer_revision, network_in_bytes, earned_allowance_bytes,
                 safe_allowance_bytes, contributed_instance_seconds
             ) VALUES (
                 'lno_legacy', 'pool-legacy', 'cloudwatch', 1, 900, 1000, 1, 100, 0,
                 ?1, NULL, 'rev-old', 100, 500000, 350000, 600
             )",
            params![digest],
        )
        .unwrap();
        assert_eq!(
            db.execute(
                REVISE_RESERVE_UPDATE_SQL,
                params!["pool-legacy", 100_000_i64, 2000_i64, 250_000_i64],
            )
            .unwrap(),
            0,
            "I5: lowering safety_reserve_bytes on an observed pool before withholding initialization must be rejected"
        );
        assert_eq!(
            db.execute(
                REVISE_RESERVE_UPDATE_SQL,
                params!["pool-legacy", 300_000_i64, 2100_i64, 250_000_i64],
            )
            .unwrap(),
            1
        );
        assert_eq!(
            db.execute(
                INSERT_MONOTONIC_OBSERVATION_SQL,
                params![
                    "lno_v2_init",
                    "pool-legacy",
                    "cloudwatch",
                    1_i64,
                    1200_i64,
                    2200_i64,
                    120_i64,
                    0_i64,
                    digest,
                    Option::<String>::None,
                    "carrack-lightsail-allowance-observer-v0.1.0",
                    120_i64,
                    500_000_i64,
                    350_000_i64,
                    600_i64,
                    "2026-11",
                    2_000_000_i64,
                    1_000_000_i64,
                    2_i64,
                    7_000_i64,
                    "m1",
                    1_i64,
                    observation_fence_digest_hex("pool-legacy", "lno_v2_init")
                ],
            )
            .unwrap(),
            1
        );
        let d_leg = contributor_model_digest_hex(
            "pool-legacy",
            "2026-11",
            2_000_000,
            1_000_000,
            2,
            7_000,
            "m1",
            1,
        );
        assert_eq!(
            db.execute(
                INSERT_OBSERVATION_METADATA_SQL,
                params![
                    "lno_v2_init",
                    "pool-legacy",
                    Some(80_000_i64),
                    Some("m1"),
                    Some(1_i64),
                    Some(d_leg)
                ],
            )
            .unwrap(),
            1
        );
        // J1: Before lno_v2_init (observed_at_ms=2200) becomes eligible (now_ms=2150),
        // lowering safety_reserve_bytes MUST stay blocked so repair admission cannot
        // observe uncorrected headroom on the older legacy row!
        assert_eq!(
            db.execute(
                REVISE_RESERVE_UPDATE_SQL,
                params!["pool-legacy", 100_000_i64, 2150_i64, 300_000_i64],
            )
            .unwrap(),
            0,
            "J1: future-dated initialized observation must not unlock reserve lowering before observed_at_ms <= now_ms"
        );
        assert_eq!(
            db.execute(
                REVISE_RESERVE_UPDATE_SQL,
                params!["pool-legacy", 100_000_i64, 2300_i64, 300_000_i64],
            )
            .unwrap(),
            1,
            "I5/J1: lowering safety_reserve_bytes succeeds once eligible model-bound observation initializes withholding"
        );
        // J3/J4: A revision-less observation (model_revision=NULL) with non-NULL
        // withholding MUST still block reserve lowering until a model-bound row arrives.
        assert_eq!(
            db.execute(
                INSERT_MONOTONIC_OBSERVATION_SQL,
                params![
                    "lno_v1_unbound",
                    "pool-legacy",
                    "cloudwatch",
                    1_i64,
                    1400_i64,
                    2400_i64,
                    140_i64,
                    0_i64,
                    digest,
                    Option::<String>::None,
                    "rev-old",
                    140_i64,
                    500_000_i64,
                    350_000_i64,
                    600_i64,
                    "2026-11",
                    2_000_000_i64,
                    1_000_000_i64,
                    2_i64,
                    7_000_i64,
                    "m1",
                    1_i64,
                    observation_fence_digest_hex("pool-legacy", "lno_v1_unbound")
                ],
            )
            .unwrap(),
            1
        );
        assert_eq!(
            db.execute(
                INSERT_OBSERVATION_METADATA_SQL,
                params![
                    "lno_v1_unbound",
                    "pool-legacy",
                    Some(0_i64),
                    Option::<String>::None,
                    Option::<i64>::None,
                    Option::<String>::None
                ],
            )
            .unwrap(),
            1
        );
        assert_eq!(
            db.execute(
                REVISE_RESERVE_UPDATE_SQL,
                params!["pool-legacy", 50_000_i64, 2500_i64, 100_000_i64],
            )
            .unwrap(),
            0,
            "J3/J4: revision-less latest observation must block reserve lowering"
        );

        // K4 & K5: Verify 128-character model_revision persists cleanly in D1
        // metadata AND A -> B -> A model revisions increment model_generation
        // (1 -> 2 -> 3) so a delayed payload bound to first A (gen 1) is rejected!
        let rev_128 = "r".repeat(128);
        db.execute(
            "INSERT INTO lightsail_allowance_pools VALUES
               ('pool-aba', '2026-11', 4000000, 1000000, 4, 7000, 100000, 0, 'open', ?1, 1, 10)",
            params![rev_128],
        )
        .unwrap();
        // A (max=4, gen=1) -> B (max=3, gen=2) -> A (max=2, gen=3)
        assert_eq!(
            db.execute(
                REVISE_MODEL_UPDATE_SQL,
                params![
                    "pool-aba",
                    1_000_000_i64,
                    3_i64,
                    3_000_000_i64,
                    "rev-b",
                    20_i64,
                    1_000_000_i64,
                    4_i64,
                    4_000_000_i64,
                    rev_128
                ],
            )
            .unwrap(),
            1
        );
        assert_eq!(
            db.execute(
                REVISE_MODEL_UPDATE_SQL,
                params![
                    "pool-aba",
                    1_000_000_i64,
                    2_i64,
                    2_000_000_i64,
                    rev_128,
                    30_i64,
                    1_000_000_i64,
                    3_i64,
                    3_000_000_i64,
                    "rev-b"
                ],
            )
            .unwrap(),
            1
        );
        let gen_after_aba: i64 = db
            .query_row(
                "SELECT model_generation FROM lightsail_allowance_pools WHERE allowance_pool_id = 'pool-aba'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            gen_after_aba, 3,
            "K5: A->B->A must advance model_generation to 3"
        );
        // Delayed observation bound to first A (gen=1) MUST be rejected even with matching rev_128!
        assert_eq!(
            db.execute(
                INSERT_MONOTONIC_OBSERVATION_SQL,
                params![
                    "lno_stale_a_gen1",
                    "pool-aba",
                    "cloudwatch",
                    1_i64,
                    900_i64,
                    1000_i64,
                    100_i64,
                    0_i64,
                    digest,
                    Option::<String>::None,
                    "rev-1",
                    100_i64,
                    500_000_i64,
                    350_000_i64,
                    600_i64,
                    "2026-11",
                    2_000_000_i64,
                    1_000_000_i64,
                    2_i64,
                    7_000_i64,
                    rev_128,
                    1_i64,
                    observation_fence_digest_hex("pool-aba", "lno_stale_a_gen1")
                ],
            )
            .unwrap(),
            0,
            "K5: delayed payload bound to superseded model_generation=1 must not commit after A->B->A"
        );
        // Observation bound to current A (gen=3) with 128-char rev_128 succeeds!
        assert_eq!(
            db.execute(
                INSERT_MONOTONIC_OBSERVATION_SQL,
                params![
                    "lno_fresh_a_gen3",
                    "pool-aba",
                    "cloudwatch",
                    1_i64,
                    900_i64,
                    1000_i64,
                    100_i64,
                    0_i64,
                    digest,
                    Option::<String>::None,
                    "rev-1",
                    100_i64,
                    500_000_i64,
                    350_000_i64,
                    600_i64,
                    "2026-11",
                    2_000_000_i64,
                    1_000_000_i64,
                    2_i64,
                    7_000_i64,
                    rev_128,
                    3_i64,
                    observation_fence_digest_hex("pool-aba", "lno_fresh_a_gen3")
                ],
            )
            .unwrap(),
            1
        );
        let d_aba = contributor_model_digest_hex(
            "pool-aba", "2026-11", 2_000_000, 1_000_000, 2, 7_000, &rev_128, 3,
        );
        assert_eq!(
            db.execute(
                INSERT_OBSERVATION_METADATA_SQL,
                params![
                    "lno_fresh_a_gen3",
                    "pool-aba",
                    Some(0_i64),
                    Some(&rev_128),
                    Some(3_i64),
                    Some(d_aba)
                ],
            )
            .unwrap(),
            1,
            "K4/K5: 128-char model_revision + model_generation=3 must persist cleanly in metadata"
        );

        // L4: A generation-less v2 observation commits its withholding metadata
        // with NULL model binding and MUST keep reserve lowering fenced until a
        // generation-bound v3 observation commits.
        assert_eq!(
            db.execute(
                INSERT_MONOTONIC_OBSERVATION_SQL,
                params![
                    "lno_v2_genless",
                    "pool-aba",
                    "cloudwatch",
                    1_i64,
                    950_i64,
                    1100_i64,
                    100_i64,
                    0_i64,
                    digest,
                    Option::<String>::None,
                    "rev-1",
                    100_i64,
                    500_000_i64,
                    350_000_i64,
                    600_i64,
                    "2026-11",
                    2_000_000_i64,
                    1_000_000_i64,
                    2_i64,
                    7_000_i64,
                    rev_128,
                    3_i64,
                    observation_fence_digest_hex("pool-aba", "lno_v2_genless")
                ],
            )
            .unwrap(),
            1
        );
        assert_eq!(
            db.execute(
                INSERT_OBSERVATION_METADATA_SQL,
                params![
                    "lno_v2_genless",
                    "pool-aba",
                    Some(25_000_i64),
                    Option::<String>::None,
                    Option::<i64>::None,
                    Option::<String>::None
                ],
            )
            .unwrap(),
            1
        );
        assert_eq!(
            db.execute(
                REVISE_RESERVE_UPDATE_SQL,
                params!["pool-aba", 50_000_i64, 1200_i64, 100_000_i64],
            )
            .unwrap(),
            0,
            "L4: generation-less v2 head must keep reserve lowering fenced"
        );

        // M5: Atomically fencing an uncommitted observation_id blocks later
        // INSERT_MONOTONIC_OBSERVATION_SQL commits, while fencing an already
        // committed observation_id inserts 0 fence rows!
        let audit_id_1 = reconcile_fence_audit_event_id(
            "pool-aba",
            &["lno_fenced_superseded".to_owned()],
            "Reconcile superseded in-flight entries",
        );
        let fence_body_1 = json!({
            "error": {"code": "lightsail_network_observation_fenced"},
            "allowance_pool_id": "pool-aba",
            "observation_id": "lno_fenced_superseded",
            "audit_event_id": audit_id_1
        })
        .to_string();
        let fence_digest_new = observation_fence_digest_hex("pool-aba", "lno_fenced_superseded");
        assert_eq!(
            db.execute(
                FENCE_OBSERVATION_SQL,
                params![
                    "lno_fenced_superseded",
                    fence_digest_new,
                    fence_body_1,
                    1300_i64,
                    i64::try_from(MAX_D1_SAFE_INTEGER).unwrap(),
                    "pool-aba"
                ],
            )
            .unwrap(),
            1,
            "M5: fencing an uncommitted observation must record a permanent fence row"
        );
        assert_eq!(
            db.execute(
                INSERT_MONOTONIC_OBSERVATION_SQL,
                params![
                    "lno_fenced_superseded",
                    "pool-aba",
                    "cloudwatch",
                    1_i64,
                    980_i64,
                    1400_i64,
                    100_i64,
                    0_i64,
                    digest,
                    Option::<String>::None,
                    "rev-1",
                    100_i64,
                    500_000_i64,
                    350_000_i64,
                    600_i64,
                    "2026-11",
                    2_000_000_i64,
                    1_000_000_i64,
                    2_i64,
                    7_000_i64,
                    rev_128,
                    3_i64,
                    observation_fence_digest_hex("pool-aba", "lno_fenced_superseded")
                ],
            )
            .unwrap(),
            0,
            "M5: fenced observation_id must never commit via INSERT_MONOTONIC_OBSERVATION_SQL"
        );
        let fence_digest_committed = observation_fence_digest_hex("pool-aba", "lno_fresh_a_gen3");
        assert_eq!(
            db.execute(
                FENCE_OBSERVATION_SQL,
                params![
                    "lno_fresh_a_gen3",
                    fence_digest_committed,
                    "{}",
                    1300_i64,
                    i64::try_from(MAX_D1_SAFE_INTEGER).unwrap(),
                    "pool-aba"
                ],
            )
            .unwrap(),
            0,
            "M5: already-committed observation_id must never be fenced"
        );

        // N1 & O2: Atomic fence + audit SQL gates strictly on `audit_event_id`
        // stored in the newly inserted fence rows, derives exact `newly_fenced_count`
        // and `fence_observation_ids` in SQL, and emits ZERO audit rows for a
        // same-millisecond no-op request with a different reason!
        let audit_sql_two = build_fence_audit_sql(2);
        let fence_key_superseded = observation_fence_key("pool-aba", "lno_fenced_superseded");
        let fence_key_committed = observation_fence_key("pool-aba", "lno_fresh_a_gen3");
        assert_eq!(
            db.execute(
                &audit_sql_two,
                params![
                    &audit_id_1,
                    "pool-aba",
                    "Reconcile superseded in-flight entries",
                    1300_i64,
                    &fence_key_superseded,
                    &fence_key_committed
                ],
            )
            .unwrap(),
            1,
            "N1/O2: newly fenced row tagged with audit_id_1 must emit the deterministic audit event"
        );
        let stored_detail_json: String = db
            .query_row(
                "SELECT detail_json FROM audit_events WHERE audit_event_id = ?1",
                params![&audit_id_1],
                |row| row.get(0),
            )
            .unwrap();
        let stored_detail: serde_json::Value = serde_json::from_str(&stored_detail_json).unwrap();
        assert_eq!(stored_detail["newly_fenced_count"], json!(1));
        assert_eq!(
            stored_detail["fence_observation_ids"],
            json!(["lno_fenced_superseded"])
        );
        assert_eq!(
            stored_detail["audit_reason"],
            json!("Reconcile superseded in-flight entries")
        );

        let audit_sql_one = build_fence_audit_sql(1);
        // Same-ms exact retry is deduplicated by INSERT OR IGNORE on audit_id_1.
        assert_eq!(
            db.execute(
                &audit_sql_one,
                params![
                    &audit_id_1,
                    "pool-aba",
                    "Reconcile superseded in-flight entries",
                    1300_i64,
                    &fence_key_superseded
                ],
            )
            .unwrap(),
            0
        );
        // O2: Same-millisecond (now_ms=1300!) no-op request with a DIFFERENT
        // audit reason inserts 0 fence rows and MUST write 0 audit events!
        let audit_id_same_ms_noop = reconcile_fence_audit_event_id(
            "pool-aba",
            &["lno_fenced_superseded".to_owned()],
            "Different operator reason at identical millisecond",
        );
        assert_ne!(audit_id_same_ms_noop, audit_id_1);
        assert_eq!(
            db.execute(
                &audit_sql_one,
                params![
                    &audit_id_same_ms_noop,
                    "pool-aba",
                    "Different operator reason at identical millisecond",
                    1300_i64,
                    &fence_key_superseded
                ],
            )
            .unwrap(),
            0,
            "O2: same-ms no-op with different audit reason must NOT create a false audit event"
        );
        // Already-committed target produces no fence row and therefore 0 audit rows.
        assert_eq!(
            db.execute(
                &audit_sql_one,
                params![
                    "audit_committed_noop",
                    "pool-aba",
                    "No-op against committed observation",
                    1300_i64,
                    &fence_key_committed
                ],
            )
            .unwrap(),
            0,
            "N1: fencing only already-committed observations must not write a spurious audit event"
        );

        // N2: Pool-scoped composite fence keys isolate pools cleanly — fencing
        // `lno_fenced_superseded` on `pool-aba` must NOT block `pool-other`
        // from committing `lno_fenced_superseded`, nor conflict with `pool-other`'s
        // own fence keys.
        db.execute(
            "INSERT INTO lightsail_allowance_pools VALUES
                ('pool-other', '2026-11', 2000000, 1000000, 2, 7000, 0, 0, 'open', ?1, 1, 1000)",
            params![rev_128],
        )
        .unwrap();
        assert_eq!(
            db.execute(
                INSERT_MONOTONIC_OBSERVATION_SQL,
                params![
                    "lno_fenced_superseded",
                    "pool-other",
                    "cloudwatch",
                    1_i64,
                    980_i64,
                    1400_i64,
                    100_i64,
                    0_i64,
                    digest,
                    Option::<String>::None,
                    "rev-1",
                    100_i64,
                    500_000_i64,
                    350_000_i64,
                    600_i64,
                    "2026-11",
                    2_000_000_i64,
                    1_000_000_i64,
                    2_i64,
                    7_000_i64,
                    rev_128,
                    1_i64,
                    observation_fence_digest_hex("pool-other", "lno_fenced_superseded")
                ],
            )
            .unwrap(),
            1,
            "N2: fence on pool-aba must never block pool-other from committing the same observation_id"
        );
        // Pool-other can also fence its own uncommitted observation ID even if
        // pool-aba fenced the exact same ID earlier.
        let fence_digest_aba_shared =
            observation_fence_digest_hex("pool-aba", "lno_shared_uncommitted");
        let fence_digest_other_shared =
            observation_fence_digest_hex("pool-other", "lno_shared_uncommitted");
        assert_eq!(
            db.execute(
                FENCE_OBSERVATION_SQL,
                params![
                    "lno_shared_uncommitted",
                    &fence_digest_aba_shared,
                    "{}",
                    1450_i64,
                    i64::try_from(MAX_D1_SAFE_INTEGER).unwrap(),
                    "pool-aba"
                ],
            )
            .unwrap(),
            1
        );
        assert_eq!(
            db.execute(
                FENCE_OBSERVATION_SQL,
                params![
                    "lno_shared_uncommitted",
                    &fence_digest_other_shared,
                    "{}",
                    1450_i64,
                    i64::try_from(MAX_D1_SAFE_INTEGER).unwrap(),
                    "pool-other"
                ],
            )
            .unwrap(),
            1,
            "N2: pool-other must be able to fence its own pool-scoped key without conflicting with pool-aba"
        );
        let stored_other_digest: String = db
            .query_row(
                "SELECT request_sha256_hex FROM idempotency_records
                  WHERE scope = ?1 AND idempotency_key = ?2",
                params![
                    OBSERVATION_FENCE_SCOPE,
                    observation_fence_key("pool-other", "lno_shared_uncommitted")
                ],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(stored_other_digest, fence_digest_other_shared);

        // O1: Pre-upgrade legacy bare fence row (idempotency_key = bare obs_id)
        // written by the previous Worker for `pool-aba` MUST still atomically
        // block `pool-aba` in INSERT_MONOTONIC_OBSERVATION_SQL and skip
        // duplicate insertion in FENCE_OBSERVATION_SQL, while leaving
        // `pool-other` free to commit or fence its own pool-scoped key!
        let legacy_obs_id = "lno_legacy_bare_fence";
        let legacy_digest_aba = observation_fence_digest_hex("pool-aba", legacy_obs_id);
        let legacy_body_aba = json!({
            "error": {"code": "lightsail_network_observation_fenced"},
            "allowance_pool_id": "pool-aba",
            "observation_id": legacy_obs_id
        })
        .to_string();
        db.execute(
            "INSERT INTO idempotency_records (
                scope, idempotency_key, request_sha256_hex, response_status,
                response_json, created_at_ms, expires_at_ms
             ) VALUES (?1, ?2, ?3, 409, ?4, 1200, ?5)",
            params![
                OBSERVATION_FENCE_SCOPE,
                legacy_obs_id,
                &legacy_digest_aba,
                &legacy_body_aba,
                i64::try_from(MAX_D1_SAFE_INTEGER).unwrap()
            ],
        )
        .unwrap();
        assert_eq!(
            db.execute(
                INSERT_MONOTONIC_OBSERVATION_SQL,
                params![
                    "lno_legacy_bare_fence",
                    "pool-aba",
                    "cloudwatch",
                    1_i64,
                    990_i64,
                    1500_i64,
                    100_i64,
                    0_i64,
                    digest,
                    Option::<String>::None,
                    "rev-1",
                    100_i64,
                    500_000_i64,
                    350_000_i64,
                    600_i64,
                    "2026-11",
                    2_000_000_i64,
                    1_000_000_i64,
                    2_i64,
                    7_000_i64,
                    rev_128,
                    3_i64,
                    observation_fence_digest_hex("pool-aba", "lno_legacy_bare_fence")
                ],
            )
            .unwrap(),
            0,
            "O1: pre-upgrade legacy bare fence for pool-aba must still block pool-aba"
        );
        assert_eq!(
            db.execute(
                FENCE_OBSERVATION_SQL,
                params![
                    legacy_obs_id,
                    &legacy_digest_aba,
                    "{}",
                    1500_i64,
                    i64::try_from(MAX_D1_SAFE_INTEGER).unwrap(),
                    "pool-aba"
                ],
            )
            .unwrap(),
            0,
            "O1: re-fencing an already legacy-fenced ID on the same pool must be a no-op"
        );
        assert_eq!(
            db.execute(
                INSERT_MONOTONIC_OBSERVATION_SQL,
                params![
                    "lno_legacy_bare_fence",
                    "pool-other",
                    "cloudwatch",
                    1_i64,
                    990_i64,
                    1500_i64,
                    100_i64,
                    0_i64,
                    digest,
                    Option::<String>::None,
                    "rev-1",
                    100_i64,
                    500_000_i64,
                    350_000_i64,
                    600_i64,
                    "2026-11",
                    2_000_000_i64,
                    1_000_000_i64,
                    2_i64,
                    7_000_i64,
                    rev_128,
                    1_i64,
                    observation_fence_digest_hex("pool-other", "lno_legacy_bare_fence")
                ],
            )
            .unwrap(),
            1,
            "O1: legacy bare fence owned by pool-aba must NOT block pool-other"
        );

        // P4: An interrupted legacy bare fence (created_at_ms=1200, no audit
        // row) gets an idempotent recovery audit row preserving created_at_ms=1200
        // and marking original_audit_reason as unknown; replaying or retrying on
        // another pool emits 0 rows, and an already-audited legacy fence emits 0 rows.
        let legacy_recovery_id = legacy_fence_recovery_audit_event_id("pool-aba", legacy_obs_id);
        let legacy_other_recovery_id =
            legacy_fence_recovery_audit_event_id("pool-other", legacy_obs_id);
        let legacy_digest_other = observation_fence_digest_hex("pool-other", legacy_obs_id);
        // Cross-pool caller cannot recover audit evidence for pool-aba's legacy fence.
        assert_eq!(
            db.execute(
                RECOVER_LEGACY_FENCE_AUDIT_SQL,
                params![
                    &legacy_other_recovery_id,
                    "pool-other",
                    legacy_obs_id,
                    &legacy_digest_other,
                    "Retry on wrong pool"
                ],
            )
            .unwrap(),
            0
        );
        // Same-pool retry restores audit trail preserving original created_at_ms=1200.
        assert_eq!(
            db.execute(
                RECOVER_LEGACY_FENCE_AUDIT_SQL,
                params![
                    &legacy_recovery_id,
                    "pool-aba",
                    legacy_obs_id,
                    &legacy_digest_aba,
                    "Retry after interrupted legacy fence"
                ],
            )
            .unwrap(),
            1,
            "P4: unaudited verified legacy bare fence must emit recovery audit evidence"
        );
        let (rec_detail_json, rec_created_ms): (String, i64) = db
            .query_row(
                "SELECT detail_json, created_at_ms FROM audit_events WHERE audit_event_id = ?1",
                params![&legacy_recovery_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(
            rec_created_ms, 1200,
            "P4: recovery audit must preserve original legacy fence timestamp"
        );
        let rec_detail: serde_json::Value = serde_json::from_str(&rec_detail_json).unwrap();
        assert_eq!(
            rec_detail["original_audit_reason"],
            json!("unknown_legacy_fence_reason")
        );
        assert_eq!(rec_detail["original_fence_created_at_ms"], json!(1200));
        assert_eq!(rec_detail["fence_observation_ids"], json!([legacy_obs_id]));
        // Replaying recovery (even with a different audit_event_id) emits 0 rows!
        assert_eq!(
            db.execute(
                RECOVER_LEGACY_FENCE_AUDIT_SQL,
                params![
                    "audit_second_recovery_attempt",
                    "pool-aba",
                    legacy_obs_id,
                    &legacy_digest_aba,
                    "Second retry"
                ],
            )
            .unwrap(),
            0,
            "P4: recovery audit must be strictly idempotent once audit trail exists"
        );
        // A legacy bare fence that ALREADY had an original audit row emits 0 recovery rows!
        let legacy_audited_id = "lno_legacy_already_audited";
        let legacy_audited_digest = observation_fence_digest_hex("pool-aba", legacy_audited_id);
        let legacy_audited_body = json!({
            "error": {"code": "lightsail_network_observation_fenced"},
            "allowance_pool_id": "pool-aba",
            "observation_id": legacy_audited_id
        })
        .to_string();
        db.execute(
            "INSERT INTO idempotency_records (
                scope, idempotency_key, request_sha256_hex, response_status,
                response_json, created_at_ms, expires_at_ms
             ) VALUES (?1, ?2, ?3, 409, ?4, 1250, ?5)",
            params![
                OBSERVATION_FENCE_SCOPE,
                legacy_audited_id,
                &legacy_audited_digest,
                &legacy_audited_body,
                i64::try_from(MAX_D1_SAFE_INTEGER).unwrap()
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO audit_events (
                audit_event_id, actor, action, resource_kind,
                resource_id, detail_json, created_at_ms
             ) VALUES (
                'audit_legacy_orig', 'control-api-token',
                'reconcile_lightsail_network_observations',
                'lightsail_allowance_pool', 'pool-aba', ?1, 1250
             )",
            params![
                json!({
                    "schema": "carrack-lightsail-observations-fenced/v1",
                    "allowance_pool_id": "pool-aba",
                    "newly_fenced_count": 1,
                    "fence_observation_ids": [legacy_audited_id],
                    "audit_reason": "Original legacy operator reason"
                })
                .to_string()
            ],
        )
        .unwrap();
        assert_eq!(
            db.execute(
                RECOVER_LEGACY_FENCE_AUDIT_SQL,
                params![
                    legacy_fence_recovery_audit_event_id("pool-aba", legacy_audited_id),
                    "pool-aba",
                    legacy_audited_id,
                    &legacy_audited_digest,
                    "Retry of already audited legacy fence"
                ],
            )
            .unwrap(),
            0,
            "P4: unambiguous original legacy audit (same timestamp and newly_fenced_count == list len) must suppress recovery"
        );

        // Q2: Legacy fenced A at t=1280 and crashed before auditing it; a later
        // (or even same-ms!) legacy request for [A, B] fenced only B (`newly_fenced_count = 1`)
        // while listing both A and B in its audit record. That ambiguous record
        // MUST NOT suppress writing A's deterministic recovery audit!
        let q2_obs_a = "lno_q2_unaudited_a";
        let q2_digest_a = observation_fence_digest_hex("pool-aba", q2_obs_a);
        let q2_body_a = json!({
            "error": {"code": "lightsail_network_observation_fenced"},
            "allowance_pool_id": "pool-aba",
            "observation_id": q2_obs_a
        })
        .to_string();
        db.execute(
            "INSERT INTO idempotency_records (
                scope, idempotency_key, request_sha256_hex, response_status,
                response_json, created_at_ms, expires_at_ms
             ) VALUES (?1, ?2, ?3, 409, ?4, 1280, ?5)",
            params![
                OBSERVATION_FENCE_SCOPE,
                q2_obs_a,
                &q2_digest_a,
                &q2_body_a,
                i64::try_from(MAX_D1_SAFE_INTEGER).unwrap()
            ],
        )
        .unwrap();
        // Insert BOTH a later-ms AND a same-ms ambiguous `[A, B]` legacy audit (`newly_fenced_count=1 < 2`)!
        for (aid, ts) in [
            ("audit_q2_ambig_later", 1320_i64),
            ("audit_q2_ambig_same_ms", 1280_i64),
        ] {
            db.execute(
                "INSERT INTO audit_events (
                    audit_event_id, actor, action, resource_kind,
                    resource_id, detail_json, created_at_ms
                 ) VALUES (
                    ?1, 'control-api-token',
                    'reconcile_lightsail_network_observations',
                    'lightsail_allowance_pool', 'pool-aba', ?2, ?3
                 )",
                params![
                    aid,
                    json!({
                        "schema": "carrack-lightsail-observations-fenced/v1",
                        "allowance_pool_id": "pool-aba",
                        "newly_fenced_count": 1,
                        "fence_observation_ids": [q2_obs_a, "lno_q2_b"],
                        "audit_reason": "Fenced only B while listing A and B"
                    })
                    .to_string(),
                    ts
                ],
            )
            .unwrap();
        }
        let q2_recovery_id = legacy_fence_recovery_audit_event_id("pool-aba", q2_obs_a);
        assert_eq!(
            db.execute(
                RECOVER_LEGACY_FENCE_AUDIT_SQL,
                params![
                    &q2_recovery_id,
                    "pool-aba",
                    q2_obs_a,
                    &q2_digest_a,
                    "Recover A despite ambiguous [A, B] legacy audit"
                ],
            )
            .unwrap(),
            1,
            "Q2: ambiguous legacy [A, B] audit (newly_fenced_count=1) must NOT suppress recovery of A"
        );
        let q2_rec_ts: i64 = db
            .query_row(
                "SELECT created_at_ms FROM audit_events WHERE audit_event_id = ?1",
                params![&q2_recovery_id],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(q2_rec_ts, 1280);
        // Second recovery attempt is now suppressed idempotently.
        assert_eq!(
            db.execute(
                RECOVER_LEGACY_FENCE_AUDIT_SQL,
                params![
                    "audit_q2_second_attempt",
                    "pool-aba",
                    q2_obs_a,
                    &q2_digest_a,
                    "Second retry"
                ],
            )
            .unwrap(),
            0
        );

        // R6: During a mixed-version cutover, the composite writer fences and
        // audits `lno_r6_mixed` at t=1400 (linking `audit_r6_comp` in its
        // composite row's `response_json.audit_event_id`), and in the same
        // millisecond the bare-ID writer writes bare `lno_r6_mixed` and crashes
        // before auditing. The composite audit MUST NOT suppress legacy recovery
        // for the bare fence!
        let r6_obs = "lno_r6_mixed";
        let r6_digest = observation_fence_digest_hex("pool-aba", r6_obs);
        let r6_comp_audit = "audit_r6_comp";
        db.execute(
            "INSERT INTO idempotency_records (
                scope, idempotency_key, request_sha256_hex, response_status,
                response_json, created_at_ms, expires_at_ms
             ) VALUES (?1, ?2, ?3, 409, ?4, 1400, ?5)",
            params![
                OBSERVATION_FENCE_SCOPE,
                observation_fence_key("pool-aba", r6_obs),
                &r6_digest,
                json!({
                    "error": {"code": "lightsail_network_observation_fenced"},
                    "allowance_pool_id": "pool-aba",
                    "observation_id": r6_obs,
                    "audit_event_id": r6_comp_audit
                })
                .to_string(),
                i64::try_from(MAX_D1_SAFE_INTEGER).unwrap()
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO audit_events (
                audit_event_id, actor, action, resource_kind,
                resource_id, detail_json, created_at_ms
             ) VALUES (
                ?1, 'control-api-token',
                'reconcile_lightsail_network_observations',
                'lightsail_allowance_pool', 'pool-aba', ?2, 1400
             )",
            params![
                r6_comp_audit,
                json!({
                    "schema": "carrack-lightsail-observations-fenced/v1",
                    "allowance_pool_id": "pool-aba",
                    "newly_fenced_count": 1,
                    "fence_observation_ids": [r6_obs],
                    "audit_reason": "Composite fence reason"
                })
                .to_string()
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO idempotency_records (
                scope, idempotency_key, request_sha256_hex, response_status,
                response_json, created_at_ms, expires_at_ms
             ) VALUES (?1, ?2, ?3, 409, ?4, 1400, ?5)",
            params![
                OBSERVATION_FENCE_SCOPE,
                r6_obs,
                &r6_digest,
                json!({
                    "error": {"code": "lightsail_network_observation_fenced"},
                    "allowance_pool_id": "pool-aba",
                    "observation_id": r6_obs
                })
                .to_string(),
                i64::try_from(MAX_D1_SAFE_INTEGER).unwrap()
            ],
        )
        .unwrap();
        let r6_recovery_id = legacy_fence_recovery_audit_event_id("pool-aba", r6_obs);
        assert_eq!(
            db.execute(
                RECOVER_LEGACY_FENCE_AUDIT_SQL,
                params![
                    &r6_recovery_id,
                    "pool-aba",
                    r6_obs,
                    &r6_digest,
                    "Recover bare fence despite same-ms composite audit"
                ],
            )
            .unwrap(),
            1,
            "R6: audit linked from composite fence row must NOT suppress legacy bare-fence recovery"
        );
        assert_eq!(
            db.execute(
                RECOVER_LEGACY_FENCE_AUDIT_SQL,
                params![
                    &r6_recovery_id,
                    "pool-aba",
                    r6_obs,
                    &r6_digest,
                    "Recover bare fence despite same-ms composite audit"
                ],
            )
            .unwrap(),
            0,
            "R6: legacy bare-fence recovery audit must remain strictly idempotent on retry"
        );
    }
}
