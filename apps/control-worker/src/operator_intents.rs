//! Audited strategic operator-intent submission and inspection.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

use crate::http::{error_response, no_store_headers};

const MAX_REQUEST_BYTES: usize = 64 * 1024;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const MAX_RAW_TRANSFER_BATCH_MANIFEST_BYTES: u64 = 256 * 1024;
const MAX_RAW_TRANSFER_BATCH_OBJECTS: u64 = 256;
const SCOPE: &str = "operator-intent:v1";

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct IntentRequest {
    intent_kind: String,
    intent_schema: u64,
    payload: serde_json::Map<String, Value>,
    audit_reason: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ExecutorDrainPayload {
    executor_id: String,
    executor_generation: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HawkRegistrationPayload {
    pub(crate) executor_id: String,
    pub(crate) name: String,
    pub(crate) source_region: String,
    pub(crate) failure_domain: String,
    pub(crate) capabilities_digest_hex: String,
    pub(crate) agent_release_sha256_hex: String,
    #[serde(default = "default_hawk_work_kinds")]
    pub(crate) work_kinds: Vec<String>,
    #[serde(default)]
    pub(crate) executor_pool_id: Option<String>,
}

fn default_hawk_work_kinds() -> Vec<String> {
    vec!["raw.materialize".to_owned()]
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CatalogSyncPolicy {
    pub(crate) schema: String,
    pub(crate) endpoint: String,
    pub(crate) signing_region: String,
    pub(crate) prefix: String,
    pub(crate) expected_bucket_owner: Option<String>,
    pub(crate) requester_pays: bool,
    pub(crate) unsigned: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CatalogBootstrapPayload {
    pub(crate) source_id: String,
    pub(crate) source_name: String,
    pub(crate) provider_kind: String,
    pub(crate) dataset_id: String,
    pub(crate) dataset_name: String,
    pub(crate) source_region: String,
    pub(crate) sync_policy: CatalogSyncPolicy,
    pub(crate) catalog_id: String,
    pub(crate) source_bucket: String,
    pub(crate) source_scope_digest_hex: String,
    pub(crate) storage_pool_id: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CatalogPolicyUpdatePayload {
    pub(crate) catalog_id: String,
    pub(crate) expected_policy_generation: u64,
    pub(crate) expected_source_scope_digest_hex: String,
    pub(crate) new_source_scope_digest_hex: String,
    pub(crate) sync_policy: CatalogSyncPolicy,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CatalogRawTransferPolicyPayload {
    pub(crate) catalog_id: String,
    pub(crate) expected_policy_generation: u64,
    pub(crate) enabled: bool,
    pub(crate) destination_storage_pool_id: String,
    pub(crate) destination_prefix: String,
    pub(crate) maximum_batch_objects: u64,
    pub(crate) maximum_batch_source_bytes: u64,
    pub(crate) maximum_batch_manifest_bytes: u64,
    pub(crate) maximum_input_records: u64,
    pub(crate) maximum_plan_source_bytes: u64,
    pub(crate) planner_release_sha256_hex: String,
    pub(crate) maximum_planning_ms: u64,
    pub(crate) executor_pool_id: String,
    pub(crate) maximum_observation_age_ms: u64,
    pub(crate) placement_ttl_ms: u64,
    pub(crate) task_runtime_limit_ms: u64,
    pub(crate) task_deadline_ms: u64,
    pub(crate) network_budget_basis_points: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CatalogObjectSetImportPayload {
    pub(crate) catalog_id: String,
    pub(crate) expected_catalog_generation: u64,
    pub(crate) expected_committed_sequence: u64,
    pub(crate) discovery_run_id: String,
    pub(crate) storage_pool_id: String,
    pub(crate) compressed_bytes: u64,
    pub(crate) compressed_sha256_hex: String,
    pub(crate) uncompressed_bytes: u64,
    pub(crate) uncompressed_sha256_hex: String,
    pub(crate) state_root_hex: String,
    pub(crate) object_count: u64,
    pub(crate) total_source_bytes: u64,
    pub(crate) observed_at_ms: u64,
}

#[derive(Serialize)]
struct CompiledExecutorDrain<'a> {
    schema: &'static str,
    executor_id: &'a str,
    executor_generation: u64,
    plan_digest_hex: String,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct CompiledHawkRegistration {
    pub(crate) schema: String,
    pub(crate) executor_id: String,
    pub(crate) name: String,
    pub(crate) source_region: String,
    pub(crate) failure_domain: String,
    pub(crate) capabilities_digest_hex: String,
    pub(crate) agent_release_sha256_hex: String,
    pub(crate) executor_generation: u64,
    pub(crate) work_kinds: Vec<String>,
    pub(crate) executor_pool_id: Option<String>,
    pub(crate) plan_digest_hex: String,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct CompiledCatalogBootstrap {
    pub(crate) schema: String,
    pub(crate) source_id: String,
    pub(crate) source_name: String,
    pub(crate) provider_kind: String,
    pub(crate) dataset_id: String,
    pub(crate) dataset_name: String,
    pub(crate) source_region: String,
    pub(crate) sync_policy: CatalogSyncPolicy,
    pub(crate) catalog_id: String,
    pub(crate) source_bucket: String,
    pub(crate) source_scope_digest_hex: String,
    pub(crate) storage_pool_id: String,
    pub(crate) policy_generation: u64,
    pub(crate) catalog_generation: u64,
    pub(crate) plan_digest_hex: String,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct CompiledCatalogPolicyUpdate {
    pub(crate) schema: String,
    pub(crate) catalog_id: String,
    pub(crate) expected_policy_generation: u64,
    pub(crate) new_policy_generation: u64,
    pub(crate) expected_source_scope_digest_hex: String,
    pub(crate) new_source_scope_digest_hex: String,
    pub(crate) sync_policy: CatalogSyncPolicy,
    pub(crate) plan_digest_hex: String,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct CompiledCatalogRawTransferPolicy {
    pub(crate) schema: String,
    pub(crate) catalog_id: String,
    pub(crate) expected_policy_generation: u64,
    pub(crate) new_policy_generation: u64,
    pub(crate) enabled: bool,
    pub(crate) destination_storage_pool_id: String,
    pub(crate) destination_prefix: String,
    pub(crate) maximum_batch_objects: u64,
    pub(crate) maximum_batch_source_bytes: u64,
    pub(crate) maximum_batch_manifest_bytes: u64,
    pub(crate) maximum_input_records: u64,
    pub(crate) maximum_plan_source_bytes: u64,
    pub(crate) planner_release_sha256_hex: String,
    pub(crate) maximum_planning_ms: u64,
    pub(crate) executor_pool_id: String,
    pub(crate) maximum_observation_age_ms: u64,
    pub(crate) placement_ttl_ms: u64,
    pub(crate) task_runtime_limit_ms: u64,
    pub(crate) task_deadline_ms: u64,
    pub(crate) network_budget_basis_points: u64,
    pub(crate) plan_digest_hex: String,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct CompiledCatalogObjectSetImport {
    pub(crate) schema: String,
    pub(crate) catalog_id: String,
    pub(crate) catalog_generation: u64,
    pub(crate) sequence: u64,
    pub(crate) expected_committed_sequence: u64,
    pub(crate) discovery_run_id: String,
    pub(crate) storage_pool_id: String,
    pub(crate) object_key: String,
    pub(crate) artifact_id: String,
    pub(crate) artifact_schema_id: String,
    pub(crate) compressed_bytes: u64,
    pub(crate) compressed_sha256_hex: String,
    pub(crate) uncompressed_bytes: u64,
    pub(crate) uncompressed_sha256_hex: String,
    pub(crate) state_root_hex: String,
    pub(crate) object_count: u64,
    pub(crate) total_source_bytes: u64,
    pub(crate) observed_at_ms: u64,
    pub(crate) plan_digest_hex: String,
}

#[derive(Deserialize)]
struct IdempotencyRow {
    request_sha256_hex: String,
    response_status: u16,
    response_json: String,
}

#[derive(Deserialize)]
struct IntentRow {
    operator_intent_id: String,
    intent_kind: String,
    intent_schema: u64,
    payload_json: String,
    state: String,
    submitted_by: String,
    audit_reason: String,
    created_at_ms: u64,
    decided_at_ms: Option<u64>,
    decision_json: Option<String>,
}

#[derive(Serialize)]
struct IntentResponse {
    operator_intent_id: String,
    intent_kind: String,
    intent_schema: u64,
    payload: Value,
    state: String,
    submitted_by: String,
    audit_reason: String,
    created_at_ms: u64,
    decided_at_ms: Option<u64>,
    decision: Option<Value>,
}

#[derive(Deserialize, Serialize)]
struct IntentSummaryRow {
    operator_intent_id: String,
    intent_kind: String,
    intent_schema: u64,
    state: String,
    submitted_by: String,
    audit_reason: String,
    created_at_ms: u64,
    decided_at_ms: Option<u64>,
}

struct IntentListQuery {
    state: Option<String>,
    kind: Option<String>,
    before_created_at_ms: Option<u64>,
    before_intent_id: Option<String>,
    limit: u8,
}

fn known_intent_kind(value: &str) -> bool {
    matches!(
        value,
        "sync.reconcile"
            | "dataset.pause"
            | "dataset.resume"
            | "replica_policy.change"
            | "retention.hold"
            | "retention.release"
            | "executor.drain"
            | "executor.register_hawk"
            | "catalog.bootstrap"
            | "catalog.policy_update"
            | "catalog.raw_transfer_policy"
            | "catalog.object_set_import"
            | "test.sample_campaign"
            | "release.deploy"
    )
}

fn known_intent_state(value: &str) -> bool {
    matches!(
        value,
        "submitted" | "validated" | "planned" | "applied" | "rejected" | "cancelled"
    )
}

fn parse_list_query(request: &Request) -> Result<Option<IntentListQuery>> {
    let url = request.url()?;
    let mut state = None;
    let mut kind = None;
    let mut before_created_at_ms = None;
    let mut before_intent_id = None;
    let mut limit = 50;
    for (key, value) in url.query_pairs() {
        match key.as_ref() {
            "state" if state.is_none() && known_intent_state(&value) => {
                state = Some(value.into_owned());
            }
            "kind" if kind.is_none() && known_intent_kind(&value) => {
                kind = Some(value.into_owned());
            }
            "before_created_at_ms" if before_created_at_ms.is_none() => {
                before_created_at_ms = value
                    .parse::<u64>()
                    .ok()
                    .filter(|timestamp| *timestamp <= MAX_D1_SAFE_INTEGER);
            }
            "before_intent_id" if before_intent_id.is_none() => {
                let value = value.into_owned();
                if crate::http::parse_operator_intent_path(&format!(
                    "/api/v1/operator-intents/{value}"
                ))
                .is_some()
                {
                    before_intent_id = Some(value);
                }
            }
            "limit" => {
                limit = match value.parse::<u8>() {
                    Ok(limit @ 1..=100) => limit,
                    _ => return Ok(None),
                };
            }
            _ => return Ok(None),
        }
    }
    if before_created_at_ms.is_some() != before_intent_id.is_some() {
        return Ok(None);
    }
    Ok(Some(IntentListQuery {
        state,
        kind,
        before_created_at_ms,
        before_intent_id,
        limit,
    }))
}

fn sha256_hex(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
}

fn valid_idempotency_key(value: &str) -> bool {
    (16..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn valid_intent(input: &IntentRequest) -> bool {
    let known_kind = matches!(
        input.intent_kind.as_str(),
        "sync.reconcile"
            | "dataset.pause"
            | "dataset.resume"
            | "replica_policy.change"
            | "retention.hold"
            | "retention.release"
            | "executor.drain"
    );
    let valid_payload = match input.intent_kind.as_str() {
        "test.sample_campaign" => crate::sample_campaign::validate(&input.payload),
        "release.deploy" => crate::deployment_boundary::validate(&input.payload),
        "executor.drain" => executor_drain_payload(&input.payload).is_some(),
        "executor.register_hawk" => hawk_registration_payload(&input.payload).is_some(),
        "catalog.bootstrap" => catalog_bootstrap_payload(&input.payload).is_some(),
        "catalog.policy_update" => catalog_policy_update_payload(&input.payload).is_some(),
        "catalog.raw_transfer_policy" => {
            catalog_raw_transfer_policy_payload(&input.payload).is_some()
        }
        "catalog.object_set_import" => catalog_object_set_import_payload(&input.payload).is_some(),
        _ => known_kind,
    };
    (known_kind
        || matches!(
            input.intent_kind.as_str(),
            "test.sample_campaign"
                | "release.deploy"
                | "executor.register_hawk"
                | "catalog.bootstrap"
                | "catalog.policy_update"
                | "catalog.raw_transfer_policy"
                | "catalog.object_set_import"
        ))
        && valid_payload
        && input.intent_schema == 1
        && (8..=512).contains(&input.audit_reason.chars().count())
}

fn valid_endpoint(value: &str) -> bool {
    value
        .parse::<url::Url>()
        .ok()
        .is_some_and(|url| url.scheme() == "https" && url.host_str().is_some())
}

fn catalog_bootstrap_payload(
    payload: &serde_json::Map<String, Value>,
) -> Option<CatalogBootstrapPayload> {
    let parsed =
        serde_json::from_value::<CatalogBootstrapPayload>(Value::Object(payload.clone())).ok()?;
    let policy = &parsed.sync_policy;
    ([
        &parsed.source_id,
        &parsed.source_name,
        &parsed.provider_kind,
        &parsed.dataset_id,
        &parsed.dataset_name,
        &parsed.source_region,
        &parsed.catalog_id,
        &parsed.storage_pool_id,
    ]
    .into_iter()
    .all(|value| valid_identifier(value))
        && (3..=128).contains(&parsed.source_bucket.len())
        && parsed.source_bucket.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-')
        })
        && valid_digest(&parsed.source_scope_digest_hex)
        && policy.schema == "carrack-s3-catalog-sync/v1"
        && valid_endpoint(&policy.endpoint)
        && valid_identifier(&policy.signing_region)
        && policy.prefix.len() <= 1_024
        && !policy.prefix.starts_with('/')
        && !policy.prefix.contains("..")
        && !(policy.requester_pays && policy.unsigned)
        && policy.expected_bucket_owner.as_deref().is_none_or(|owner| {
            owner.len() == 12 && owner.bytes().all(|byte| byte.is_ascii_digit())
        }))
    .then_some(parsed)
}

fn valid_catalog_sync_policy(policy: &CatalogSyncPolicy) -> bool {
    policy.schema == "carrack-s3-catalog-sync/v1"
        && valid_endpoint(&policy.endpoint)
        && valid_identifier(&policy.signing_region)
        && policy.prefix.len() <= 1_024
        && !policy.prefix.starts_with('/')
        && !policy.prefix.contains("..")
        && !(policy.requester_pays && policy.unsigned)
        && policy.expected_bucket_owner.as_deref().is_none_or(|owner| {
            owner.len() == 12 && owner.bytes().all(|byte| byte.is_ascii_digit())
        })
}

fn catalog_policy_update_payload(
    payload: &serde_json::Map<String, Value>,
) -> Option<CatalogPolicyUpdatePayload> {
    let parsed =
        serde_json::from_value::<CatalogPolicyUpdatePayload>(Value::Object(payload.clone()))
            .ok()?;
    (valid_identifier(&parsed.catalog_id)
        && (1..MAX_D1_SAFE_INTEGER).contains(&parsed.expected_policy_generation)
        && valid_digest(&parsed.expected_source_scope_digest_hex)
        && valid_digest(&parsed.new_source_scope_digest_hex)
        && valid_catalog_sync_policy(&parsed.sync_policy))
    .then_some(parsed)
}

fn catalog_raw_transfer_policy_payload(
    payload: &serde_json::Map<String, Value>,
) -> Option<CatalogRawTransferPolicyPayload> {
    let parsed =
        serde_json::from_value::<CatalogRawTransferPolicyPayload>(Value::Object(payload.clone()))
            .ok()?;
    let prefix = &parsed.destination_prefix;
    (valid_identifier(&parsed.catalog_id)
        && parsed.expected_policy_generation < MAX_D1_SAFE_INTEGER
        && valid_identifier(&parsed.destination_storage_pool_id)
        && !prefix.is_empty()
        && prefix.len() <= 1_024
        && !prefix.starts_with('/')
        && !prefix.ends_with('/')
        && !prefix.contains("..")
        && !prefix.chars().any(char::is_control)
        && (1..=MAX_RAW_TRANSFER_BATCH_OBJECTS).contains(&parsed.maximum_batch_objects)
        && (1..=MAX_D1_SAFE_INTEGER).contains(&parsed.maximum_batch_source_bytes)
        && (1..=MAX_RAW_TRANSFER_BATCH_MANIFEST_BYTES)
            .contains(&parsed.maximum_batch_manifest_bytes)
        && (1..=MAX_D1_SAFE_INTEGER).contains(&parsed.maximum_input_records)
        && (1..=MAX_D1_SAFE_INTEGER).contains(&parsed.maximum_plan_source_bytes)
        && valid_digest(&parsed.planner_release_sha256_hex)
        && parsed.planner_release_sha256_hex != "0".repeat(64)
        && (60_000..=3_600_000).contains(&parsed.maximum_planning_ms)
        && valid_identifier(&parsed.executor_pool_id)
        && (10_000..=3_600_000).contains(&parsed.maximum_observation_age_ms)
        && (10_000..=3_600_000).contains(&parsed.placement_ttl_ms)
        && (10_000..=86_400_000).contains(&parsed.task_runtime_limit_ms)
        && (60_000..=172_800_000).contains(&parsed.task_deadline_ms)
        && parsed.task_deadline_ms > parsed.task_runtime_limit_ms
        && (20_000..=100_000).contains(&parsed.network_budget_basis_points))
    .then_some(parsed)
}

fn catalog_object_set_import_payload(
    payload: &serde_json::Map<String, Value>,
) -> Option<CatalogObjectSetImportPayload> {
    let parsed =
        serde_json::from_value::<CatalogObjectSetImportPayload>(Value::Object(payload.clone()))
            .ok()?;
    (valid_identifier(&parsed.catalog_id)
        && (1..MAX_D1_SAFE_INTEGER).contains(&parsed.expected_catalog_generation)
        && parsed.expected_committed_sequence < MAX_D1_SAFE_INTEGER
        && valid_identifier(&parsed.discovery_run_id)
        && valid_identifier(&parsed.storage_pool_id)
        && (1..=256 * 1_024 * 1_024).contains(&parsed.compressed_bytes)
        && valid_digest(&parsed.compressed_sha256_hex)
        && (1..=MAX_D1_SAFE_INTEGER).contains(&parsed.uncompressed_bytes)
        && valid_digest(&parsed.uncompressed_sha256_hex)
        && valid_digest(&parsed.state_root_hex)
        && (1..=MAX_D1_SAFE_INTEGER).contains(&parsed.object_count)
        && (1..=MAX_D1_SAFE_INTEGER).contains(&parsed.total_source_bytes)
        && (1..=MAX_D1_SAFE_INTEGER).contains(&parsed.observed_at_ms))
    .then_some(parsed)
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

fn hawk_registration_payload(
    payload: &serde_json::Map<String, Value>,
) -> Option<HawkRegistrationPayload> {
    let parsed =
        serde_json::from_value::<HawkRegistrationPayload>(Value::Object(payload.clone())).ok()?;
    (valid_identifier(&parsed.executor_id)
        && valid_identifier(&parsed.name)
        && valid_identifier(&parsed.source_region)
        && valid_identifier(&parsed.failure_domain)
        && valid_digest(&parsed.capabilities_digest_hex)
        && valid_digest(&parsed.agent_release_sha256_hex)
        && !parsed.work_kinds.is_empty()
        && parsed.work_kinds.len() <= 4
        && parsed.work_kinds.iter().all(|kind| {
            matches!(
                kind.as_str(),
                "raw.materialize"
                    | "catalog.scan"
                    | "catalog.transfer_plan"
                    | "hawk.backup.publish"
            )
        })
        && (!parsed
            .work_kinds
            .iter()
            .any(|kind| kind == "hawk.backup.publish")
            || parsed.work_kinds == ["hawk.backup.publish"])
        && parsed
            .work_kinds
            .iter()
            .enumerate()
            .all(|(index, kind)| !parsed.work_kinds[..index].contains(kind))
        && parsed
            .executor_pool_id
            .as_deref()
            .is_none_or(valid_identifier))
    .then_some(parsed)
}

fn executor_drain_payload(
    payload: &serde_json::Map<String, Value>,
) -> Option<ExecutorDrainPayload> {
    let parsed =
        serde_json::from_value::<ExecutorDrainPayload>(Value::Object(payload.clone())).ok()?;
    let valid_id = (3..=128).contains(&parsed.executor_id.len())
        && parsed
            .executor_id
            .bytes()
            .enumerate()
            .all(|(index, byte)| match byte {
                b'a'..=b'z' | b'0'..=b'9' => true,
                b'.' | b'_' | b':' | b'-' => index > 0,
                _ => false,
            });
    (valid_id && (1..=MAX_D1_SAFE_INTEGER).contains(&parsed.executor_generation)).then_some(parsed)
}

fn value_u64(value: u64) -> Result<JsValue> {
    let number = value
        .to_string()
        .parse::<f64>()
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(JsValue::from_f64(number))
}

async fn find_idempotency(database: &D1Database, key: &str) -> Result<Option<IdempotencyRow>> {
    database
        .prepare(
            "SELECT request_sha256_hex, response_status, response_json
               FROM idempotency_records
              WHERE scope = ?1 AND idempotency_key = ?2",
        )
        .bind(&[JsValue::from_str(SCOPE), JsValue::from_str(key)])?
        .first::<IdempotencyRow>(None)
        .await
}

fn replay(row: &IdempotencyRow, request_hash: &str) -> Result<Response> {
    if row.request_sha256_hex != request_hash {
        return error_response(
            "idempotency_conflict",
            "Idempotency-Key was already used with another request",
            409,
        );
    }
    let headers = no_store_headers()?;
    headers.set("content-type", "application/json")?;
    Ok(Response::ok(row.response_json.clone())?
        .with_status(row.response_status)
        .with_headers(headers))
}

struct Admission {
    body: String,
    key: String,
    input: IntentRequest,
}

struct PreparedDecision {
    state: &'static str,
    decision_json: Option<String>,
    plan_digest_hex: Option<String>,
}

#[expect(
    clippy::too_many_lines,
    reason = "typed intent compilers remain explicit and adjacent to admission"
)]
fn prepare_decision(input: &IntentRequest, now_ms: u64) -> Result<PreparedDecision> {
    if input.intent_kind == "catalog.object_set_import" {
        let payload = catalog_object_set_import_payload(&input.payload).ok_or_else(|| {
            worker::Error::RustError(
                "validated catalog object-set import payload is invalid".to_owned(),
            )
        })?;
        let sequence = payload
            .expected_committed_sequence
            .checked_add(1)
            .ok_or_else(|| worker::Error::RustError("catalog sequence overflow".to_owned()))?;
        let artifact_id = format!(
            "artifact_{}",
            &sha256_hex(format!(
                "catalog-object-set-artifact:v1\0{}\0{}\0{}\0{}",
                payload.catalog_id,
                payload.expected_catalog_generation,
                sequence,
                payload.compressed_sha256_hex
            ))[..40]
        );
        let object_key = format!(
            "catalogs/{}/generation-{}/imports/{}/snapshot.jsonl.zst",
            payload.catalog_id, payload.expected_catalog_generation, payload.discovery_run_id
        );
        let canonical = serde_json::to_string(&(
            "carrack-catalog-object-set-import-plan/v1",
            &payload,
            sequence,
            &artifact_id,
            &object_key,
        ))
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
        let plan = CompiledCatalogObjectSetImport {
            schema: "carrack-catalog-object-set-import-plan/v1".to_owned(),
            catalog_id: payload.catalog_id,
            catalog_generation: payload.expected_catalog_generation,
            sequence,
            expected_committed_sequence: payload.expected_committed_sequence,
            discovery_run_id: payload.discovery_run_id,
            storage_pool_id: payload.storage_pool_id,
            object_key,
            artifact_id,
            artifact_schema_id: "carrack-source-catalog-snapshot/v1".to_owned(),
            compressed_bytes: payload.compressed_bytes,
            compressed_sha256_hex: payload.compressed_sha256_hex,
            uncompressed_bytes: payload.uncompressed_bytes,
            uncompressed_sha256_hex: payload.uncompressed_sha256_hex,
            state_root_hex: payload.state_root_hex,
            object_count: payload.object_count,
            total_source_bytes: payload.total_source_bytes,
            observed_at_ms: payload.observed_at_ms,
            plan_digest_hex: sha256_hex(canonical),
        };
        return Ok(PreparedDecision {
            state: "planned",
            plan_digest_hex: Some(plan.plan_digest_hex.clone()),
            decision_json: Some(
                serde_json::to_string(&plan)
                    .map_err(|error| worker::Error::RustError(error.to_string()))?,
            ),
        });
    }
    if input.intent_kind == "catalog.raw_transfer_policy" {
        let payload = catalog_raw_transfer_policy_payload(&input.payload).ok_or_else(|| {
            worker::Error::RustError(
                "validated catalog raw-transfer policy payload is invalid".to_owned(),
            )
        })?;
        let new_policy_generation = payload
            .expected_policy_generation
            .checked_add(1)
            .ok_or_else(|| worker::Error::RustError("policy generation overflow".to_owned()))?;
        let canonical = serde_json::to_string(&(
            "carrack-catalog-raw-transfer-policy-plan/v1",
            &payload,
            new_policy_generation,
        ))
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
        let plan = CompiledCatalogRawTransferPolicy {
            schema: "carrack-catalog-raw-transfer-policy-plan/v1".to_owned(),
            catalog_id: payload.catalog_id,
            expected_policy_generation: payload.expected_policy_generation,
            new_policy_generation,
            enabled: payload.enabled,
            destination_storage_pool_id: payload.destination_storage_pool_id,
            destination_prefix: payload.destination_prefix,
            maximum_batch_objects: payload.maximum_batch_objects,
            maximum_batch_source_bytes: payload.maximum_batch_source_bytes,
            maximum_batch_manifest_bytes: payload.maximum_batch_manifest_bytes,
            maximum_input_records: payload.maximum_input_records,
            maximum_plan_source_bytes: payload.maximum_plan_source_bytes,
            planner_release_sha256_hex: payload.planner_release_sha256_hex,
            maximum_planning_ms: payload.maximum_planning_ms,
            executor_pool_id: payload.executor_pool_id,
            maximum_observation_age_ms: payload.maximum_observation_age_ms,
            placement_ttl_ms: payload.placement_ttl_ms,
            task_runtime_limit_ms: payload.task_runtime_limit_ms,
            task_deadline_ms: payload.task_deadline_ms,
            network_budget_basis_points: payload.network_budget_basis_points,
            plan_digest_hex: sha256_hex(canonical),
        };
        return Ok(PreparedDecision {
            state: "planned",
            plan_digest_hex: Some(plan.plan_digest_hex.clone()),
            decision_json: Some(
                serde_json::to_string(&plan)
                    .map_err(|error| worker::Error::RustError(error.to_string()))?,
            ),
        });
    }
    if input.intent_kind == "catalog.policy_update" {
        let payload = catalog_policy_update_payload(&input.payload).ok_or_else(|| {
            worker::Error::RustError(
                "validated catalog policy update payload is invalid".to_owned(),
            )
        })?;
        let new_policy_generation = payload
            .expected_policy_generation
            .checked_add(1)
            .ok_or_else(|| worker::Error::RustError("policy generation overflow".to_owned()))?;
        let canonical = serde_json::to_string(&(
            "carrack-catalog-policy-update-plan/v1",
            &payload,
            new_policy_generation,
        ))
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
        let plan = CompiledCatalogPolicyUpdate {
            schema: "carrack-catalog-policy-update-plan/v1".to_owned(),
            catalog_id: payload.catalog_id,
            expected_policy_generation: payload.expected_policy_generation,
            new_policy_generation,
            expected_source_scope_digest_hex: payload.expected_source_scope_digest_hex,
            new_source_scope_digest_hex: payload.new_source_scope_digest_hex,
            sync_policy: payload.sync_policy,
            plan_digest_hex: sha256_hex(canonical),
        };
        return Ok(PreparedDecision {
            state: "planned",
            plan_digest_hex: Some(plan.plan_digest_hex.clone()),
            decision_json: Some(
                serde_json::to_string(&plan)
                    .map_err(|error| worker::Error::RustError(error.to_string()))?,
            ),
        });
    }
    if input.intent_kind == "catalog.bootstrap" {
        let payload = catalog_bootstrap_payload(&input.payload).ok_or_else(|| {
            worker::Error::RustError("validated catalog bootstrap payload is invalid".to_owned())
        })?;
        let canonical =
            serde_json::to_string(&("carrack-catalog-bootstrap-plan/v1", &payload, 1_u64, 1_u64))
                .map_err(|error| worker::Error::RustError(error.to_string()))?;
        let plan = CompiledCatalogBootstrap {
            schema: "carrack-catalog-bootstrap-plan/v1".to_owned(),
            source_id: payload.source_id,
            source_name: payload.source_name,
            provider_kind: payload.provider_kind,
            dataset_id: payload.dataset_id,
            dataset_name: payload.dataset_name,
            source_region: payload.source_region,
            sync_policy: payload.sync_policy,
            catalog_id: payload.catalog_id,
            source_bucket: payload.source_bucket,
            source_scope_digest_hex: payload.source_scope_digest_hex,
            storage_pool_id: payload.storage_pool_id,
            policy_generation: 1,
            catalog_generation: 1,
            plan_digest_hex: sha256_hex(canonical),
        };
        return Ok(PreparedDecision {
            state: "planned",
            plan_digest_hex: Some(plan.plan_digest_hex.clone()),
            decision_json: Some(
                serde_json::to_string(&plan)
                    .map_err(|error| worker::Error::RustError(error.to_string()))?,
            ),
        });
    }
    if input.intent_kind == "executor.register_hawk" {
        let payload = hawk_registration_payload(&input.payload).ok_or_else(|| {
            worker::Error::RustError("validated Hawk registration payload is invalid".to_owned())
        })?;
        let canonical =
            serde_json::to_string(&("carrack-hawk-registration-plan/v1", &payload, 1_u64))
                .map_err(|error| worker::Error::RustError(error.to_string()))?;
        let plan = CompiledHawkRegistration {
            schema: "carrack-hawk-registration-plan/v1".to_owned(),
            executor_id: payload.executor_id,
            name: payload.name,
            source_region: payload.source_region,
            failure_domain: payload.failure_domain,
            capabilities_digest_hex: payload.capabilities_digest_hex,
            agent_release_sha256_hex: payload.agent_release_sha256_hex,
            executor_generation: 1,
            work_kinds: payload.work_kinds,
            executor_pool_id: payload.executor_pool_id,
            plan_digest_hex: sha256_hex(canonical),
        };
        return Ok(PreparedDecision {
            state: "planned",
            plan_digest_hex: Some(plan.plan_digest_hex.clone()),
            decision_json: Some(
                serde_json::to_string(&plan)
                    .map_err(|error| worker::Error::RustError(error.to_string()))?,
            ),
        });
    }
    if input.intent_kind == "executor.drain" {
        let payload = executor_drain_payload(&input.payload).ok_or_else(|| {
            worker::Error::RustError("validated executor drain payload is invalid".to_owned())
        })?;
        let canonical = serde_json::to_string(&(
            "carrack-executor-drain-plan/v1",
            &payload.executor_id,
            payload.executor_generation,
        ))
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
        let plan = CompiledExecutorDrain {
            schema: "carrack-executor-drain-plan/v1",
            executor_id: &payload.executor_id,
            executor_generation: payload.executor_generation,
            plan_digest_hex: sha256_hex(canonical),
        };
        return Ok(PreparedDecision {
            state: "planned",
            plan_digest_hex: Some(plan.plan_digest_hex.clone()),
            decision_json: Some(
                serde_json::to_string(&plan)
                    .map_err(|error| worker::Error::RustError(error.to_string()))?,
            ),
        });
    }
    if input.intent_kind == "release.deploy" {
        let deployment = crate::deployment_boundary::compile(&input.payload).ok_or_else(|| {
            worker::Error::RustError(
                "validated release deployment failed deterministic compilation".to_owned(),
            )
        })?;
        let plan_digest_hex = deployment.plan_digest_hex().to_owned();
        let decision_json = serde_json::to_string(&deployment)
            .map_err(|error| worker::Error::RustError(error.to_string()))?;
        return Ok(PreparedDecision {
            state: "planned",
            decision_json: Some(decision_json),
            plan_digest_hex: Some(plan_digest_hex),
        });
    }
    if input.intent_kind != "test.sample_campaign" {
        return Ok(PreparedDecision {
            state: "submitted",
            decision_json: None,
            plan_digest_hex: None,
        });
    }
    let campaign = crate::sample_campaign::compile(&input.payload, now_ms).ok_or_else(|| {
        worker::Error::RustError(
            "validated sample campaign failed deterministic compilation".to_owned(),
        )
    })?;
    let plan_digest_hex = campaign.plan_digest_hex().to_owned();
    let decision_json = serde_json::to_string(&campaign)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(PreparedDecision {
        state: "planned",
        decision_json: Some(decision_json),
        plan_digest_hex: Some(plan_digest_hex),
    })
}

async fn admit(request: &mut Request) -> Result<Result<Admission, Response>> {
    let Some(key) = request.headers().get("idempotency-key")? else {
        return Ok(Err(error_response(
            "invalid_idempotency_key",
            "A 16-128 character Idempotency-Key is required",
            400,
        )?));
    };
    if !valid_idempotency_key(&key) {
        return Ok(Err(error_response(
            "invalid_idempotency_key",
            "A 16-128 character Idempotency-Key is required",
            400,
        )?));
    }
    let content_type = request.headers().get("content-type")?;
    if content_type
        .as_deref()
        .and_then(|value| value.split(';').next())
        .map(str::trim)
        != Some("application/json")
    {
        return Ok(Err(error_response(
            "unsupported_media_type",
            "Content-Type must be application/json",
            415,
        )?));
    }
    let body = request.text().await?;
    if body.len() > MAX_REQUEST_BYTES {
        return Ok(Err(error_response(
            "request_too_large",
            "Operator intents are limited to 64 KiB",
            413,
        )?));
    }
    let input = match serde_json::from_str::<IntentRequest>(&body) {
        Ok(input) => input,
        Err(error) if error.is_syntax() || error.is_eof() => {
            return Ok(Err(error_response(
                "invalid_json",
                "Request body must be valid JSON",
                400,
            )?));
        }
        Err(_) => {
            return Ok(Err(error_response(
                "invalid_operator_intent",
                "Intent kind, schema, payload, or audit reason is invalid",
                400,
            )?));
        }
    };
    if !valid_intent(&input) {
        return Ok(Err(error_response(
            "invalid_operator_intent",
            "Intent kind, schema, payload, or audit reason is invalid",
            400,
        )?));
    }
    Ok(Ok(Admission { body, key, input }))
}

/// Submit one bounded strategic intent without directly executing it.
///
/// # Errors
///
/// Returns a Workers runtime error for request, D1, JSON, or response failures.
pub async fn submit(request: &mut Request, database: &D1Database, now_ms: u64) -> Result<Response> {
    let Admission { body, key, input } = match admit(request).await? {
        Ok(admission) => admission,
        Err(response) => return Ok(response),
    };
    let request_hash = sha256_hex(&body);
    if let Some(row) = find_idempotency(database, &key).await? {
        return replay(&row, &request_hash);
    }
    let intent_id = format!(
        "intent_{}",
        &sha256_hex(format!("{SCOPE}:{key}").as_bytes())[..40]
    );
    let payload_json = serde_json::to_string(&input.payload)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let decision = prepare_decision(&input, now_ms)?;
    let response_json = serde_json::json!({
        "operator_intent_id": intent_id,
        "state": decision.state,
        "plan_digest_hex": decision.plan_digest_hex
    })
    .to_string();
    let decided_at = decision
        .decision_json
        .as_ref()
        .map_or(Ok(JsValue::NULL), |_| value_u64(now_ms))?;
    let decision_json = decision
        .decision_json
        .as_deref()
        .map_or(JsValue::NULL, JsValue::from_str);
    let write = database
        .batch(vec![
            database
                .prepare(
                    "INSERT INTO operator_intents
                        (operator_intent_id, intent_kind, intent_schema, payload_json,
                         payload_sha256_hex, state, idempotency_key, submitted_by,
                         audit_reason, created_at_ms, decided_at_ms, decision_json)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7,
                             'control-api-token', ?8, ?9, ?10, ?11)",
                )
                .bind(&[
                    JsValue::from_str(&intent_id),
                    JsValue::from_str(&input.intent_kind),
                    value_u64(input.intent_schema)?,
                    JsValue::from_str(&payload_json),
                    JsValue::from_str(&sha256_hex(&payload_json)),
                    JsValue::from_str(decision.state),
                    JsValue::from_str(&key),
                    JsValue::from_str(&input.audit_reason),
                    value_u64(now_ms)?,
                    decided_at,
                    decision_json,
                ])?,
            database
                .prepare(
                    "INSERT INTO idempotency_records
                        (scope, idempotency_key, request_sha256_hex, response_status,
                         response_json, created_at_ms, expires_at_ms)
                     VALUES (?1, ?2, ?3, 202, ?4, ?5, ?6)",
                )
                .bind(&[
                    JsValue::from_str(SCOPE),
                    JsValue::from_str(&key),
                    JsValue::from_str(&request_hash),
                    JsValue::from_str(&response_json),
                    value_u64(now_ms)?,
                    value_u64(now_ms + 604_800_000)?,
                ])?,
        ])
        .await;
    if write.is_err() {
        if let Some(row) = find_idempotency(database, &key).await? {
            return replay(&row, &request_hash);
        }
        return error_response(
            "intent_write_failed",
            "Intent write failed safely and may be retried",
            503,
        );
    }
    let row = find_idempotency(database, &key).await?.ok_or_else(|| {
        worker::Error::RustError("intent idempotency write is missing".to_owned())
    })?;
    replay(&row, &request_hash)
}

/// List one stable, bounded page of non-sensitive intent summaries.
///
/// # Errors
///
/// Returns a Workers runtime error for URL, D1, or response serialization failures.
pub async fn list(request: &Request, database: &D1Database) -> Result<Response> {
    let Some(query) = parse_list_query(request)? else {
        return error_response(
            "invalid_operator_intent_query",
            "Operator intent query is invalid",
            400,
        );
    };
    let cursor_timestamp = query
        .before_created_at_ms
        .map(value_u64)
        .transpose()?
        .unwrap_or(JsValue::NULL);
    let result = database
        .prepare(
            "SELECT operator_intent_id, intent_kind, intent_schema, state,
                    submitted_by, audit_reason, created_at_ms, decided_at_ms
               FROM operator_intents
              WHERE (?1 IS NULL OR state = ?1)
                AND (?2 IS NULL OR intent_kind = ?2)
                AND (
                  ?3 IS NULL
                  OR created_at_ms < ?3
                  OR (created_at_ms = ?3 AND operator_intent_id < ?4)
                )
              ORDER BY created_at_ms DESC, operator_intent_id DESC
              LIMIT ?5",
        )
        .bind(&[
            query
                .state
                .as_deref()
                .map_or(JsValue::NULL, JsValue::from_str),
            query
                .kind
                .as_deref()
                .map_or(JsValue::NULL, JsValue::from_str),
            cursor_timestamp,
            query
                .before_intent_id
                .as_deref()
                .map_or(JsValue::NULL, JsValue::from_str),
            value_u64(u64::from(query.limit) + 1)?,
        ])?
        .all()
        .await?;
    let mut intents = result.results::<IntentSummaryRow>()?;
    let has_more = intents.len() > usize::from(query.limit);
    intents.truncate(usize::from(query.limit));
    let next_cursor = has_more.then(|| {
        let last = intents
            .last()
            .expect("a page with a continuation contains at least one row");
        json!({
            "before_created_at_ms": last.created_at_ms,
            "before_intent_id": last.operator_intent_id
        })
    });
    Ok(Response::from_json(&json!({
        "operator_intents": intents,
        "next_cursor": next_cursor
    }))?
    .with_headers(no_store_headers()?))
}

/// Read one intent including its submitted payload and eventual decision.
///
/// # Errors
///
/// Returns a Workers runtime error for D1, stored JSON, or response failures.
pub async fn get(database: &D1Database, intent_id: &str) -> Result<Response> {
    let row = database
        .prepare(
            "SELECT operator_intent_id, intent_kind, intent_schema, payload_json,
                    state, submitted_by, audit_reason, created_at_ms, decided_at_ms,
                    decision_json
               FROM operator_intents WHERE operator_intent_id = ?1",
        )
        .bind(&[JsValue::from_str(intent_id)])?
        .first::<IntentRow>(None)
        .await?;
    let Some(row) = row else {
        return error_response("operator_intent_not_found", "No such operator intent", 404);
    };
    let payload = serde_json::from_str(&row.payload_json)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let decision = row
        .decision_json
        .map(|value| serde_json::from_str(&value))
        .transpose()
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(Response::from_json(&IntentResponse {
        operator_intent_id: row.operator_intent_id,
        intent_kind: row.intent_kind,
        intent_schema: row.intent_schema,
        payload,
        state: row.state,
        submitted_by: row.submitted_by,
        audit_reason: row.audit_reason,
        created_at_ms: row.created_at_ms,
        decided_at_ms: row.decided_at_ms,
        decision,
    })?
    .with_headers(no_store_headers()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intent_allowlist_excludes_shell_and_direct_delete() {
        let valid = IntentRequest {
            intent_kind: "sync.reconcile".to_owned(),
            intent_schema: 1,
            payload: serde_json::Map::new(),
            audit_reason: "Reconcile one missing observation".to_owned(),
        };
        assert!(valid_intent(&valid));
        assert!(!valid_intent(&IntentRequest {
            intent_kind: "executor.run_shell".to_owned(),
            ..valid
        }));
        assert_eq!(
            &sha256_hex(b"operator-intent:v1:runtime-operator-intent-0001")[..40],
            "5ef4b188c22a0e8ed4e2f550304b1da95db63197"
        );
    }

    #[test]
    fn sample_campaign_requires_its_strict_payload() {
        assert!(!valid_intent(&IntentRequest {
            intent_kind: "test.sample_campaign".to_owned(),
            intent_schema: 1,
            payload: serde_json::Map::new(),
            audit_reason: "Run one bounded real-source sample".to_owned(),
        }));
    }

    #[test]
    fn deployment_intent_requires_its_strict_payload() {
        assert!(!valid_intent(&IntentRequest {
            intent_kind: "release.deploy".to_owned(),
            intent_schema: 1,
            payload: serde_json::Map::new(),
            audit_reason: "Deploy one isolated subsystem release".to_owned(),
        }));
    }

    #[test]
    fn raw_transfer_policy_is_strict_and_compiles_one_immutable_plan() {
        let input = IntentRequest {
            intent_kind: "catalog.raw_transfer_policy".to_owned(),
            intent_schema: 1,
            payload: serde_json::from_value::<serde_json::Map<String, Value>>(serde_json::json!({
                "catalog_id": "hyperliquid-archive",
                "expected_policy_generation": 0,
                "enabled": true,
                "destination_storage_pool_id": "pool_r2_enam_virginia_01",
                "destination_prefix": "raw/hyperliquid-archive",
                "maximum_batch_objects": 256,
                "maximum_batch_source_bytes": 1_073_741_824_u64,
                "maximum_batch_manifest_bytes": 262_144,
                "maximum_input_records": 6_000_000,
                "maximum_plan_source_bytes": 9_007_199_254_740_991_u64,
                "planner_release_sha256_hex": "33".repeat(32),
                "maximum_planning_ms": 900_000,
                "executor_pool_id": "pool-historical-enam",
                "maximum_observation_age_ms": 300_000,
                "placement_ttl_ms": 300_000,
                "task_runtime_limit_ms": 3_600_000,
                "task_deadline_ms": 7_200_000,
                "network_budget_basis_points": 21_000
            }))
            .unwrap(),
            audit_reason: "Enable bounded raw transfer planning".to_owned(),
        };
        assert!(valid_intent(&input));
        let decision = prepare_decision(&input, 123).unwrap();
        let plan: CompiledCatalogRawTransferPolicy =
            serde_json::from_str(decision.decision_json.as_deref().unwrap()).unwrap();
        assert_eq!(plan.schema, "carrack-catalog-raw-transfer-policy-plan/v1");
        assert_eq!(plan.new_policy_generation, 1);
        assert_eq!(plan.planner_release_sha256_hex, "33".repeat(32));
        assert_eq!(plan.maximum_planning_ms, 900_000);
        assert_eq!(plan.executor_pool_id, "pool-historical-enam");
        assert_eq!(plan.network_budget_basis_points, 21_000);
        assert_eq!(
            decision.plan_digest_hex.as_deref(),
            Some(plan.plan_digest_hex.as_str())
        );

        let mut oversized = input.clone();
        oversized.payload.insert(
            "maximum_batch_objects".to_owned(),
            Value::Number(257_u64.into()),
        );
        assert!(!valid_intent(&oversized));

        let mut invalid = input;
        invalid.payload.insert(
            "destination_prefix".to_owned(),
            Value::String("../raw".to_owned()),
        );
        assert!(!valid_intent(&invalid));
    }

    #[test]
    fn hawk_registration_is_strict_and_compiles_one_immutable_plan() {
        let input = IntentRequest {
            intent_kind: "executor.register_hawk".to_owned(),
            intent_schema: 1,
            payload: serde_json::from_value::<serde_json::Map<String, Value>>(serde_json::json!({
                "executor_id": "hawk",
                "name": "hawk",
                "source_region": "cn-east-home",
                "failure_domain": "hawk-home",
                "capabilities_digest_hex": "11".repeat(32),
                "agent_release_sha256_hex": "22".repeat(32)
            }))
            .unwrap(),
            audit_reason: "Register Hawk for verified raw materialization".to_owned(),
        };
        assert!(valid_intent(&input));
        let decision = prepare_decision(&input, 123).unwrap();
        assert_eq!(decision.state, "planned");
        let plan: CompiledHawkRegistration =
            serde_json::from_str(decision.decision_json.as_deref().unwrap()).unwrap();
        assert_eq!(plan.schema, "carrack-hawk-registration-plan/v1");
        assert_eq!(plan.executor_id, "hawk");
        assert_eq!(
            decision.plan_digest_hex.as_deref(),
            Some(plan.plan_digest_hex.as_str())
        );

        let mut invalid = input;
        invalid.payload.insert(
            "unexpected".to_owned(),
            Value::String("rejected".to_owned()),
        );
        assert!(!valid_intent(&invalid));
    }

    #[test]
    fn catalog_bootstrap_binds_listing_semantics_and_staging_pool() {
        let input = IntentRequest {
            intent_kind: "catalog.bootstrap".to_owned(),
            intent_schema: 1,
            payload: serde_json::from_value::<serde_json::Map<String, Value>>(serde_json::json!({
                "source_id": "hyperliquid",
                "source_name": "hyperliquid",
                "provider_kind": "s3-compatible",
                "dataset_id": "hyperliquid-archive",
                "dataset_name": "hyperliquid-archive",
                "source_region": "aws:us-east-1",
                "sync_policy": {
                    "schema": "carrack-s3-catalog-sync/v1",
                    "endpoint": "https://s3.us-east-1.amazonaws.com",
                    "signing_region": "us-east-1",
                    "prefix": "",
                    "expected_bucket_owner": null,
                    "requester_pays": false,
                    "unsigned": true
                },
                "catalog_id": "hyperliquid-archive",
                "source_bucket": "hyperliquid-archive",
                "source_scope_digest_hex": "33".repeat(32),
                "storage_pool_id": "pool_r2_enam_virginia_01"
            }))
            .unwrap(),
            audit_reason: "Bootstrap the complete public source catalog".to_owned(),
        };
        assert!(valid_intent(&input));
        let decision = prepare_decision(&input, 123).unwrap();
        let plan: CompiledCatalogBootstrap =
            serde_json::from_str(decision.decision_json.as_deref().unwrap()).unwrap();
        assert_eq!(plan.catalog_id, "hyperliquid-archive");
        assert_eq!(plan.policy_generation, 1);
        assert_eq!(
            decision.plan_digest_hex.as_deref(),
            Some(plan.plan_digest_hex.as_str())
        );
    }

    #[test]
    fn object_set_import_binds_snapshot_bytes_and_catalog_state() {
        let input = IntentRequest {
            intent_kind: "catalog.object_set_import".to_owned(),
            intent_schema: 1,
            payload: serde_json::from_value::<serde_json::Map<String, Value>>(serde_json::json!({
                "catalog_id": "hydromancer-gap-20260730",
                "expected_catalog_generation": 1,
                "expected_committed_sequence": 0,
                "discovery_run_id": "import-hydromancer-gap-20260730",
                "storage_pool_id": "pool_r2_apac_tokyo_01",
                "compressed_bytes": 4_194_304,
                "compressed_sha256_hex": "11".repeat(32),
                "uncompressed_bytes": 16_777_216,
                "uncompressed_sha256_hex": "22".repeat(32),
                "state_root_hex": "33".repeat(32),
                "object_count": 65_846,
                "total_source_bytes": 74_772_107_636_u64,
                "observed_at_ms": 1_785_429_000_000_u64
            }))
            .unwrap(),
            audit_reason: "Import the exact Tokyo gap object set".to_owned(),
        };
        assert!(valid_intent(&input));
        let decision = prepare_decision(&input, 123).unwrap();
        let plan: CompiledCatalogObjectSetImport =
            serde_json::from_str(decision.decision_json.as_deref().unwrap()).unwrap();
        assert_eq!(plan.sequence, 1);
        assert_eq!(plan.catalog_generation, 1);
        assert_eq!(
            plan.artifact_schema_id,
            "carrack-source-catalog-snapshot/v1"
        );
        assert_eq!(
            plan.object_key,
            "catalogs/hydromancer-gap-20260730/generation-1/imports/import-hydromancer-gap-20260730/snapshot.jsonl.zst"
        );
        assert_eq!(plan.total_source_bytes, 74_772_107_636);

        let mut successor = input;
        successor.payload.insert(
            "expected_committed_sequence".to_owned(),
            Value::Number(1_u64.into()),
        );
        // Per-batch pipeline imports (1133b7b) advance one version per batch, so
        // a successor import at any sequence below MAX_D1_SAFE_INTEGER is valid.
        assert!(valid_intent(&successor));
    }

    #[test]
    fn catalog_policy_update_is_generation_bound_and_requires_signed_requester_pays() {
        let input = IntentRequest {
            intent_kind: "catalog.policy_update".to_owned(),
            intent_schema: 1,
            payload: serde_json::from_value::<serde_json::Map<String, Value>>(serde_json::json!({
                "catalog_id": "hyperliquid-archive",
                "expected_policy_generation": 1,
                "expected_source_scope_digest_hex": "33".repeat(32),
                "new_source_scope_digest_hex": "44".repeat(32),
                "sync_policy": {
                    "schema": "carrack-s3-catalog-sync/v1",
                    "endpoint": "https://s3.us-east-1.amazonaws.com",
                    "signing_region": "us-east-1",
                    "prefix": "",
                    "expected_bucket_owner": null,
                    "requester_pays": true,
                    "unsigned": false
                }
            }))
            .unwrap(),
            audit_reason: "Enable authenticated requester-pays source listing".to_owned(),
        };
        assert!(valid_intent(&input));
        let decision = prepare_decision(&input, 123).unwrap();
        let plan: CompiledCatalogPolicyUpdate =
            serde_json::from_str(decision.decision_json.as_deref().unwrap()).unwrap();
        assert_eq!(plan.expected_policy_generation, 1);
        assert_eq!(plan.new_policy_generation, 2);
        assert_eq!(plan.expected_source_scope_digest_hex, "33".repeat(32));
        assert_eq!(plan.new_source_scope_digest_hex, "44".repeat(32));
        assert!(plan.sync_policy.requester_pays);
        assert!(!plan.sync_policy.unsigned);

        let mut invalid = input;
        invalid
            .payload
            .get_mut("sync_policy")
            .and_then(Value::as_object_mut)
            .unwrap()
            .insert("unsigned".to_owned(), Value::Bool(true));
        assert!(!valid_intent(&invalid));
    }

    #[test]
    fn deployment_intent_compiles_one_immutable_pre_ga_plan() {
        let input = IntentRequest {
            intent_kind: "release.deploy".to_owned(),
            intent_schema: 1,
            payload: serde_json::from_value::<serde_json::Map<String, Value>>(serde_json::json!({
                "schema": "carrack-release-deployment/v2",
                "environment": "production",
                "availability_stage": "pre_ga",
                "deployment_id": "recorder-20260726-1",
                "unit": "recorder",
                "current_release_sha256_hex": "11".repeat(32),
                "desired_release_sha256_hex": "22".repeat(32),
                "artifacts": {
                    "executable_sha256_hex": "22".repeat(32),
                    "configuration_sha256_hex": "44".repeat(32),
                    "service_unit_sha256_hex": "55".repeat(32),
                    "sysusers_sha256_hex": "66".repeat(32),
                    "shard_index": 0,
                    "shard_count": 2
                },
                "restart_units": ["recorder"],
                "active_recorders": [{
                    "executor_id": "tokyo-recorder-0",
                    "executor_generation": 1,
                    "release_sha256_hex": "11".repeat(32)
                }],
                "target_executor": {
                    "executor_id": "tokyo-recorder-0",
                    "executor_generation": 1
                },
                "pre_ga_interruption": {
                    "target_executor_id": "tokyo-recorder-0",
                    "target_executor_generation": 1,
                    "maximum_gap_seconds": 900,
                    "data_loss_accepted": true,
                    "gap_evidence_required": true,
                    "reason": "Replace one pre-GA recorder and retain its observed data gap"
                }
            }))
            .expect("object"),
            audit_reason: "Deploy one exact pre-GA recorder generation".to_owned(),
        };
        assert!(valid_intent(&input));
        let decision = prepare_decision(&input, 0).expect("deployment compiles");
        assert_eq!(decision.state, "planned");
        assert_eq!(
            decision
                .plan_digest_hex
                .as_deref()
                .expect("deployment digest")
                .len(),
            64
        );
        let body: Value =
            serde_json::from_str(decision.decision_json.as_deref().expect("decision"))
                .expect("decision JSON");
        assert_eq!(body["schema"], "carrack-release-deployment-plan/v2");
        assert_eq!(
            body["deployment"]["availability_stage"],
            Value::String("pre_ga".to_owned())
        );
    }

    #[test]
    fn checked_in_recorder_release_examples_compile() {
        for document in [
            include_str!("../../../config/deployments/initial-recorder.example.json"),
            include_str!("../../../config/deployments/initial-segment-relay.example.json"),
            include_str!("../../../config/deployments/pre-ga-recorder.example.json"),
        ] {
            let input: IntentRequest = serde_json::from_str(document).expect("release example");
            assert!(valid_intent(&input));
            assert_eq!(
                prepare_decision(&input, 0)
                    .expect("release example compiles")
                    .state,
                "planned"
            );
        }
    }

    #[test]
    fn executor_drain_is_generation_bound_and_strict() {
        let valid = IntentRequest {
            intent_kind: "executor.drain".to_owned(),
            intent_schema: 1,
            payload: serde_json::from_value::<serde_json::Map<String, Value>>(serde_json::json!({
                "executor_id": "tokyo-recorder-1",
                "executor_generation": 2
            }))
            .expect("object"),
            audit_reason: "Drain one exact executor generation safely".to_owned(),
        };
        assert!(valid_intent(&valid));
        let decision = prepare_decision(&valid, 0).expect("drain compiles");
        assert_eq!(decision.state, "planned");
        assert!(decision.plan_digest_hex.is_some());

        let mut unknown = valid.payload.clone();
        unknown.insert("force".to_owned(), Value::Bool(true));
        assert!(!valid_intent(&IntentRequest {
            payload: unknown,
            ..valid
        }));
    }

    #[test]
    fn hawk_backup_registration_requires_an_isolated_executor_identity() {
        let backup = IntentRequest {
            intent_kind: "executor.register_hawk".to_owned(),
            intent_schema: 1,
            payload: serde_json::from_value::<serde_json::Map<String, Value>>(serde_json::json!({
                "executor_id": "hawk-backup",
                "name": "hawk-backup",
                "source_region": "cn-east-home",
                "failure_domain": "hawk-home",
                "capabilities_digest_hex": "11".repeat(32),
                "agent_release_sha256_hex": "22".repeat(32),
                "work_kinds": ["hawk.backup.publish"]
            }))
            .expect("object"),
            audit_reason: "Register an isolated Hawk Aliyun backup publisher".to_owned(),
        };
        assert!(valid_intent(&backup));

        let mut mixed = backup;
        mixed.payload.insert(
            "work_kinds".to_owned(),
            serde_json::json!(["raw.materialize", "hawk.backup.publish"]),
        );
        assert!(!valid_intent(&mixed));
    }
}
