//! Live Hawk observation and operator activation of generic cloud-drive destinations.

use carrack_transfer_contract::TransferEndpointBinding;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

use crate::executor_auth::{ExecutorAuthResult, verify_executor_request};
use crate::http::{error_response, no_store_headers};

const LEGACY_OBSERVATION_SCHEMA: &str = "carrack-backup-destination-observation/v1";
const OBSERVATION_SCHEMA: &str = "carrack-backup-destination-observation/v2";
const OBSERVATION_RESPONSE_SCHEMA: &str = "carrack-backup-destination-observation-accepted/v2";
const ACTIVATION_SCHEMA: &str = "carrack-backup-destination-activation/v2";
const ACTIVATION_RESPONSE_SCHEMA: &str = "carrack-backup-destination-activated/v2";
const LIST_RESPONSE_SCHEMA: &str = "carrack-backup-destinations/v2";
const HEALTH_RESPONSE_SCHEMA: &str = "carrack-backup-destination-credential-health/v1";
const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_CLOCK_SKEW_MS: u64 = 5 * 60 * 1_000;
const OBSERVATION_LIFETIME_MS: u64 = 15 * 60 * 1_000;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

type ApiDecision<T> = std::result::Result<T, Response>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DestinationObservationReport {
    schema: String,
    backup_destination_id: String,
    destination_generation: String,
    adapter_kind: String,
    adapter_version: String,
    account_identity_digest_hex: String,
    drive_id: String,
    root_folder_id: String,
    root_identity_digest_hex: String,
    capability_digest_hex: String,
    #[serde(default)]
    transfer_endpoint: Option<TransferEndpointBinding>,
    #[serde(default)]
    transfer_endpoint_digest_hex: Option<String>,
    #[serde(default)]
    capability_generation: Option<String>,
    #[serde(default)]
    driver_descriptor_digest_hex: Option<String>,
    #[serde(default)]
    storage_pool_binding_digest_hex: Option<String>,
    #[serde(default)]
    driver_profile_digest_hex: Option<String>,
    authorization_state: String,
    access_token_refreshed_at_ms: Option<u64>,
    refresh_expires_at_ms: Option<u64>,
    last_probe_at_ms: u64,
    last_failure_class: Option<String>,
    credential_revision_digest_hex: String,
    observed_at_ms: u64,
}

#[derive(Serialize)]
struct DestinationObservationResponse<'a> {
    schema: &'static str,
    backup_destination_observation_id: &'a str,
    backup_destination_id: &'a str,
    destination_generation: &'a str,
    authorization_state: &'a str,
    observed_at_ms: u64,
    expires_at_ms: u64,
    transfer_endpoint_digest_hex: Option<&'a str>,
    capability_generation: Option<&'a str>,
    active_credential_recorded: bool,
}

#[derive(Deserialize)]
struct ExistingObservation {
    request_sha256_hex: String,
}

#[derive(Deserialize)]
struct CredentialObservationId {
    backup_credential_observation_id: String,
}

#[derive(Deserialize)]
struct ExactActiveDestination {
    backup_destination_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DestinationActivationRequest {
    schema: String,
    backup_destination_observation_id: String,
    failure_domain: String,
    transfer_endpoint_digest_hex: String,
    supersede_destination_generation: Option<String>,
    audit_reason: String,
}

#[derive(Deserialize)]
struct ExistingActivation {
    request_sha256_hex: String,
    response_json: String,
}

#[derive(Deserialize)]
struct ObservationRow {
    backup_destination_observation_id: String,
    backup_destination_id: String,
    destination_generation: String,
    adapter_kind: String,
    adapter_version: String,
    account_identity_digest_hex: String,
    drive_id: String,
    root_folder_id: String,
    root_identity_digest_hex: String,
    capability_digest_hex: String,
    authorization_state: String,
    access_token_refreshed_at_ms: Option<u64>,
    refresh_expires_at_ms: Option<u64>,
    last_probe_at_ms: u64,
    last_failure_class: Option<String>,
    credential_revision_digest_hex: String,
    observer_executor_id: String,
    observer_executor_generation: u64,
    observed_at_ms: u64,
    expires_at_ms: u64,
    endpoint_binding_json: Option<String>,
    endpoint_binding_digest_hex: Option<String>,
    capability_generation: Option<String>,
    driver_descriptor_digest_hex: Option<String>,
    storage_pool_binding_digest_hex: Option<String>,
    driver_profile_digest_hex: Option<String>,
}

#[derive(Deserialize)]
struct ActiveGeneration {
    destination_generation: String,
}

#[derive(Deserialize)]
struct ExistingGeneration {
    backup_destination_id: String,
}

#[derive(Serialize)]
struct DestinationActivationResponse {
    schema: &'static str,
    backup_destination_id: String,
    destination_generation: String,
    adapter_kind: String,
    adapter_version: String,
    failure_domain: String,
    transfer_endpoint_digest_hex: String,
    status: &'static str,
    superseded_destination_generation: Option<String>,
    observed_by_executor_id: String,
    observed_by_executor_generation: u64,
    observed_at_ms: u64,
    activated_at_ms: u64,
}

#[derive(Deserialize, Serialize)]
struct DestinationListRow {
    backup_destination_id: String,
    destination_generation: String,
    adapter_kind: String,
    failure_domain: String,
    status: String,
    created_at_ms: u64,
    updated_at_ms: u64,
    authorization_state: Option<String>,
    access_token_refreshed_at_ms: Option<u64>,
    refresh_expires_at_ms: Option<u64>,
    last_probe_at_ms: Option<u64>,
    last_failure_class: Option<String>,
    credential_observed_at_ms: Option<u64>,
    observer_executor_id: Option<String>,
    observer_executor_generation: Option<u64>,
    endpoint_binding_json: Option<String>,
    endpoint_binding_digest_hex: Option<String>,
}

#[derive(Serialize)]
struct DestinationListEntry {
    backup_destination_id: String,
    destination_generation: String,
    adapter_kind: String,
    failure_domain: String,
    status: String,
    created_at_ms: u64,
    updated_at_ms: u64,
    authorization_state: Option<String>,
    access_token_refreshed_at_ms: Option<u64>,
    refresh_expires_at_ms: Option<u64>,
    last_probe_at_ms: Option<u64>,
    last_failure_class: Option<String>,
    credential_observed_at_ms: Option<u64>,
    observer_executor_id: Option<String>,
    observer_executor_generation: Option<u64>,
    transfer_endpoint: Option<Value>,
    transfer_endpoint_digest_hex: Option<String>,
}

#[derive(Deserialize, Serialize)]
struct DestinationHealthRow {
    backup_destination_id: String,
    destination_generation: String,
    status: String,
    authorization_state: Option<String>,
    access_token_refreshed_at_ms: Option<u64>,
    refresh_expires_at_ms: Option<u64>,
    last_probe_at_ms: Option<u64>,
    last_failure_class: Option<String>,
    credential_revision_digest_hex: Option<String>,
    observed_at_ms: Option<u64>,
    observer_executor_id: Option<String>,
    observer_executor_generation: Option<u64>,
}

struct ParsedActivation {
    key: String,
    request_digest: String,
    input: DestinationActivationRequest,
}

struct DestinationObservationWrite<'a> {
    observation_id: &'a str,
    input: &'a DestinationObservationReport,
    executor_id: &'a str,
    executor_generation: u64,
    request_digest: &'a str,
    expires_at_ms: u64,
}

struct CredentialEvidence<'a> {
    observation_id: &'a str,
    destination_id: &'a str,
    destination_generation: &'a str,
    authorization_state: &'a str,
    access_token_refreshed_at_ms: Option<u64>,
    refresh_expires_at_ms: Option<u64>,
    last_probe_at_ms: u64,
    last_failure_class: Option<&'a str>,
    credential_revision_digest_hex: &'a str,
    executor_id: &'a str,
    executor_generation: u64,
    observed_at_ms: u64,
}

struct DestinationActivationWrite<'a> {
    parsed: &'a ParsedActivation,
    observation: &'a ObservationRow,
    response: &'a DestinationActivationResponse,
    response_json: &'a str,
    audit_detail: &'a str,
    credential_observation_id: &'a str,
    now_ms: u64,
}

/// Records a signed, metadata-only Hawk observation. When the observed
/// identity is already active, the same transaction refreshes its credential
/// health evidence; identity drift never updates an active generation.
pub async fn observe(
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
            "Signed executor does not match the backup destination route",
            403,
        );
    }
    if auth.body.len() > MAX_BODY_BYTES {
        return error_response(
            "request_too_large",
            "Destination observation is limited to 64 KiB",
            413,
        );
    }
    let input = match serde_json::from_str::<DestinationObservationReport>(&auth.body) {
        Ok(input) if valid_observation(&input, now_ms) => input,
        _ => {
            return error_response(
                "invalid_backup_destination_observation",
                "Backup destination observation is invalid or stale",
                400,
            );
        }
    };
    let request_digest = sha256_hex(auth.body.as_bytes());
    let observation_id = format!("bdo_{}", &request_digest[..40]);
    let credential_observation_id = format!("bco_{}", &request_digest[..40]);
    let expires_at_ms = input
        .observed_at_ms
        .checked_add(OBSERVATION_LIFETIME_MS)
        .ok_or_else(|| worker::Error::RustError("observation expiry overflow".to_owned()))?;

    if let Some(existing) = existing_observation(database, &observation_id).await? {
        if existing.request_sha256_hex != request_digest {
            return error_response(
                "backup_destination_observation_conflict",
                "Observation identity already names another report",
                409,
            );
        }
        let credential_recorded =
            credential_observation_exists(database, &credential_observation_id).await?;
        return observation_response(
            &input,
            &observation_id,
            expires_at_ms,
            credential_recorded,
            200,
        );
    }

    let exact_active = exact_active_destination(database, &input).await?;
    let observation_write = DestinationObservationWrite {
        observation_id: &observation_id,
        input: &input,
        executor_id: &auth.executor_id,
        executor_generation: auth.executor_generation,
        request_digest: &request_digest,
        expires_at_ms,
    };
    let mut statements = vec![destination_observation_statement(
        database,
        &observation_write,
    )?];
    if input.transfer_endpoint.is_some() {
        statements.push(destination_observation_transfer_statement(
            database,
            &observation_write,
        )?);
    }
    if exact_active {
        let credential = credential_from_report(
            &credential_observation_id,
            &input,
            &auth.executor_id,
            auth.executor_generation,
        );
        statements.push(credential_observation_statement(database, &credential)?);
    }
    database.batch(statements).await?;
    observation_response(&input, &observation_id, expires_at_ms, exact_active, 201)
}

/// Activates exactly the provider identity reported by one fresh Hawk
/// observation. The operator supplies policy metadata and an explicit CAS for
/// any generation being superseded, but cannot supply provider identity.
pub async fn activate(
    request: &mut Request,
    database: &D1Database,
    now_ms: u64,
) -> Result<Response> {
    let parsed = match parse_activation_request(request).await? {
        Ok(parsed) => parsed,
        Err(response) => return Ok(response),
    };
    if let Some(response) = activation_replay(database, &parsed).await? {
        return Ok(response);
    }
    let (observation, superseded) =
        match activatable_observation(database, &parsed.input, now_ms).await? {
            Ok(authority) => authority,
            Err(response) => return Ok(response),
        };
    let response = DestinationActivationResponse {
        schema: ACTIVATION_RESPONSE_SCHEMA,
        backup_destination_id: observation.backup_destination_id.clone(),
        destination_generation: observation.destination_generation.clone(),
        adapter_kind: observation.adapter_kind.clone(),
        adapter_version: observation.adapter_version.clone(),
        failure_domain: parsed.input.failure_domain.clone(),
        transfer_endpoint_digest_hex: observation.endpoint_binding_digest_hex.clone().ok_or_else(
            || worker::Error::RustError("activatable endpoint digest missing".to_owned()),
        )?,
        status: "active",
        superseded_destination_generation: superseded.clone(),
        observed_by_executor_id: observation.observer_executor_id.clone(),
        observed_by_executor_generation: observation.observer_executor_generation,
        observed_at_ms: observation.observed_at_ms,
        activated_at_ms: now_ms,
    };
    let response_json = serde_json::to_string(&response)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let audit_detail = json!({
        "schema": ACTIVATION_SCHEMA,
        "destination_generation": &observation.destination_generation,
        "observation_id": &observation.backup_destination_observation_id,
        "superseded_destination_generation": superseded,
        "audit_reason": &parsed.input.audit_reason,
    })
    .to_string();
    let observation_digest = observation
        .backup_destination_observation_id
        .strip_prefix("bdo_")
        .ok_or_else(|| worker::Error::RustError("invalid observation identity".to_owned()))?;
    let credential_observation_id = format!("bco_{observation_digest}");
    persist_activation(
        database,
        &DestinationActivationWrite {
            parsed: &parsed,
            observation: &observation,
            response: &response,
            response_json: &response_json,
            audit_detail: &audit_detail,
            credential_observation_id: &credential_observation_id,
            now_ms,
        },
    )
    .await?;
    Ok(Response::from_json(&response)?
        .with_status(201)
        .with_headers(no_store_headers()?))
}

/// Lists immutable destination generations plus their newest redacted
/// credential observation.
pub async fn list(database: &D1Database) -> Result<Response> {
    let rows = database
        .prepare(
            "SELECT destination.backup_destination_id,
                    destination.destination_generation, destination.adapter_kind,
                    destination.failure_domain, destination.status,
                    destination.created_at_ms, destination.updated_at_ms,
                    credential.authorization_state,
                    credential.access_token_refreshed_at_ms,
                    credential.refresh_expires_at_ms,
                    credential.last_probe_at_ms, credential.last_failure_class,
                    credential.observed_at_ms AS credential_observed_at_ms,
                    credential.observer_executor_id,
                    credential.observer_executor_generation,
                    transfer.endpoint_binding_json,
                    transfer.endpoint_binding_digest_hex
               FROM backup_destinations destination
          LEFT JOIN backup_destination_transfer_bindings transfer
                 ON transfer.backup_destination_id =
                    destination.backup_destination_id
                AND transfer.destination_generation =
                    destination.destination_generation
          LEFT JOIN backup_credential_observations credential
                 ON credential.backup_credential_observation_id = (
                    SELECT newest.backup_credential_observation_id
                      FROM backup_credential_observations newest
                     WHERE newest.backup_destination_id =
                           destination.backup_destination_id
                       AND newest.destination_generation =
                           destination.destination_generation
                     ORDER BY newest.observed_at_ms DESC,
                              newest.backup_credential_observation_id DESC
                     LIMIT 1
                 )
              ORDER BY destination.backup_destination_id,
                       destination.created_at_ms DESC LIMIT 100",
        )
        .all()
        .await?
        .results::<DestinationListRow>()?;
    let destinations = rows
        .into_iter()
        .map(destination_list_entry)
        .collect::<Result<Vec<_>>>()?;
    Ok(Response::from_json(&json!({
        "schema": LIST_RESPONSE_SCHEMA,
        "destinations": destinations,
        "page_limit": 100,
    }))?
    .with_headers(no_store_headers()?))
}

fn destination_list_entry(row: DestinationListRow) -> Result<DestinationListEntry> {
    let transfer_endpoint = row
        .endpoint_binding_json
        .as_deref()
        .map(serde_json::from_str)
        .transpose()
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(DestinationListEntry {
        backup_destination_id: row.backup_destination_id,
        destination_generation: row.destination_generation,
        adapter_kind: row.adapter_kind,
        failure_domain: row.failure_domain,
        status: row.status,
        created_at_ms: row.created_at_ms,
        updated_at_ms: row.updated_at_ms,
        authorization_state: row.authorization_state,
        access_token_refreshed_at_ms: row.access_token_refreshed_at_ms,
        refresh_expires_at_ms: row.refresh_expires_at_ms,
        last_probe_at_ms: row.last_probe_at_ms,
        last_failure_class: row.last_failure_class,
        credential_observed_at_ms: row.credential_observed_at_ms,
        observer_executor_id: row.observer_executor_id,
        observer_executor_generation: row.observer_executor_generation,
        transfer_endpoint,
        transfer_endpoint_digest_hex: row.endpoint_binding_digest_hex,
    })
}

/// Returns the active (or newest inactive) destination generation and only
/// metadata-safe credential health.
pub async fn credential_health(database: &D1Database, destination_id: &str) -> Result<Response> {
    let row = database
        .prepare(
            "SELECT destination.backup_destination_id,
                    destination.destination_generation, destination.status,
                    credential.authorization_state,
                    credential.access_token_refreshed_at_ms,
                    credential.refresh_expires_at_ms,
                    credential.last_probe_at_ms, credential.last_failure_class,
                    credential.credential_revision_digest_hex,
                    credential.observed_at_ms,
                    credential.observer_executor_id,
                    credential.observer_executor_generation
               FROM backup_destinations destination
          LEFT JOIN backup_credential_observations credential
                 ON credential.backup_credential_observation_id = (
                    SELECT newest.backup_credential_observation_id
                      FROM backup_credential_observations newest
                     WHERE newest.backup_destination_id =
                           destination.backup_destination_id
                       AND newest.destination_generation =
                           destination.destination_generation
                     ORDER BY newest.observed_at_ms DESC,
                              newest.backup_credential_observation_id DESC
                     LIMIT 1
                 )
              WHERE destination.backup_destination_id = ?1
              ORDER BY CASE destination.status WHEN 'active' THEN 0 ELSE 1 END,
                       destination.created_at_ms DESC LIMIT 1",
        )
        .bind(&[JsValue::from_str(destination_id)])?
        .first::<DestinationHealthRow>(None)
        .await?;
    let Some(row) = row else {
        return error_response(
            "backup_destination_not_found",
            "No such backup destination exists",
            404,
        );
    };
    Ok(Response::from_json(&json!({
        "schema": HEALTH_RESPONSE_SCHEMA,
        "destination": row,
    }))?
    .with_headers(no_store_headers()?))
}

async fn parse_activation_request(request: &mut Request) -> Result<ApiDecision<ParsedActivation>> {
    let key = request
        .headers()
        .get("idempotency-key")?
        .unwrap_or_default();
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
    if body.len() > MAX_BODY_BYTES {
        return Ok(Err(error_response(
            "request_too_large",
            "Destination activation is limited to 64 KiB",
            413,
        )?));
    }
    let input = match serde_json::from_str::<DestinationActivationRequest>(&body) {
        Ok(input) if valid_activation(&input) => input,
        _ => {
            return Ok(Err(error_response(
                "invalid_backup_destination_activation",
                "Backup destination activation is invalid",
                400,
            )?));
        }
    };
    Ok(Ok(ParsedActivation {
        key,
        request_digest: sha256_hex(body.as_bytes()),
        input,
    }))
}

async fn activation_replay(
    database: &D1Database,
    parsed: &ParsedActivation,
) -> Result<Option<Response>> {
    let Some(existing) = existing_activation(database, &parsed.key).await? else {
        return Ok(None);
    };
    if existing.request_sha256_hex != parsed.request_digest {
        return error_response(
            "idempotency_conflict",
            "Idempotency-Key identifies another destination activation",
            409,
        )
        .map(Some);
    }
    let value: serde_json::Value = serde_json::from_str(&existing.response_json)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(Some(
        Response::from_json(&value)?.with_headers(no_store_headers()?),
    ))
}

async fn activatable_observation(
    database: &D1Database,
    input: &DestinationActivationRequest,
    now_ms: u64,
) -> Result<ApiDecision<(ObservationRow, Option<String>)>> {
    let Some(observation) = observation(database, &input.backup_destination_observation_id).await?
    else {
        return Ok(Err(error_response(
            "backup_destination_observation_not_found",
            "No such destination observation exists",
            404,
        )?));
    };
    if observation.authorization_state != "healthy"
        || observation.expires_at_ms <= now_ms
        || observation.observed_at_ms > now_ms.saturating_add(MAX_CLOCK_SKEW_MS)
        || observation
            .refresh_expires_at_ms
            .is_some_and(|expires| expires <= now_ms)
    {
        return Ok(Err(error_response(
            "backup_destination_observation_not_activatable",
            "Destination observation is stale or credential health is not healthy",
            409,
        )?));
    }
    let Some(endpoint_json) = observation.endpoint_binding_json.as_deref() else {
        return Ok(Err(error_response(
            "backup_destination_transfer_binding_required",
            "New destination activations require a generic transfer endpoint",
            409,
        )?));
    };
    let endpoint = serde_json::from_str::<TransferEndpointBinding>(endpoint_json)
        .ok()
        .filter(|endpoint| endpoint.validate().is_ok());
    if endpoint.as_ref().is_none_or(|endpoint| {
        endpoint.pool.failure_domain != input.failure_domain
            || observation.endpoint_binding_digest_hex.as_deref()
                != Some(input.transfer_endpoint_digest_hex.as_str())
            || endpoint.digest().ok().as_ref() != observation.endpoint_binding_digest_hex.as_ref()
    }) {
        return Ok(Err(error_response(
            "backup_destination_transfer_binding_conflict",
            "Activation failure domain or endpoint digest disagrees with the observation",
            409,
        )?));
    }
    if observation_activation_exists(database, &observation.backup_destination_observation_id)
        .await?
    {
        return Ok(Err(error_response(
            "backup_destination_observation_already_used",
            "Destination observation already activated another request",
            409,
        )?));
    }
    if generation_exists(
        database,
        &observation.backup_destination_id,
        &observation.destination_generation,
    )
    .await?
    {
        return Ok(Err(error_response(
            "backup_destination_generation_conflict",
            "Destination generation already exists",
            409,
        )?));
    }

    let active = active_generation(database, &observation.backup_destination_id).await?;
    let superseded = match (&active, &input.supersede_destination_generation) {
        (None, None) => None,
        (Some(active), Some(expected)) if active.destination_generation == *expected => {
            Some(active.destination_generation.clone())
        }
        (Some(_), None) => {
            return Ok(Err(error_response(
                "backup_destination_supersede_required",
                "Activation must name the exact active generation to supersede",
                409,
            )?));
        }
        (None | Some(_), Some(_)) => {
            return Ok(Err(error_response(
                "backup_destination_supersede_conflict",
                "Active destination generation does not match the requested CAS",
                409,
            )?));
        }
    };
    Ok(Ok((observation, superseded)))
}

fn destination_observation_statement(
    database: &D1Database,
    write: &DestinationObservationWrite<'_>,
) -> Result<worker::d1::D1PreparedStatement> {
    let input = write.input;
    database
        .prepare(
            "INSERT INTO backup_destination_observations (
                backup_destination_observation_id, backup_destination_id,
                destination_generation, adapter_kind, adapter_version,
                account_identity_digest_hex, drive_id, root_folder_id,
                root_identity_digest_hex, capability_digest_hex,
                authorization_state, access_token_refreshed_at_ms,
                refresh_expires_at_ms, last_probe_at_ms, last_failure_class,
                credential_revision_digest_hex, observer_executor_id,
                observer_executor_generation, request_sha256_hex,
                observed_at_ms, expires_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11,
                       ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)",
        )
        .bind(&[
            JsValue::from_str(write.observation_id),
            JsValue::from_str(&input.backup_destination_id),
            JsValue::from_str(&input.destination_generation),
            JsValue::from_str(&input.adapter_kind),
            JsValue::from_str(&input.adapter_version),
            JsValue::from_str(&input.account_identity_digest_hex),
            JsValue::from_str(&input.drive_id),
            JsValue::from_str(&input.root_folder_id),
            JsValue::from_str(&input.root_identity_digest_hex),
            JsValue::from_str(&input.capability_digest_hex),
            JsValue::from_str(&input.authorization_state),
            optional_u64(input.access_token_refreshed_at_ms)?,
            optional_u64(input.refresh_expires_at_ms)?,
            value_u64(input.last_probe_at_ms)?,
            optional_text(input.last_failure_class.as_deref()),
            JsValue::from_str(&input.credential_revision_digest_hex),
            JsValue::from_str(write.executor_id),
            value_u64(write.executor_generation)?,
            JsValue::from_str(write.request_digest),
            value_u64(input.observed_at_ms)?,
            value_u64(write.expires_at_ms)?,
        ])
}

fn destination_observation_transfer_statement(
    database: &D1Database,
    write: &DestinationObservationWrite<'_>,
) -> Result<worker::d1::D1PreparedStatement> {
    let input = write.input;
    let endpoint = input.transfer_endpoint.as_ref().ok_or_else(|| {
        worker::Error::RustError("generic observation omitted transfer endpoint".to_owned())
    })?;
    let endpoint_json = serde_json::to_string(endpoint)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    database
        .prepare(
            "INSERT INTO backup_destination_observation_transfer_bindings (
                backup_destination_observation_id, backup_destination_id,
                destination_generation, endpoint_binding_json,
                endpoint_binding_digest_hex, capability_generation,
                driver_descriptor_digest_hex, storage_pool_binding_digest_hex,
                driver_profile_digest_hex
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )
        .bind(&[
            JsValue::from_str(write.observation_id),
            JsValue::from_str(&input.backup_destination_id),
            JsValue::from_str(&input.destination_generation),
            JsValue::from_str(&endpoint_json),
            JsValue::from_str(required_text(
                input.transfer_endpoint_digest_hex.as_deref(),
                "transfer endpoint digest",
            )?),
            JsValue::from_str(required_text(
                input.capability_generation.as_deref(),
                "capability generation",
            )?),
            JsValue::from_str(required_text(
                input.driver_descriptor_digest_hex.as_deref(),
                "driver descriptor digest",
            )?),
            JsValue::from_str(required_text(
                input.storage_pool_binding_digest_hex.as_deref(),
                "storage pool binding digest",
            )?),
            JsValue::from_str(required_text(
                input.driver_profile_digest_hex.as_deref(),
                "driver profile digest",
            )?),
        ])
}

fn credential_from_report<'a>(
    observation_id: &'a str,
    input: &'a DestinationObservationReport,
    executor_id: &'a str,
    executor_generation: u64,
) -> CredentialEvidence<'a> {
    CredentialEvidence {
        observation_id,
        destination_id: &input.backup_destination_id,
        destination_generation: &input.destination_generation,
        authorization_state: &input.authorization_state,
        access_token_refreshed_at_ms: input.access_token_refreshed_at_ms,
        refresh_expires_at_ms: input.refresh_expires_at_ms,
        last_probe_at_ms: input.last_probe_at_ms,
        last_failure_class: input.last_failure_class.as_deref(),
        credential_revision_digest_hex: &input.credential_revision_digest_hex,
        executor_id,
        executor_generation,
        observed_at_ms: input.observed_at_ms,
    }
}

fn credential_from_observation<'a>(
    observation_id: &'a str,
    input: &'a ObservationRow,
) -> CredentialEvidence<'a> {
    CredentialEvidence {
        observation_id,
        destination_id: &input.backup_destination_id,
        destination_generation: &input.destination_generation,
        authorization_state: &input.authorization_state,
        access_token_refreshed_at_ms: input.access_token_refreshed_at_ms,
        refresh_expires_at_ms: input.refresh_expires_at_ms,
        last_probe_at_ms: input.last_probe_at_ms,
        last_failure_class: input.last_failure_class.as_deref(),
        credential_revision_digest_hex: &input.credential_revision_digest_hex,
        executor_id: &input.observer_executor_id,
        executor_generation: input.observer_executor_generation,
        observed_at_ms: input.observed_at_ms,
    }
}

async fn persist_activation(
    database: &D1Database,
    write: &DestinationActivationWrite<'_>,
) -> Result<()> {
    let mut statements = Vec::with_capacity(7);
    if let Some(prior) = write.response.superseded_destination_generation.as_deref() {
        statements.push(supersede_statement(database, write, prior)?);
    }
    let credential =
        credential_from_observation(write.credential_observation_id, write.observation);
    statements.extend([
        destination_statement(database, write)?,
        destination_contract_statement(database, write)?,
        destination_transfer_statement(database, write)?,
        credential_observation_statement(database, &credential)?,
        destination_audit_statement(database, write)?,
        destination_activation_statement(database, write)?,
    ]);
    database.batch(statements).await?;
    Ok(())
}

fn destination_transfer_statement(
    database: &D1Database,
    write: &DestinationActivationWrite<'_>,
) -> Result<worker::d1::D1PreparedStatement> {
    let observation = write.observation;
    database
        .prepare(
            "INSERT INTO backup_destination_transfer_bindings (
                backup_destination_id, destination_generation,
                backup_destination_observation_id, endpoint_binding_json,
                endpoint_binding_digest_hex, capability_generation,
                driver_descriptor_digest_hex, storage_pool_binding_digest_hex,
                driver_profile_digest_hex, failure_domain, bound_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        )
        .bind(&[
            JsValue::from_str(&observation.backup_destination_id),
            JsValue::from_str(&observation.destination_generation),
            JsValue::from_str(&observation.backup_destination_observation_id),
            JsValue::from_str(required_text(
                observation.endpoint_binding_json.as_deref(),
                "endpoint binding JSON",
            )?),
            JsValue::from_str(required_text(
                observation.endpoint_binding_digest_hex.as_deref(),
                "endpoint binding digest",
            )?),
            JsValue::from_str(required_text(
                observation.capability_generation.as_deref(),
                "capability generation",
            )?),
            JsValue::from_str(required_text(
                observation.driver_descriptor_digest_hex.as_deref(),
                "driver descriptor digest",
            )?),
            JsValue::from_str(required_text(
                observation.storage_pool_binding_digest_hex.as_deref(),
                "storage pool binding digest",
            )?),
            JsValue::from_str(required_text(
                observation.driver_profile_digest_hex.as_deref(),
                "driver profile digest",
            )?),
            JsValue::from_str(&write.parsed.input.failure_domain),
            value_u64(write.now_ms)?,
        ])
}

fn supersede_statement(
    database: &D1Database,
    write: &DestinationActivationWrite<'_>,
    prior: &str,
) -> Result<worker::d1::D1PreparedStatement> {
    database
        .prepare(
            "UPDATE backup_destinations SET status = 'superseded', updated_at_ms = ?1
              WHERE backup_destination_id = ?2 AND destination_generation = ?3
                AND status = 'active'",
        )
        .bind(&[
            value_u64(write.now_ms)?,
            JsValue::from_str(&write.observation.backup_destination_id),
            JsValue::from_str(prior),
        ])
}

fn destination_statement(
    database: &D1Database,
    write: &DestinationActivationWrite<'_>,
) -> Result<worker::d1::D1PreparedStatement> {
    let observation = write.observation;
    database
        .prepare(
            "INSERT INTO backup_destinations (
                backup_destination_id, destination_generation, adapter_kind,
                failure_domain, account_identity_digest_hex, drive_id,
                root_folder_id, root_identity_digest_hex, capability_digest_hex,
                status, created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'active', ?10, ?10)",
        )
        .bind(&[
            JsValue::from_str(&observation.backup_destination_id),
            JsValue::from_str(&observation.destination_generation),
            JsValue::from_str(&observation.adapter_kind),
            JsValue::from_str(&write.parsed.input.failure_domain),
            JsValue::from_str(&observation.account_identity_digest_hex),
            JsValue::from_str(&observation.drive_id),
            JsValue::from_str(&observation.root_folder_id),
            JsValue::from_str(&observation.root_identity_digest_hex),
            JsValue::from_str(&observation.capability_digest_hex),
            value_u64(write.now_ms)?,
        ])
}

fn destination_contract_statement(
    database: &D1Database,
    write: &DestinationActivationWrite<'_>,
) -> Result<worker::d1::D1PreparedStatement> {
    let observation = write.observation;
    database
        .prepare(
            "INSERT INTO backup_destination_contract_bindings (
                backup_destination_id, destination_generation, adapter_kind,
                adapter_version, capability_digest_hex, bound_by_executor_id,
                bound_by_executor_generation, bound_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )
        .bind(&[
            JsValue::from_str(&observation.backup_destination_id),
            JsValue::from_str(&observation.destination_generation),
            JsValue::from_str(&observation.adapter_kind),
            JsValue::from_str(&observation.adapter_version),
            JsValue::from_str(&observation.capability_digest_hex),
            JsValue::from_str(&observation.observer_executor_id),
            value_u64(observation.observer_executor_generation)?,
            value_u64(write.now_ms)?,
        ])
}

fn destination_audit_statement(
    database: &D1Database,
    write: &DestinationActivationWrite<'_>,
) -> Result<worker::d1::D1PreparedStatement> {
    database
        .prepare(
            "INSERT INTO backup_audit_events (
                backup_audit_event_id, event_kind, scope_kind, scope_id,
                detail_json, actor, event_digest_hex, created_at_ms
             ) VALUES (?1, 'destination_generation_activated',
                       'backup_destination', ?2, ?3, 'operator', ?4, ?5)",
        )
        .bind(&[
            JsValue::from_str(&format!("bae_{}", &write.parsed.request_digest[..40])),
            JsValue::from_str(&write.observation.backup_destination_id),
            JsValue::from_str(write.audit_detail),
            JsValue::from_str(&write.parsed.request_digest),
            value_u64(write.now_ms)?,
        ])
}

fn destination_activation_statement(
    database: &D1Database,
    write: &DestinationActivationWrite<'_>,
) -> Result<worker::d1::D1PreparedStatement> {
    database
        .prepare(
            "INSERT INTO backup_destination_activations (
                idempotency_key, request_sha256_hex,
                backup_destination_observation_id, backup_destination_id,
                destination_generation, response_json, activated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )
        .bind(&[
            JsValue::from_str(&write.parsed.key),
            JsValue::from_str(&write.parsed.request_digest),
            JsValue::from_str(&write.observation.backup_destination_observation_id),
            JsValue::from_str(&write.observation.backup_destination_id),
            JsValue::from_str(&write.observation.destination_generation),
            JsValue::from_str(write.response_json),
            value_u64(write.now_ms)?,
        ])
}

fn observation_response(
    input: &DestinationObservationReport,
    observation_id: &str,
    expires_at_ms: u64,
    active_credential_recorded: bool,
    status: u16,
) -> Result<Response> {
    Ok(Response::from_json(&DestinationObservationResponse {
        schema: OBSERVATION_RESPONSE_SCHEMA,
        backup_destination_observation_id: observation_id,
        backup_destination_id: &input.backup_destination_id,
        destination_generation: &input.destination_generation,
        authorization_state: &input.authorization_state,
        observed_at_ms: input.observed_at_ms,
        expires_at_ms,
        transfer_endpoint_digest_hex: input.transfer_endpoint_digest_hex.as_deref(),
        capability_generation: input.capability_generation.as_deref(),
        active_credential_recorded,
    })?
    .with_status(status)
    .with_headers(no_store_headers()?))
}

fn credential_observation_statement(
    database: &D1Database,
    evidence: &CredentialEvidence<'_>,
) -> Result<worker::d1::D1PreparedStatement> {
    database
        .prepare(
            "INSERT INTO backup_credential_observations (
                backup_credential_observation_id, backup_destination_id,
                destination_generation, authorization_state,
                access_token_refreshed_at_ms, refresh_expires_at_ms,
                last_probe_at_ms, last_failure_class,
                credential_revision_digest_hex, observed_at_ms,
                observer_executor_id, observer_executor_generation
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        )
        .bind(&[
            JsValue::from_str(evidence.observation_id),
            JsValue::from_str(evidence.destination_id),
            JsValue::from_str(evidence.destination_generation),
            JsValue::from_str(evidence.authorization_state),
            optional_u64(evidence.access_token_refreshed_at_ms)?,
            optional_u64(evidence.refresh_expires_at_ms)?,
            value_u64(evidence.last_probe_at_ms)?,
            optional_text(evidence.last_failure_class),
            JsValue::from_str(evidence.credential_revision_digest_hex),
            value_u64(evidence.observed_at_ms)?,
            JsValue::from_str(evidence.executor_id),
            value_u64(evidence.executor_generation)?,
        ])
}

async fn existing_observation(
    database: &D1Database,
    observation_id: &str,
) -> Result<Option<ExistingObservation>> {
    database
        .prepare(
            "SELECT request_sha256_hex FROM backup_destination_observations
              WHERE backup_destination_observation_id = ?1",
        )
        .bind(&[JsValue::from_str(observation_id)])?
        .first::<ExistingObservation>(None)
        .await
}

async fn credential_observation_exists(database: &D1Database, id: &str) -> Result<bool> {
    Ok(database
        .prepare(
            "SELECT backup_credential_observation_id
               FROM backup_credential_observations
              WHERE backup_credential_observation_id = ?1",
        )
        .bind(&[JsValue::from_str(id)])?
        .first::<CredentialObservationId>(None)
        .await?
        .is_some_and(|row| row.backup_credential_observation_id == id))
}

async fn exact_active_destination(
    database: &D1Database,
    input: &DestinationObservationReport,
) -> Result<bool> {
    Ok(database
        .prepare(
            "SELECT backup_destination_id FROM backup_destinations
              WHERE backup_destination_id = ?1 AND destination_generation = ?2
                AND adapter_kind = ?3 AND account_identity_digest_hex = ?4
                AND drive_id = ?5 AND root_folder_id = ?6
                AND root_identity_digest_hex = ?7
                AND capability_digest_hex = ?8 AND status = 'active'
                AND EXISTS (
                    SELECT 1
                      FROM backup_destination_contract_bindings contract
                     WHERE contract.backup_destination_id = ?1
                       AND contract.destination_generation = ?2
                       AND contract.adapter_kind = ?3
                       AND contract.adapter_version = ?9
                       AND contract.capability_digest_hex = ?8
                )
                AND ((?10 IS NULL AND NOT EXISTS (
                         SELECT 1
                           FROM backup_destination_transfer_bindings binding
                          WHERE binding.backup_destination_id = ?1
                            AND binding.destination_generation = ?2
                     )) OR (?10 IS NOT NULL AND EXISTS (
                         SELECT 1
                           FROM backup_destination_transfer_bindings binding
                          WHERE binding.backup_destination_id = ?1
                            AND binding.destination_generation = ?2
                            AND binding.endpoint_binding_digest_hex = ?10
                     )))",
        )
        .bind(&[
            JsValue::from_str(&input.backup_destination_id),
            JsValue::from_str(&input.destination_generation),
            JsValue::from_str(&input.adapter_kind),
            JsValue::from_str(&input.account_identity_digest_hex),
            JsValue::from_str(&input.drive_id),
            JsValue::from_str(&input.root_folder_id),
            JsValue::from_str(&input.root_identity_digest_hex),
            JsValue::from_str(&input.capability_digest_hex),
            JsValue::from_str(&input.adapter_version),
            optional_text(input.transfer_endpoint_digest_hex.as_deref()),
        ])?
        .first::<ExactActiveDestination>(None)
        .await?
        .is_some_and(|row| row.backup_destination_id == input.backup_destination_id))
}

async fn existing_activation(
    database: &D1Database,
    key: &str,
) -> Result<Option<ExistingActivation>> {
    database
        .prepare(
            "SELECT request_sha256_hex, response_json
               FROM backup_destination_activations WHERE idempotency_key = ?1",
        )
        .bind(&[JsValue::from_str(key)])?
        .first::<ExistingActivation>(None)
        .await
}

async fn observation(database: &D1Database, id: &str) -> Result<Option<ObservationRow>> {
    database
        .prepare(
            "SELECT observation.backup_destination_observation_id,
                    observation.backup_destination_id,
                    observation.destination_generation,
                    observation.adapter_kind, observation.adapter_version,
                    observation.account_identity_digest_hex,
                    observation.drive_id, observation.root_folder_id,
                    observation.root_identity_digest_hex,
                    observation.capability_digest_hex,
                    observation.authorization_state,
                    observation.access_token_refreshed_at_ms,
                    observation.refresh_expires_at_ms,
                    observation.last_probe_at_ms,
                    observation.last_failure_class,
                    observation.credential_revision_digest_hex,
                    observation.observer_executor_id,
                    observation.observer_executor_generation,
                    observation.observed_at_ms, observation.expires_at_ms,
                    transfer.endpoint_binding_json,
                    transfer.endpoint_binding_digest_hex,
                    transfer.capability_generation,
                    transfer.driver_descriptor_digest_hex,
                    transfer.storage_pool_binding_digest_hex,
                    transfer.driver_profile_digest_hex
               FROM backup_destination_observations observation
          LEFT JOIN backup_destination_observation_transfer_bindings transfer
                 ON transfer.backup_destination_observation_id =
                    observation.backup_destination_observation_id
              WHERE observation.backup_destination_observation_id = ?1",
        )
        .bind(&[JsValue::from_str(id)])?
        .first::<ObservationRow>(None)
        .await
}

async fn observation_activation_exists(database: &D1Database, id: &str) -> Result<bool> {
    Ok(database
        .prepare(
            "SELECT backup_destination_id FROM backup_destination_activations
              WHERE backup_destination_observation_id = ?1",
        )
        .bind(&[JsValue::from_str(id)])?
        .first::<ExistingGeneration>(None)
        .await?
        .is_some_and(|row| !row.backup_destination_id.is_empty()))
}

async fn generation_exists(
    database: &D1Database,
    destination_id: &str,
    generation: &str,
) -> Result<bool> {
    Ok(database
        .prepare(
            "SELECT backup_destination_id FROM backup_destinations
              WHERE backup_destination_id = ?1 AND destination_generation = ?2",
        )
        .bind(&[
            JsValue::from_str(destination_id),
            JsValue::from_str(generation),
        ])?
        .first::<ExistingGeneration>(None)
        .await?
        .is_some_and(|row| row.backup_destination_id == destination_id))
}

async fn active_generation(
    database: &D1Database,
    destination_id: &str,
) -> Result<Option<ActiveGeneration>> {
    database
        .prepare(
            "SELECT destination_generation FROM backup_destinations
              WHERE backup_destination_id = ?1 AND status = 'active' LIMIT 1",
        )
        .bind(&[JsValue::from_str(destination_id)])?
        .first::<ActiveGeneration>(None)
        .await
}

fn valid_observation(input: &DestinationObservationReport, now_ms: u64) -> bool {
    matches!(
        input.schema.as_str(),
        LEGACY_OBSERVATION_SCHEMA | OBSERVATION_SCHEMA
    ) && valid_transfer_binding(input)
        && valid_id(&input.backup_destination_id)
        && valid_id(&input.destination_generation)
        && valid_driver_identity(&input.adapter_kind)
        && valid_driver_identity(&input.adapter_version)
        && valid_sha256(&input.account_identity_digest_hex)
        && valid_resource_id(&input.drive_id)
        && valid_resource_id(&input.root_folder_id)
        && valid_sha256(&input.root_identity_digest_hex)
        && valid_sha256(&input.capability_digest_hex)
        && matches!(
            input.authorization_state.as_str(),
            "healthy"
                | "refresh_due"
                | "reauthorization_required"
                | "account_changed"
                | "probe_failed"
        )
        && input.observed_at_ms <= now_ms.saturating_add(MAX_CLOCK_SKEW_MS)
        && input.observed_at_ms.saturating_add(MAX_CLOCK_SKEW_MS) >= now_ms
        && input.last_probe_at_ms <= input.observed_at_ms.saturating_add(MAX_CLOCK_SKEW_MS)
        && input.last_probe_at_ms.saturating_add(MAX_CLOCK_SKEW_MS) >= input.observed_at_ms
        && input
            .access_token_refreshed_at_ms
            .is_none_or(|value| value > 0 && value <= input.observed_at_ms)
        && input
            .refresh_expires_at_ms
            .is_none_or(|value| value > input.observed_at_ms)
        && valid_failure_shape(input)
        && valid_sha256(&input.credential_revision_digest_hex)
}

fn valid_transfer_binding(input: &DestinationObservationReport) -> bool {
    let fields_absent = input.transfer_endpoint.is_none()
        && input.transfer_endpoint_digest_hex.is_none()
        && input.capability_generation.is_none()
        && input.driver_descriptor_digest_hex.is_none()
        && input.storage_pool_binding_digest_hex.is_none()
        && input.driver_profile_digest_hex.is_none();
    if input.schema == LEGACY_OBSERVATION_SCHEMA {
        return fields_absent;
    }
    let (
        Some(endpoint),
        Some(endpoint_digest),
        Some(capability_generation),
        Some(driver_digest),
        Some(pool_digest),
        Some(profile_digest),
    ) = (
        input.transfer_endpoint.as_ref(),
        input.transfer_endpoint_digest_hex.as_ref(),
        input.capability_generation.as_ref(),
        input.driver_descriptor_digest_hex.as_ref(),
        input.storage_pool_binding_digest_hex.as_ref(),
        input.driver_profile_digest_hex.as_ref(),
    )
    else {
        return false;
    };
    endpoint.validate().is_ok()
        && endpoint
            .digest()
            .is_ok_and(|digest| digest == *endpoint_digest)
        && endpoint.endpoint_id == input.backup_destination_id
        && endpoint.endpoint_generation == input.destination_generation
        && endpoint.driver.driver_kind == input.adapter_kind
        && endpoint.driver.driver_version == input.adapter_version
        && endpoint.driver.capability_generation == *capability_generation
        && endpoint.driver_descriptor_sha256 == *driver_digest
        && endpoint.pool_binding_sha256 == *pool_digest
        && endpoint.driver_profile_sha256 == *profile_digest
        && valid_sha256(profile_digest)
}

fn valid_failure_shape(input: &DestinationObservationReport) -> bool {
    if input.authorization_state == "healthy" {
        return input.last_failure_class.is_none();
    }
    input.last_failure_class.as_deref().is_some_and(|value| {
        (2..=128).contains(&value.len()) && !value.bytes().any(|byte| byte.is_ascii_control())
    })
}

fn valid_activation(input: &DestinationActivationRequest) -> bool {
    input.schema == ACTIVATION_SCHEMA
        && input
            .backup_destination_observation_id
            .strip_prefix("bdo_")
            .is_some_and(|digest| valid_lower_hex(digest, 40))
        && valid_text(&input.failure_domain, 2, 128)
        && valid_sha256(&input.transfer_endpoint_digest_hex)
        && input
            .supersede_destination_generation
            .as_deref()
            .is_none_or(valid_id)
        && valid_text(&input.audit_reason, 8, 512)
}

fn valid_id(value: &str) -> bool {
    (2..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn valid_resource_id(value: &str) -> bool {
    valid_text(value, 1, 512)
}

fn valid_driver_identity(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b'-' | b'/' => index > 0,
            _ => false,
        })
        && !value.contains("..")
        && !value.contains("//")
}

fn valid_text(value: &str, minimum: usize, maximum: usize) -> bool {
    (minimum..=maximum).contains(&value.len()) && !value.bytes().any(|byte| byte.is_ascii_control())
}

fn valid_sha256(value: &str) -> bool {
    valid_lower_hex(value, 64)
}

fn valid_lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn valid_idempotency_key(value: &str) -> bool {
    (16..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => true,
            b'.' | b'_' | b':' | b'-' => index > 0,
            _ => false,
        })
}

fn optional_text(value: Option<&str>) -> JsValue {
    value.map_or(JsValue::NULL, JsValue::from_str)
}

fn required_text<'a>(value: Option<&'a str>, description: &str) -> Result<&'a str> {
    value.ok_or_else(|| worker::Error::RustError(format!("missing {description}")))
}

fn optional_u64(value: Option<u64>) -> Result<JsValue> {
    value.map_or(Ok(JsValue::NULL), value_u64)
}

fn value_u64(value: u64) -> Result<JsValue> {
    if value > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(
            "integer exceeds the D1 safe-integer range".to_owned(),
        ));
    }
    let number = value
        .to_string()
        .parse::<f64>()
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(JsValue::from_f64(number))
}

fn sha256_hex(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation(now_ms: u64) -> DestinationObservationReport {
        DestinationObservationReport {
            schema: LEGACY_OBSERVATION_SCHEMA.to_owned(),
            backup_destination_id: "aliyun-primary".to_owned(),
            destination_generation: "aliyun-primary-20260810".to_owned(),
            adapter_kind: "aliyun-drive-open".to_owned(),
            adapter_version: "aliyun-open/v1".to_owned(),
            account_identity_digest_hex: "1".repeat(64),
            drive_id: "backup-drive".to_owned(),
            root_folder_id: "root-folder".to_owned(),
            root_identity_digest_hex: "2".repeat(64),
            capability_digest_hex: "3".repeat(64),
            transfer_endpoint: None,
            transfer_endpoint_digest_hex: None,
            capability_generation: None,
            driver_descriptor_digest_hex: None,
            storage_pool_binding_digest_hex: None,
            driver_profile_digest_hex: None,
            authorization_state: "healthy".to_owned(),
            access_token_refreshed_at_ms: Some(now_ms - 1_000),
            refresh_expires_at_ms: Some(now_ms + 86_400_000),
            last_probe_at_ms: now_ms,
            last_failure_class: None,
            credential_revision_digest_hex: "4".repeat(64),
            observed_at_ms: now_ms,
        }
    }

    #[test]
    fn destination_observation_is_live_and_metadata_only() {
        let now_ms = 1_800_000_000_000;
        assert!(valid_observation(&observation(now_ms), now_ms));

        let mut invalid = observation(now_ms);
        invalid.observed_at_ms = now_ms - MAX_CLOCK_SKEW_MS - 1;
        assert!(!valid_observation(&invalid, now_ms));

        let mut invalid = observation(now_ms);
        invalid.authorization_state = "probe_failed".to_owned();
        assert!(!valid_observation(&invalid, now_ms));
        invalid.last_failure_class = Some("provider_unavailable".to_owned());
        assert!(valid_observation(&invalid, now_ms));
    }

    #[test]
    fn destination_observation_accepts_any_safe_compiled_driver_identity() {
        let now_ms = 1_800_000_000_000;
        let mut tianyi = observation(now_ms);
        tianyi.adapter_kind = "tianyi-cloud".to_owned();
        tianyi.adapter_version = "tianyi-open/v1".to_owned();
        assert!(valid_observation(&tianyi, now_ms));

        for invalid in ["Tianyi", "/tianyi", "tianyi//v1", "tianyi../v1"] {
            tianyi.adapter_version = invalid.to_owned();
            assert!(!valid_observation(&tianyi, now_ms));
        }
    }

    #[test]
    fn generic_observation_closes_endpoint_driver_pool_and_profile_digests() {
        let now_ms = 1_800_000_000_000;
        let endpoints: Vec<TransferEndpointBinding> = serde_json::from_slice(include_bytes!(
            "../../../contracts/transfer/backup-endpoints-v1.json"
        ))
        .expect("decode endpoint fixtures");
        let endpoint = endpoints[1].clone();
        let mut report = observation(now_ms);
        report.schema = OBSERVATION_SCHEMA.to_owned();
        report.destination_generation = endpoint.endpoint_generation.clone();
        report.transfer_endpoint_digest_hex = Some(endpoint.digest().expect("endpoint digest"));
        report.capability_generation = Some(endpoint.driver.capability_generation.clone());
        report.driver_descriptor_digest_hex = Some(endpoint.driver_descriptor_sha256.clone());
        report.storage_pool_binding_digest_hex = Some(endpoint.pool_binding_sha256.clone());
        report.driver_profile_digest_hex = Some(endpoint.driver_profile_sha256.clone());
        report.transfer_endpoint = Some(endpoint);
        assert!(valid_observation(&report, now_ms));

        report.driver_profile_digest_hex = Some("f".repeat(64));
        assert!(!valid_observation(&report, now_ms));
    }

    #[test]
    fn activation_requires_observation_identity_and_supersede_is_optional_cas() {
        let request = DestinationActivationRequest {
            schema: ACTIVATION_SCHEMA.to_owned(),
            backup_destination_observation_id: format!("bdo_{}", "a".repeat(40)),
            failure_domain: "aliyun-account-primary".to_owned(),
            transfer_endpoint_digest_hex: "b".repeat(64),
            supersede_destination_generation: None,
            audit_reason: "Activate the live-probed Aliyun destination".to_owned(),
        };
        assert!(valid_activation(&request));
    }
}
