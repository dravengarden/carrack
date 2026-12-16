//! D1 persistence for immutable automation presets.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Date, Headers, Request, Response, Result};

use crate::http::{error_response, no_store_headers};
use crate::{ActivatePresetRequest, AutomationPresetDocument, PublishPresetRequest};

const MAX_REQUEST_BYTES: usize = 64 * 1024;
const IDEMPOTENCY_TTL_MS: u64 = 604_800_000;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Deserialize)]
struct IdempotencyRow {
    request_sha256_hex: String,
    response_status: u16,
    response_json: String,
}

#[derive(Deserialize, Serialize)]
struct PresetRow {
    preset_id: String,
    revision: u64,
    preset_schema: u32,
    document_json: String,
    document_sha256_hex: String,
    created_by: String,
    audit_reason: String,
    created_at_ms: u64,
}

#[derive(Deserialize, Serialize)]
struct ActivePresetRow {
    preset_id: String,
    revision: u64,
    activation_sequence: u64,
    activated_by: String,
    audit_reason: String,
    activated_at_ms: u64,
}

#[derive(Deserialize, Serialize)]
struct CursorRow {
    preset_id: String,
    preset_revision: u64,
    schedule_id: String,
    program_kind: String,
    interval_seconds: u32,
    last_due_at_ms: Option<u64>,
    last_started_at_ms: Option<u64>,
    next_due_at_ms: u64,
    revision: u64,
    updated_at_ms: u64,
}

#[derive(Deserialize, Serialize)]
struct AutomationRunRow {
    run_id: String,
    preset_id: String,
    preset_revision: u64,
    schedule_id: String,
    program_kind: String,
    trigger_kind: String,
    cursor_due_at_ms: u64,
    state: String,
    started_at_ms: Option<u64>,
    completed_at_ms: Option<u64>,
    blocker: Option<String>,
    created_at_ms: u64,
}

#[derive(Deserialize)]
struct ActiveIdentityRow {
    preset_id: String,
    revision: u64,
    activation_sequence: u64,
}

#[derive(Deserialize)]
struct PresetDocumentRow {
    document_json: String,
}

fn sha256_hex(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
}

fn value_string(value: &str) -> JsValue {
    JsValue::from_str(value)
}

fn value_u64(value: u64) -> Result<JsValue> {
    if value > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(format!(
            "integer {value} exceeds the D1 JavaScript safe-integer range"
        )));
    }
    let number = value
        .to_string()
        .parse::<f64>()
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(JsValue::from_f64(number))
}

fn json_response(value: &Value, status: u16) -> Result<Response> {
    Ok(Response::from_json(value)?
        .with_status(status)
        .with_headers(no_store_headers()?))
}

/// List a bounded projection of recent automation runs.
///
/// # Errors
///
/// Returns a Workers runtime error for malformed URLs, serialization, or D1
/// failures.
pub async fn list_runs(request: &Request, database: &D1Database) -> Result<Response> {
    let url = request.url()?;
    let mut limit = 50_u64;
    let mut seen_limit = false;
    for (name, value) in url.query_pairs() {
        if name != "limit" || seen_limit {
            return error_response(
                "invalid_automation_run_query",
                "Automation run query is invalid",
                400,
            );
        }
        let Ok(parsed) = value.parse::<u64>() else {
            return error_response(
                "invalid_automation_run_query",
                "Automation run query is invalid",
                400,
            );
        };
        if !(1..=100).contains(&parsed) {
            return error_response(
                "invalid_automation_run_query",
                "Automation run query is invalid",
                400,
            );
        }
        limit = parsed;
        seen_limit = true;
    }
    let runs = database
        .prepare(
            "SELECT run_id, preset_id, preset_revision, schedule_id,
                    program_kind, trigger_kind, cursor_due_at_ms, state,
                    started_at_ms, completed_at_ms, blocker, created_at_ms
               FROM automation_runs
              ORDER BY created_at_ms DESC, run_id DESC
              LIMIT ?1",
        )
        .bind(&[value_u64(limit)?])?
        .all()
        .await?
        .results::<AutomationRunRow>()?;
    json_response(
        &json!({
            "automation_runs": runs,
            "page_limit": limit
        }),
        200,
    )
}

fn replay_response(row: &IdempotencyRow, request_hash: &str) -> Result<Option<Response>> {
    if row.request_sha256_hex != request_hash {
        return Ok(Some(error_response(
            "idempotency_conflict",
            "Idempotency-Key identifies another request",
            409,
        )?));
    }
    let headers = no_store_headers()?;
    Ok(Some(
        Response::ok(row.response_json.clone())?
            .with_status(row.response_status)
            .with_headers(with_json_content_type(headers)?),
    ))
}

fn with_json_content_type(headers: Headers) -> Result<Headers> {
    headers.set("content-type", "application/json")?;
    Ok(headers)
}

struct PublishAdmission {
    body: String,
    idempotency_key: String,
    input: PublishPresetRequest,
}

async fn admit_publish(request: &mut Request) -> Result<Result<PublishAdmission, Response>> {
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
    let Some(idempotency_key) = request.headers().get("idempotency-key")? else {
        return Ok(Err(error_response(
            "invalid_idempotency_key",
            "A 16-128 character Idempotency-Key is required",
            400,
        )?));
    };
    if !valid_idempotency_key(&idempotency_key) {
        return Ok(Err(error_response(
            "invalid_idempotency_key",
            "A 16-128 character Idempotency-Key is required",
            400,
        )?));
    }
    let body = request.text().await?;
    if body.len() > MAX_REQUEST_BYTES {
        return Ok(Err(error_response(
            "request_too_large",
            "Request is limited to 64 KiB",
            413,
        )?));
    }
    let input = match serde_json::from_str::<PublishPresetRequest>(&body) {
        Ok(input) if input.validate().is_ok() => input,
        _ => {
            return Ok(Err(error_response(
                "invalid_automation_preset",
                "Automation preset is invalid",
                400,
            )?));
        }
    };
    Ok(Ok(PublishAdmission {
        body,
        idempotency_key,
        input,
    }))
}

async fn find_idempotency(
    database: &D1Database,
    scope: &str,
    idempotency_key: &str,
) -> Result<Option<IdempotencyRow>> {
    database
        .prepare(
            "SELECT request_sha256_hex, response_status, response_json
               FROM idempotency_records WHERE scope = ?1 AND idempotency_key = ?2",
        )
        .bind(&[value_string(scope), value_string(idempotency_key)])?
        .first::<IdempotencyRow>(None)
        .await
}

async fn read_json_body<T: serde::de::DeserializeOwned>(
    request: &mut Request,
    invalid_code: &str,
    invalid_message: &str,
) -> Result<Result<(String, String, T), Response>> {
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
    let Some(idempotency_key) = request.headers().get("idempotency-key")? else {
        return Ok(Err(error_response(
            "invalid_idempotency_key",
            "A 16-128 character Idempotency-Key is required",
            400,
        )?));
    };
    if !valid_idempotency_key(&idempotency_key) {
        return Ok(Err(error_response(
            "invalid_idempotency_key",
            "A 16-128 character Idempotency-Key is required",
            400,
        )?));
    }
    let body = request.text().await?;
    if body.len() > MAX_REQUEST_BYTES {
        return Ok(Err(error_response(
            "request_too_large",
            "Request is limited to 64 KiB",
            413,
        )?));
    }
    let Ok(value) = serde_json::from_str::<Value>(&body) else {
        return Ok(Err(error_response(
            "invalid_json",
            "Request body must be valid JSON",
            400,
        )?));
    };
    let Ok(input) = serde_json::from_value::<T>(value) else {
        return Ok(Err(error_response(invalid_code, invalid_message, 400)?));
    };
    Ok(Ok((body, idempotency_key, input)))
}

struct PublishRecord<'a> {
    preset_id: &'a str,
    revision: u64,
    document_json: &'a str,
    document_digest: &'a str,
    audit_reason: &'a str,
    idempotency_key: &'a str,
    scope: &'a str,
    request_hash: &'a str,
    response_json: &'a str,
    now_ms: u64,
}

async fn persist_publish(database: &D1Database, record: &PublishRecord<'_>) -> Result<()> {
    let audit_id = format!(
        "audit_{}",
        &sha256_hex(format!("{}:{}", record.scope, record.idempotency_key))[..40]
    );
    let audit_detail = serde_json::to_string(&json!({
        "preset_id": record.preset_id,
        "revision": record.revision,
        "document_sha256_hex": record.document_digest,
        "audit_reason": record.audit_reason
    }))?;
    let expires_at_ms = record
        .now_ms
        .checked_add(IDEMPOTENCY_TTL_MS)
        .ok_or_else(|| worker::Error::RustError("idempotency expiry overflow".to_owned()))?;
    let statements = vec![
        database
            .prepare(
                "INSERT INTO automation_presets
                 (preset_id, revision, preset_schema, document_json,
                  document_sha256_hex, created_by, audit_reason,
                  idempotency_key, created_at_ms)
                 SELECT ?1, ?2, 1, ?3, ?4, 'control-api-token', ?5, ?6, ?7
                  WHERE ?2 = 1 + COALESCE((
                    SELECT MAX(revision) FROM automation_presets WHERE preset_id = ?1
                  ), 0)",
            )
            .bind(&[
                value_string(record.preset_id),
                value_u64(record.revision)?,
                value_string(record.document_json),
                value_string(record.document_digest),
                value_string(record.audit_reason),
                value_string(record.idempotency_key),
                value_u64(record.now_ms)?,
            ])?,
        database
            .prepare(
                "INSERT INTO idempotency_records
                 (scope, idempotency_key, request_sha256_hex, response_status,
                  response_json, created_at_ms, expires_at_ms)
                 SELECT ?1, ?2, ?3, 201, ?4, ?5, ?6
                  WHERE EXISTS (
                    SELECT 1 FROM automation_presets
                     WHERE preset_id = ?7 AND revision = ?8 AND idempotency_key = ?2
                  )",
            )
            .bind(&[
                value_string(record.scope),
                value_string(record.idempotency_key),
                value_string(record.request_hash),
                value_string(record.response_json),
                value_u64(record.now_ms)?,
                value_u64(expires_at_ms)?,
                value_string(record.preset_id),
                value_u64(record.revision)?,
            ])?,
        database
            .prepare(
                "INSERT INTO audit_events
                 (audit_event_id, actor, action, resource_kind, resource_id,
                  detail_json, created_at_ms)
                 SELECT ?1, 'control-api-token', 'publish_automation_preset',
                        'automation_preset', ?2, ?3, ?4
                  WHERE EXISTS (
                    SELECT 1 FROM idempotency_records
                     WHERE scope = ?5 AND idempotency_key = ?6
                  )",
            )
            .bind(&[
                value_string(&audit_id),
                value_string(&format!("{}:{}", record.preset_id, record.revision)),
                value_string(&audit_detail),
                value_u64(record.now_ms)?,
                value_string(record.scope),
                value_string(record.idempotency_key),
            ])?,
    ];
    drop(database.batch(statements).await);
    Ok(())
}

/// Publish one contiguous immutable preset revision.
///
/// # Errors
///
/// Returns a Workers runtime error for binding, serialization, or D1 failures.
pub async fn publish(
    request: &mut Request,
    database: &D1Database,
    preset_id: &str,
) -> Result<Response> {
    let admission = match admit_publish(request).await? {
        Ok(admission) => admission,
        Err(response) => return Ok(response),
    };
    let PublishAdmission {
        body,
        idempotency_key,
        input,
    } = admission;
    let scope = format!("automation-preset:publish:{preset_id}");
    let request_hash = sha256_hex(&body);
    let replay = find_idempotency(database, &scope, &idempotency_key).await?;
    if let Some(row) = replay
        && let Some(response) = replay_response(&row, &request_hash)?
    {
        return Ok(response);
    }

    let revision = input.expected_revision.checked_add(1).ok_or_else(|| {
        worker::Error::RustError("automation preset revision overflow".to_owned())
    })?;
    let document_json = serde_json::to_string(&input.document)?;
    let document_digest = sha256_hex(&document_json);
    let now_ms = Date::now().as_millis();
    let response_value = json!({
        "automation_preset": {
            "preset_id": preset_id,
            "revision": revision,
            "preset_schema": input.preset_schema,
            "document_sha256_hex": document_digest,
            "created_by": "control-api-token",
            "audit_reason": input.audit_reason,
            "created_at_ms": now_ms
        }
    });
    let response_json = serde_json::to_string(&response_value)?;
    persist_publish(
        database,
        &PublishRecord {
            preset_id,
            revision,
            document_json: &document_json,
            document_digest: &document_digest,
            audit_reason: &input.audit_reason,
            idempotency_key: &idempotency_key,
            scope: &scope,
            request_hash: &request_hash,
            response_json: &response_json,
            now_ms,
        },
    )
    .await?;
    let accepted = database
        .prepare(
            "SELECT request_sha256_hex, response_status, response_json
               FROM idempotency_records
              WHERE scope = ?1 AND idempotency_key = ?2 AND request_sha256_hex = ?3",
        )
        .bind(&[
            value_string(&scope),
            value_string(&idempotency_key),
            value_string(&request_hash),
        ])?
        .first::<IdempotencyRow>(None)
        .await?;
    match accepted {
        Some(row) => replay_response(&row, &request_hash)?.ok_or_else(|| {
            worker::Error::RustError("accepted idempotency response missing".to_owned())
        }),
        None => error_response(
            "automation_preset_revision_conflict",
            "Preset revision changed",
            409,
        ),
    }
}

struct ActivationRecord<'a> {
    preset_id: &'a str,
    revision: u64,
    sequence: u64,
    predecessor: Option<&'a ActiveIdentityRow>,
    predecessor_document: Option<&'a AutomationPresetDocument>,
    document: &'a AutomationPresetDocument,
    audit_reason: &'a str,
    idempotency_key: &'a str,
    scope: &'a str,
    request_hash: &'a str,
    response_json: &'a str,
    now_ms: u64,
}

fn active_preset_statement(
    database: &D1Database,
    record: &ActivationRecord<'_>,
) -> Result<worker::d1::D1PreparedStatement> {
    let common = [
        value_string(record.preset_id),
        value_u64(record.revision)?,
        value_u64(record.sequence)?,
        value_string(record.idempotency_key),
        value_string(record.audit_reason),
        value_u64(record.now_ms)?,
    ];
    match record.predecessor {
        None => database
            .prepare(
                "INSERT INTO automation_active_preset
                 (singleton_id, preset_id, revision, activation_sequence,
                  last_idempotency_key, activated_by, audit_reason, activated_at_ms)
                 SELECT 'active', ?1, ?2, ?3, ?4, 'control-api-token', ?5, ?6
                  WHERE NOT EXISTS (
                    SELECT 1 FROM automation_active_preset WHERE singleton_id = 'active'
                  )",
            )
            .bind(&common),
        Some(predecessor) => {
            let mut values = common.to_vec();
            values.extend([
                value_string(&predecessor.preset_id),
                value_u64(predecessor.revision)?,
                value_u64(predecessor.activation_sequence)?,
            ]);
            database
                .prepare(
                    "UPDATE automation_active_preset
                        SET preset_id = ?1, revision = ?2, activation_sequence = ?3,
                            last_idempotency_key = ?4, activated_by = 'control-api-token',
                            audit_reason = ?5, activated_at_ms = ?6
                      WHERE singleton_id = 'active' AND preset_id = ?7
                        AND revision = ?8 AND activation_sequence = ?9",
                )
                .bind(&values)
        }
    }
}

fn activation_cursor_statements(
    database: &D1Database,
    record: &ActivationRecord<'_>,
) -> Result<Vec<worker::d1::D1PreparedStatement>> {
    record
        .document
        .schedules
        .iter()
        .filter(|schedule| schedule.enabled)
        .map(|schedule| {
            let predecessor_schedule = record.predecessor_document.and_then(|document| {
                document
                    .schedules
                    .iter()
                    .find(|candidate| *candidate == schedule && candidate.enabled)
            });
            if let (Some(predecessor), Some(_)) = (record.predecessor, predecessor_schedule) {
                return database
                    .prepare(
                        "INSERT INTO schedule_cursors
                         (preset_id, preset_revision, schedule_id, program_kind,
                          interval_seconds, last_due_at_ms, last_started_at_ms,
                          next_due_at_ms, revision, updated_at_ms)
                         SELECT ?1, ?2, ?3, ?4, ?5, old.last_due_at_ms,
                                old.last_started_at_ms, old.next_due_at_ms, 1, ?6
                           FROM schedule_cursors old
                          WHERE old.preset_id = ?7 AND old.preset_revision = ?8
                            AND old.schedule_id = ?3 AND old.program_kind = ?4
                            AND old.interval_seconds = ?5
                         ON CONFLICT(preset_id, preset_revision, schedule_id) DO NOTHING",
                    )
                    .bind(&[
                        value_string(record.preset_id),
                        value_u64(record.revision)?,
                        value_string(&schedule.schedule_id),
                        value_string(schedule.program_kind.as_str()),
                        value_u64(u64::from(schedule.interval_seconds))?,
                        value_u64(record.now_ms)?,
                        value_string(&predecessor.preset_id),
                        value_u64(predecessor.revision)?,
                    ]);
            }
            database
                .prepare(
                    "INSERT INTO schedule_cursors
                     (preset_id, preset_revision, schedule_id, program_kind,
                      interval_seconds, last_due_at_ms, last_started_at_ms,
                      next_due_at_ms, revision, updated_at_ms)
                     SELECT ?1, ?2, ?3, ?4, ?5, NULL, NULL, ?6, 1, ?6
                      WHERE EXISTS (
                        SELECT 1 FROM automation_active_preset
                         WHERE singleton_id = 'active' AND preset_id = ?1
                           AND revision = ?2 AND activation_sequence = ?7
                      )
                     ON CONFLICT(preset_id, preset_revision, schedule_id) DO NOTHING",
                )
                .bind(&[
                    value_string(record.preset_id),
                    value_u64(record.revision)?,
                    value_string(&schedule.schedule_id),
                    value_string(schedule.program_kind.as_str()),
                    value_u64(u64::from(schedule.interval_seconds))?,
                    value_u64(record.now_ms)?,
                    value_u64(record.sequence)?,
                ])
        })
        .collect()
}

fn activation_audit_detail(record: &ActivationRecord<'_>) -> Result<String> {
    let predecessor = record.predecessor.map(|row| {
        json!({
            "preset_id": row.preset_id,
            "revision": row.revision
        })
    });
    Ok(serde_json::to_string(&json!({
        "preset_id": record.preset_id,
        "revision": record.revision,
        "predecessor": predecessor,
        "activation_sequence": record.sequence,
        "audit_reason": record.audit_reason
    }))?)
}

async fn persist_activation(database: &D1Database, record: &ActivationRecord<'_>) -> Result<()> {
    let predecessor_id = record
        .predecessor
        .map_or(JsValue::NULL, |row| value_string(&row.preset_id));
    let predecessor_revision = match record.predecessor {
        Some(row) => value_u64(row.revision)?,
        None => JsValue::NULL,
    };
    let expires_at_ms = record
        .now_ms
        .checked_add(IDEMPOTENCY_TTL_MS)
        .ok_or_else(|| worker::Error::RustError("idempotency expiry overflow".to_owned()))?;
    let audit_id = format!(
        "audit_{}",
        &sha256_hex(format!("{}:{}", record.scope, record.idempotency_key))[..40]
    );
    let audit_detail = activation_audit_detail(record)?;
    let mut statements = vec![
        active_preset_statement(database, record)?,
        database
            .prepare(
                "INSERT INTO automation_activations
                 (activation_sequence, preset_id, revision, predecessor_preset_id,
                  predecessor_revision, idempotency_key, activated_by,
                  audit_reason, activated_at_ms)
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6, 'control-api-token', ?7, ?8
                  WHERE EXISTS (
                    SELECT 1 FROM automation_active_preset
                     WHERE singleton_id = 'active' AND preset_id = ?2
                       AND revision = ?3 AND activation_sequence = ?1
                       AND last_idempotency_key = ?6
                  )",
            )
            .bind(&[
                value_u64(record.sequence)?,
                value_string(record.preset_id),
                value_u64(record.revision)?,
                predecessor_id,
                predecessor_revision,
                value_string(record.idempotency_key),
                value_string(record.audit_reason),
                value_u64(record.now_ms)?,
            ])?,
    ];
    statements.extend(activation_cursor_statements(database, record)?);
    statements.extend([
        database
            .prepare(
                "INSERT INTO idempotency_records
                 (scope, idempotency_key, request_sha256_hex, response_status,
                  response_json, created_at_ms, expires_at_ms)
                 SELECT ?1, ?2, ?3, 200, ?4, ?5, ?6
                  WHERE EXISTS (
                    SELECT 1 FROM automation_activations
                     WHERE activation_sequence = ?7 AND idempotency_key = ?2
                  )",
            )
            .bind(&[
                value_string(record.scope),
                value_string(record.idempotency_key),
                value_string(record.request_hash),
                value_string(record.response_json),
                value_u64(record.now_ms)?,
                value_u64(expires_at_ms)?,
                value_u64(record.sequence)?,
            ])?,
        database
            .prepare(
                "INSERT INTO audit_events
                 (audit_event_id, actor, action, resource_kind, resource_id,
                  detail_json, created_at_ms)
                 SELECT ?1, 'control-api-token', 'activate_automation_preset',
                        'automation_preset', ?2, ?3, ?4
                  WHERE EXISTS (
                    SELECT 1 FROM idempotency_records
                     WHERE scope = ?5 AND idempotency_key = ?6
                  )",
            )
            .bind(&[
                value_string(&audit_id),
                value_string(&format!("{}:{}", record.preset_id, record.revision)),
                value_string(&audit_detail),
                value_u64(record.now_ms)?,
                value_string(record.scope),
                value_string(record.idempotency_key),
            ])?,
    ]);
    drop(database.batch(statements).await);
    Ok(())
}

async fn target_document(
    database: &D1Database,
    preset_id: &str,
    revision: u64,
) -> Result<Option<AutomationPresetDocument>> {
    let target = database
        .prepare(
            "SELECT document_json FROM automation_presets
              WHERE preset_id = ?1 AND revision = ?2",
        )
        .bind(&[value_string(preset_id), value_u64(revision)?])?
        .first::<PresetDocumentRow>(None)
        .await?;
    target
        .map(|row| {
            serde_json::from_str::<AutomationPresetDocument>(&row.document_json)
                .map_err(worker::Error::from)
        })
        .transpose()
}

async fn active_identity(database: &D1Database) -> Result<Option<ActiveIdentityRow>> {
    database
        .prepare(
            "SELECT preset_id, revision, activation_sequence
               FROM automation_active_preset WHERE singleton_id = 'active'",
        )
        .first::<ActiveIdentityRow>(None)
        .await
}

async fn unchanged_cursors_available(
    database: &D1Database,
    active: &ActiveIdentityRow,
    predecessor: &AutomationPresetDocument,
    target: &AutomationPresetDocument,
) -> Result<bool> {
    for schedule in target.schedules.iter().filter(|schedule| schedule.enabled) {
        if !predecessor
            .schedules
            .iter()
            .any(|candidate| candidate.enabled && candidate == schedule)
        {
            continue;
        }
        let cursor = database
            .prepare(
                "SELECT preset_id, preset_revision, schedule_id, program_kind,
                        interval_seconds, last_due_at_ms, last_started_at_ms,
                        next_due_at_ms, revision, updated_at_ms
                   FROM schedule_cursors
                  WHERE preset_id = ?1 AND preset_revision = ?2
                    AND schedule_id = ?3 AND program_kind = ?4
                    AND interval_seconds = ?5",
            )
            .bind(&[
                value_string(&active.preset_id),
                value_u64(active.revision)?,
                value_string(&schedule.schedule_id),
                value_string(schedule.program_kind.as_str()),
                value_u64(u64::from(schedule.interval_seconds))?,
            ])?
            .first::<CursorRow>(None)
            .await?;
        if cursor.is_none() {
            return Ok(false);
        }
    }
    Ok(true)
}

async fn activation_predecessor_document(
    database: &D1Database,
    current: Option<&ActiveIdentityRow>,
    target: &AutomationPresetDocument,
) -> Result<std::result::Result<Option<AutomationPresetDocument>, Response>> {
    let Some(active) = current else {
        return Ok(Ok(None));
    };
    let Some(predecessor) = target_document(database, &active.preset_id, active.revision).await?
    else {
        return Ok(Err(error_response(
            "automation_preset_activation_conflict",
            "Active preset document is unavailable",
            409,
        )?));
    };
    if !unchanged_cursors_available(database, active, &predecessor, target).await? {
        return Ok(Err(error_response(
            "automation_preset_activation_conflict",
            "Active preset cursor state is unavailable",
            409,
        )?));
    }
    Ok(Ok(Some(predecessor)))
}

fn expected_active_matches(
    current: Option<&ActiveIdentityRow>,
    expected: Option<&crate::ActivePresetRef>,
) -> bool {
    match (current, expected) {
        (None, None) => true,
        (Some(actual), Some(expected)) => {
            actual.preset_id == expected.preset_id && actual.revision == expected.revision
        }
        _ => false,
    }
}

/// Activate one immutable revision against its exact predecessor.
///
/// # Errors
///
/// Returns a Workers runtime error for binding, serialization, or D1 failures.
pub async fn activate(
    request: &mut Request,
    database: &D1Database,
    preset_id: &str,
    revision: u64,
) -> Result<Response> {
    let (body, idempotency_key, input) = match read_json_body::<ActivatePresetRequest>(
        request,
        "invalid_preset_activation",
        "Preset activation is invalid",
    )
    .await?
    {
        Ok(decoded) => decoded,
        Err(response) => return Ok(response),
    };
    if input.validate().is_err() {
        return error_response(
            "invalid_preset_activation",
            "Preset activation is invalid",
            400,
        );
    }
    let scope = format!("automation-preset:activate:{preset_id}:{revision}");
    let request_hash = sha256_hex(&body);
    if let Some(row) = find_idempotency(database, &scope, &idempotency_key).await?
        && let Some(response) = replay_response(&row, &request_hash)?
    {
        return Ok(response);
    }
    let Some(document) = target_document(database, preset_id, revision).await? else {
        return error_response(
            "automation_preset_not_found",
            "No such preset revision",
            404,
        );
    };
    let current = active_identity(database).await?;
    if !expected_active_matches(current.as_ref(), input.expected_active.as_ref()) {
        return error_response(
            "automation_preset_activation_conflict",
            "Active preset changed",
            409,
        );
    }
    let predecessor_document =
        match activation_predecessor_document(database, current.as_ref(), &document).await? {
            Ok(document) => document,
            Err(response) => return Ok(response),
        };
    let sequence = current
        .as_ref()
        .map_or(0, |active| active.activation_sequence)
        .checked_add(1)
        .ok_or_else(|| worker::Error::RustError("activation sequence overflow".to_owned()))?;
    let now_ms = Date::now().as_millis();
    let response_json = serde_json::to_string(&json!({
        "active_automation_preset": {
            "preset_id": preset_id,
            "revision": revision,
            "activation_sequence": sequence,
            "activated_by": "control-api-token",
            "audit_reason": input.audit_reason,
            "activated_at_ms": now_ms
        }
    }))?;
    persist_activation(
        database,
        &ActivationRecord {
            preset_id,
            revision,
            sequence,
            predecessor: current.as_ref(),
            predecessor_document: predecessor_document.as_ref(),
            document: &document,
            audit_reason: &input.audit_reason,
            idempotency_key: &idempotency_key,
            scope: &scope,
            request_hash: &request_hash,
            response_json: &response_json,
            now_ms,
        },
    )
    .await?;
    match find_idempotency(database, &scope, &idempotency_key).await? {
        Some(row) if row.request_sha256_hex == request_hash => {
            replay_response(&row, &request_hash)?.ok_or_else(|| {
                worker::Error::RustError("accepted activation response missing".to_owned())
            })
        }
        _ => error_response(
            "automation_preset_activation_conflict",
            "Active preset changed",
            409,
        ),
    }
}

/// Read one immutable preset revision.
///
/// # Errors
///
/// Returns a Workers runtime error for D1 or response serialization failures.
pub async fn get_revision(
    database: &D1Database,
    preset_id: &str,
    revision: u64,
) -> Result<Response> {
    let row = database
        .prepare(
            "SELECT preset_id, revision, preset_schema, document_json,
                    document_sha256_hex, created_by, audit_reason, created_at_ms
               FROM automation_presets WHERE preset_id = ?1 AND revision = ?2",
        )
        .bind(&[value_string(preset_id), value_u64(revision)?])?
        .first::<PresetRow>(None)
        .await?;
    let Some(row) = row else {
        return error_response(
            "automation_preset_not_found",
            "No such preset revision",
            404,
        );
    };
    let document = serde_json::from_str::<Value>(&row.document_json)?;
    json_response(
        &json!({
            "automation_preset": {
                "preset_id": row.preset_id,
                "revision": row.revision,
                "preset_schema": row.preset_schema,
                "document_sha256_hex": row.document_sha256_hex,
                "created_by": row.created_by,
                "audit_reason": row.audit_reason,
                "created_at_ms": row.created_at_ms,
                "document": document
            }
        }),
        200,
    )
}

/// Read the active preset and only its schedule cursors.
///
/// # Errors
///
/// Returns a Workers runtime error for D1 or response serialization failures.
pub async fn get_active(database: &D1Database) -> Result<Response> {
    let active = database
        .prepare(
            "SELECT preset_id, revision, activation_sequence, activated_by,
                    audit_reason, activated_at_ms
               FROM automation_active_preset WHERE singleton_id = 'active'",
        )
        .first::<ActivePresetRow>(None)
        .await?;
    let Some(active) = active else {
        return json_response(
            &json!({"active_automation_preset": null, "schedule_cursors": []}),
            200,
        );
    };
    let result = database
        .prepare(
            "SELECT preset_id, preset_revision, schedule_id, program_kind,
                    interval_seconds, last_due_at_ms, last_started_at_ms,
                    next_due_at_ms, revision, updated_at_ms
               FROM schedule_cursors
              WHERE preset_id = ?1 AND preset_revision = ?2
              ORDER BY next_due_at_ms, schedule_id",
        )
        .bind(&[value_string(&active.preset_id), value_u64(active.revision)?])?
        .all()
        .await?;
    let cursors = result.results::<CursorRow>()?;
    json_response(
        &json!({
            "active_automation_preset": active,
            "schedule_cursors": cursors
        }),
        200,
    )
}

fn valid_idempotency_key(value: &str) -> bool {
    (16..=128).contains(&value.len())
        && value.bytes().enumerate().all(|(index, byte)| {
            matches!(byte, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b':' | b'-')
                && (index > 0 || byte.is_ascii_alphanumeric())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_exact_idempotency_key_contract() {
        assert!(valid_idempotency_key("preset-publish-0001"));
        assert!(!valid_idempotency_key("short"));
        assert!(!valid_idempotency_key("_preset-publish-0001"));
        assert!(!valid_idempotency_key("preset/publish/0001"));
    }

    #[test]
    fn canonical_document_digest_is_key_order_independent_after_decode() {
        let left = r#"{
          "preset_schema":1,
          "expected_revision":0,
          "document":{"schedules":[{"schedule_id":"catalog-hydromancer","program_kind":"catalog.scan","configuration":{"type":"catalog.scan","spec":{"catalog_id":"hydromancer","expected_policy_generation":1,"generator_release_digest_hex":"abababababababababababababababababababababababababababababababab","executor_pool_id":"catalog-scanners","maximum_observation_age_ms":60000,"placement_ttl_ms":300000,"runtime_limit_ms":3600000,"deadline_offset_ms":7200000,"maximum_listed_pages":1000000,"maximum_listed_objects":20000000,"maximum_memory_bytes":268435456,"maximum_temporary_bytes":4294967296,"maximum_artifact_bytes":1073741824,"maximum_network_bytes":2147483648}},"interval_seconds":7200,"enabled":true}]},
          "audit_reason":"Publish the initial reviewed preset"
        }"#;
        let right = r#"{
          "audit_reason":"Publish the initial reviewed preset",
          "document":{"schedules":[{"enabled":true,"interval_seconds":7200,"configuration":{"spec":{"maximum_network_bytes":2147483648,"maximum_artifact_bytes":1073741824,"maximum_temporary_bytes":4294967296,"maximum_memory_bytes":268435456,"maximum_listed_objects":20000000,"maximum_listed_pages":1000000,"deadline_offset_ms":7200000,"runtime_limit_ms":3600000,"placement_ttl_ms":300000,"maximum_observation_age_ms":60000,"executor_pool_id":"catalog-scanners","generator_release_digest_hex":"abababababababababababababababababababababababababababababababab","expected_policy_generation":1,"catalog_id":"hydromancer"},"type":"catalog.scan"},"program_kind":"catalog.scan","schedule_id":"catalog-hydromancer"}]},
          "expected_revision":0,
          "preset_schema":1
        }"#;
        let left: PublishPresetRequest = serde_json::from_str(left).unwrap();
        let right: PublishPresetRequest = serde_json::from_str(right).unwrap();
        assert_eq!(
            sha256_hex(serde_json::to_string(&left.document).unwrap()),
            sha256_hex(serde_json::to_string(&right.document).unwrap())
        );
    }
}
