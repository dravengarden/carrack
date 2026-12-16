//! Supporting V2 Phase 2a HTTP handlers for orthogonal `credential_health`
//! observations (Hawk-signed with automatic sink-scoped system hold interlock),
//! co-located `v2_extended_holds` (`sink`, `consumer_lease`), and append-only
//! `recovery_verification_receipts` (`key_backup_verified_receipt`,
//! `api_clean_restore`, `local_dir_restore`).

use std::collections::BTreeSet;

use carrack_backup_contract::dataset_policy::MAX_D1_SAFE_INTEGER;
use carrack_backup_pack::key_id_set_digest_from_parts;
use serde::{Deserialize, Serialize};
use serde_json::json;
use worker::d1::D1Database;
use worker::{Date, Request, Response, Result};

use crate::d1_compat;
use crate::dataset_policy_support::{
    IDEMPOTENCY_TTL_MS, MAX_PRESET_REQUEST_BYTES, conflict_or_replay, find_idempotency,
    json_response, read_idempotent_json, replay_idempotency, sha256_hex, valid_audit_reason,
    valid_idempotency_key, value_opt_string, value_string, value_u64,
};
use crate::executor_auth::{ExecutorAuthResult, verify_executor_request};
use crate::http::error_response;
use crate::v2_linearized_delete::{V2CopyTable, current_epochs, pending_reconcile_cursor_value};

const MIN_PROBE_MAX_AGE_MS: u64 = 60_000;
const MAX_PROBE_MAX_AGE_MS: u64 = 86_400_000;
const MAX_CLOCK_SKEW_MS: u64 = 5_000;
const DEFAULT_CURSOR_PREVIEW_LIMIT: u64 = 25;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum CredentialAuthState {
    Healthy,
    ProbePending,
    RotationOutcomeUnknown,
    DegradedTransient,
    ReauthorizationRequired,
}

impl CredentialAuthState {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::ProbePending => "probe_pending",
            Self::RotationOutcomeUnknown => "rotation_outcome_unknown",
            Self::DegradedTransient => "degraded_transient",
            Self::ReauthorizationRequired => "reauthorization_required",
        }
    }

    const fn requires_sink_system_hold(self) -> bool {
        matches!(
            self,
            Self::RotationOutcomeUnknown | Self::ReauthorizationRequired
        )
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObserveCredentialHealthRequest {
    sink_id: String,
    grant_revision: u64,
    account_id: String,
    endpoint_generation: String,
    auth_state: CredentialAuthState,
    #[serde(default)]
    last_probe_ok_at_ms: Option<u64>,
    #[serde(default)]
    refresh_expires_at_ms: Option<u64>,
    observer_seen_at_ms: u64,
    probe_max_age_ms: u64,
    grant_count_on_client: u64,
    #[serde(default)]
    volume_uuid_matched: bool,
    #[serde(default)]
    last_error_code: Option<String>,
    audit_reason: String,
}

#[derive(Deserialize)]
struct ExecutorKindRow {
    kind: String,
}

#[derive(Deserialize)]
struct SinkIdentityRow {
    account_id: String,
    endpoint_generation: String,
    transport_class: String,
    uses_managed_third_party_issuer: u64,
}

#[derive(Deserialize)]
struct ExistingHealthRow {
    sink_id: String,
    grant_revision: u64,
    observer_seen_at_ms: u64,
    last_probe_ok_at_ms: Option<u64>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum V2HoldScopeKind {
    Sink,
    ConsumerLease,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CreateV2HoldRequest {
    v2_hold_id: String,
    scope_kind: V2HoldScopeKind,
    #[serde(default)]
    sink_id: Option<String>,
    #[serde(default)]
    dataset_id: Option<String>,
    #[serde(default)]
    copy_table: Option<V2CopyTable>,
    #[serde(default)]
    physical_key: Option<String>,
    #[serde(default)]
    incarnation_id: Option<String>,
    #[serde(default)]
    delivery_sink_id: Option<String>,
    reason: String,
    #[serde(default)]
    expires_at_ms: Option<u64>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReleaseV2HoldRequest {
    audit_reason: String,
}

#[derive(Deserialize)]
struct ExistingV2HoldRow {
    scope_kind: String,
    scope_id: String,
    dataset_id: Option<String>,
    released_at_ms: Option<u64>,
}

#[derive(Deserialize)]
struct CopyStateCheckRow {
    dataset_id: String,
    state: String,
}

#[derive(Deserialize)]
struct ExistsFlagRow {
    #[expect(dead_code, reason = "selected only to test row existence")]
    present: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum RecoveryReceiptKind {
    KeyBackupVerifiedReceipt,
    ApiCleanRestore,
    LocalDirRestore,
}

impl RecoveryReceiptKind {
    const fn as_str(self) -> &'static str {
        match self {
            Self::KeyBackupVerifiedReceipt => "key_backup_verified_receipt",
            Self::ApiCleanRestore => "api_clean_restore",
            Self::LocalDirRestore => "local_dir_restore",
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RecordRecoveryReceiptRequest {
    receipt_id: String,
    receipt_kind: RecoveryReceiptKind,
    archive_id: String,
    ed25519_verify_public_key_b64: String,
    key_ids: Vec<String>,
    #[serde(default)]
    export_bundle_sha256: Option<String>,
    #[serde(default)]
    offline_copy_count: Option<u64>,
    #[serde(default)]
    offline_failure_domains: Vec<String>,
    #[serde(default)]
    generation_seq: Option<u64>,
    #[serde(default)]
    sink_id: Option<String>,
    #[serde(default)]
    endpoint_generation: Option<String>,
    #[serde(default)]
    grant_id: Option<String>,
    #[serde(default)]
    driver_revision: Option<String>,
    #[serde(default)]
    checkpoint_sha256: Option<String>,
    #[serde(default)]
    namespace_root_sha256: Option<String>,
    #[serde(default)]
    replica_root_sha256: Option<String>,
    #[serde(default)]
    expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    drill_evidence: Option<crate::cf_v2_phase1_drill::DrillEvidence>,
    audit_reason: String,
}

async fn store_idempotency_record(
    database: &D1Database,
    scope: &str,
    idempotency_key: &str,
    request_hash: &str,
    status: u16,
    response_json: &str,
    now_ms: u64,
) -> Result<()> {
    let stmt = database
        .prepare(
            "INSERT OR IGNORE INTO idempotency_records (
                 scope, idempotency_key, request_sha256_hex, response_status,
                 response_json, created_at_ms, expires_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )
        .bind(&[
            value_string(scope),
            value_string(idempotency_key),
            value_string(request_hash),
            value_u64(u64::from(status))?,
            value_string(response_json),
            value_u64(now_ms)?,
            value_u64(now_ms.saturating_add(IDEMPOTENCY_TTL_MS))?,
        ])?;
    let _ = d1_compat::run_changes(&stmt).await?;
    Ok(())
}

fn valid_v2_id(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

fn valid_hex64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn valid_short_text(value: &str, max_len: usize) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty() && value.len() <= max_len && !value.bytes().any(|b| b <= 0x1f || b == 0x7f)
}

fn validate_credential_health_payload(input: &ObserveCredentialHealthRequest, now_ms: u64) -> bool {
    if !valid_v2_id(&input.sink_id)
        || input.grant_revision == 0
        || input.grant_revision > MAX_D1_SAFE_INTEGER
        || !valid_short_text(&input.account_id, 128)
        || !valid_short_text(&input.endpoint_generation, 128)
        || input.observer_seen_at_ms == 0
        || input.observer_seen_at_ms > now_ms.saturating_add(MAX_CLOCK_SKEW_MS)
        || !(MIN_PROBE_MAX_AGE_MS..=MAX_PROBE_MAX_AGE_MS).contains(&input.probe_max_age_ms)
        || input.grant_count_on_client > MAX_D1_SAFE_INTEGER
        || !valid_audit_reason(&input.audit_reason)
    {
        return false;
    }
    if let Some(code) = input.last_error_code.as_deref()
        && !valid_short_text(code, 128)
    {
        return false;
    }
    if let Some(exp) = input.refresh_expires_at_ms
        && (exp == 0 || exp > MAX_D1_SAFE_INTEGER)
    {
        return false;
    }
    if let Some(ok_ts) = input.last_probe_ok_at_ms
        && (ok_ts == 0 || ok_ts > input.observer_seen_at_ms)
    {
        return false;
    }
    if input.auth_state == CredentialAuthState::Healthy && input.last_probe_ok_at_ms.is_none() {
        return false;
    }
    true
}

/// Record one Hawk-executor-signed orthogonal `credential_health` observation
/// (zero secrets!). Rejects replayed older revisions/timestamps and
/// automatically writes a sink-scoped system hold (bumping `hold_epoch`) when
/// `auth_state` is `rotation_outcome_unknown` or `reauthorization_required`.
///
/// # Errors
///
/// Returns a Workers runtime error on auth, D1, or serialization failures.
pub async fn observe_credential_health(
    request: &mut Request,
    database: &D1Database,
    path_executor_id: &str,
    grant_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let ExecutorAuthResult::Authenticated(auth) =
        verify_executor_request(request, database, now_ms).await?
    else {
        return error_response(
            "executor_unauthorized",
            "Executor authentication failed",
            401,
        );
    };
    if auth.executor_id != path_executor_id {
        return error_response(
            "executor_identity_mismatch",
            "Signed executor does not match credential-health route",
            403,
        );
    }
    let exec_kind = database
        .prepare("SELECT kind FROM executors WHERE executor_id = ?1")
        .bind(&[value_string(&auth.executor_id)])?
        .first::<ExecutorKindRow>(None)
        .await?;
    if exec_kind.as_ref().map(|r| r.kind.as_str()) != Some("hawk") {
        return error_response(
            "credential_observer_role_forbidden",
            "Only Hawk-class observer executors may submit credential_health observations",
            403,
        );
    }
    let idempotency_key = request
        .headers()
        .get("idempotency-key")?
        .unwrap_or_default();
    if !valid_idempotency_key(&idempotency_key) {
        return error_response(
            "invalid_idempotency_key",
            "A valid Idempotency-Key header is required",
            400,
        );
    }
    if auth.body.len() > MAX_PRESET_REQUEST_BYTES {
        return error_response(
            "request_too_large",
            "Credential health payload exceeds limit",
            413,
        );
    }
    let scope = format!("v2-credential-health:observe:{grant_id}");
    let request_hash = sha256_hex(&auth.body);
    if let Some(existing) = find_idempotency(database, &scope, &idempotency_key).await? {
        return replay_idempotency(&existing, &request_hash);
    }
    let Ok(input) = serde_json::from_str::<ObserveCredentialHealthRequest>(&auth.body) else {
        return error_response(
            "invalid_credential_health",
            "Credential health observation payload is invalid",
            400,
        );
    };
    if !valid_v2_id(grant_id) || !validate_credential_health_payload(&input, now_ms) {
        return error_response(
            "invalid_credential_health",
            "Credential health observation failed validation (probe_max_age_ms must be 60s..=24h)",
            400,
        );
    }
    persist_credential_health(
        database,
        &auth.executor_id,
        auth.executor_generation,
        grant_id,
        &scope,
        &idempotency_key,
        &request_hash,
        &input,
        now_ms,
    )
    .await
}

async fn load_and_check_health_preconditions(
    database: &D1Database,
    grant_id: &str,
    scope: &str,
    idempotency_key: &str,
    request_hash: &str,
    input: &ObserveCredentialHealthRequest,
) -> Result<std::result::Result<Option<ExistingHealthRow>, Response>> {
    let Some(sink) = database
        .prepare(
            "SELECT account_id, endpoint_generation, transport_class, uses_managed_third_party_issuer
               FROM v2_archive_sink_inventory
              WHERE sink_id = ?1",
        )
        .bind(&[value_string(&input.sink_id)])?
        .first::<SinkIdentityRow>(None)
        .await?
    else {
        return Ok(Err(error_response(
            "v2_archive_sink_not_found",
            "Referenced v2_archive_sink_inventory sink does not exist",
            404,
        )?));
    };
    if sink.account_id != input.account_id || sink.endpoint_generation != input.endpoint_generation
    {
        return Ok(Err(error_response(
            "credential_health_sink_mismatch",
            "account_id or endpoint_generation does not match v2_archive_sink_inventory",
            409,
        )?));
    }
    if input.auth_state == CredentialAuthState::Healthy
        && sink.transport_class == "local_archive"
        && !input.volume_uuid_matched
    {
        return Ok(Err(error_response(
            "invalid_credential_health",
            "Healthy local_archive credential_health observation requires volume_uuid_matched=true",
            400,
        )?));
    }
    if input.auth_state == CredentialAuthState::Healthy
        && sink.uses_managed_third_party_issuer == 1
        && input.refresh_expires_at_ms.is_none()
    {
        return Ok(Err(error_response(
            "invalid_credential_health",
            "Healthy managed third-party issuer observation requires explicit refresh_expires_at_ms",
            400,
        )?));
    }
    let existing = database
        .prepare(
            "SELECT sink_id, grant_revision, observer_seen_at_ms, last_probe_ok_at_ms
               FROM credential_health
              WHERE grant_id = ?1",
        )
        .bind(&[value_string(grant_id)])?
        .first::<ExistingHealthRow>(None)
        .await?;
    if let Some(prev) = existing.as_ref() {
        let replayed = prev.sink_id != input.sink_id
            || input.grant_revision < prev.grant_revision
            || input.observer_seen_at_ms < prev.observer_seen_at_ms
            || (input.grant_revision == prev.grant_revision
                && input.observer_seen_at_ms <= prev.observer_seen_at_ms)
            || prev.last_probe_ok_at_ms.is_some_and(|old_ok| {
                input
                    .last_probe_ok_at_ms
                    .is_none_or(|new_ok| new_ok < old_ok)
            });
        if replayed {
            return Ok(Err(conflict_or_replay(
                database,
                scope,
                idempotency_key,
                request_hash,
                "credential_health_replay_rejected",
                "Credential health observation violates sink binding or monotonic revision/timestamp ordering",
            )
            .await?));
        }
    }
    Ok(Ok(existing))
}

#[expect(
    clippy::too_many_arguments,
    reason = "single atomic credential-health write binding Hawk observer, sink match, anti-replay CAS, and auto sink hold"
)]
async fn persist_credential_health(
    database: &D1Database,
    executor_id: &str,
    executor_generation: u64,
    grant_id: &str,
    scope: &str,
    idempotency_key: &str,
    request_hash: &str,
    input: &ObserveCredentialHealthRequest,
    now_ms: u64,
) -> Result<Response> {
    let existing = match load_and_check_health_preconditions(
        database,
        grant_id,
        scope,
        idempotency_key,
        request_hash,
        input,
    )
    .await?
    {
        Ok(row) => row,
        Err(resp) => return Ok(resp),
    };
    let observation_request_id = sha256_hex(format!("{scope}\0{idempotency_key}\0{request_hash}"));
    let auto_sink_hold_id = input
        .auth_state
        .requires_sink_system_hold()
        .then(|| format!("syshold_cred_{}", &observation_request_id[..32]));
    let stmts = build_credential_health_batch(
        database,
        executor_id,
        executor_generation,
        grant_id,
        existing.as_ref(),
        input,
        &observation_request_id,
        auto_sink_hold_id.as_deref(),
        now_ms,
    )?;
    let Ok(counts) = d1_compat::batch_changes(database, stmts).await else {
        return conflict_or_replay(
            database,
            scope,
            idempotency_key,
            request_hash,
            "credential_health_conflict",
            "Credential health observation failed atomic D1 guard",
        )
        .await;
    };
    if counts.first().copied().unwrap_or(0) == 0 {
        return conflict_or_replay(
            database,
            scope,
            idempotency_key,
            request_hash,
            "credential_health_conflict",
            "Credential health row changed concurrently before observation committed",
        )
        .await;
    }
    let cursor =
        pending_reconcile_cursor_value(database, None, None, DEFAULT_CURSOR_PREVIEW_LIMIT).await?;
    let response_value = json!({
        "credential_health": {
            "grant_id": grant_id,
            "sink_id": input.sink_id,
            "observed_by_executor_id": executor_id,
            "observed_by_executor_generation": executor_generation,
            "grant_revision": input.grant_revision,
            "account_id": input.account_id,
            "endpoint_generation": input.endpoint_generation,
            "auth_state": input.auth_state.as_str(),
            "last_probe_ok_at_ms": input.last_probe_ok_at_ms,
            "refresh_expires_at_ms": input.refresh_expires_at_ms,
            "observer_seen_at_ms": input.observer_seen_at_ms,
            "probe_max_age_ms": input.probe_max_age_ms,
            "grant_count_on_client": input.grant_count_on_client,
            "volume_uuid_matched": input.volume_uuid_matched,
            "last_error_code": input.last_error_code,
            "auto_sink_hold_id": auto_sink_hold_id,
            "updated_at_ms": now_ms
        },
        "pending_reconcile_cursor": cursor
    });
    let response_json = serde_json::to_string(&response_value)?;
    store_idempotency_record(
        database,
        scope,
        idempotency_key,
        request_hash,
        200,
        &response_json,
        now_ms,
    )
    .await?;
    json_response(&response_value, 200)
}

#[expect(
    clippy::too_many_arguments,
    reason = "single internal builder binding all credential_health columns and per-request observation id"
)]
fn build_credential_health_primary_stmt(
    database: &D1Database,
    executor_id: &str,
    executor_generation: u64,
    grant_id: &str,
    existing: Option<&ExistingHealthRow>,
    input: &ObserveCredentialHealthRequest,
    observation_request_id: &str,
    now_ms: u64,
) -> Result<worker::d1::D1PreparedStatement> {
    let last_probe_val = match input.last_probe_ok_at_ms {
        Some(v) => value_u64(v)?,
        None => worker::wasm_bindgen::JsValue::NULL,
    };
    let refresh_exp_val = match input.refresh_expires_at_ms {
        Some(v) => value_u64(v)?,
        None => worker::wasm_bindgen::JsValue::NULL,
    };
    if let Some(prev) = existing {
        database
            .prepare(
                "UPDATE credential_health
                    SET observed_by_executor_id = ?2,
                        observed_by_executor_generation = ?3,
                        grant_revision = ?4,
                        account_id = ?5,
                        endpoint_generation = ?6,
                        auth_state = ?7,
                        last_probe_ok_at_ms = ?8,
                        refresh_expires_at_ms = ?9,
                        observer_seen_at_ms = ?10,
                        probe_max_age_ms = ?11,
                        grant_count_on_client = ?12,
                        volume_uuid_matched = ?13,
                        last_error_code = ?14,
                        last_observation_request_id = ?15,
                        updated_at_ms = ?16
                  WHERE grant_id = ?1
                    AND grant_revision = ?17
                    AND observer_seen_at_ms = ?18",
            )
            .bind(&[
                value_string(grant_id),
                value_string(executor_id),
                value_u64(executor_generation)?,
                value_u64(input.grant_revision)?,
                value_string(&input.account_id),
                value_string(&input.endpoint_generation),
                value_string(input.auth_state.as_str()),
                last_probe_val,
                refresh_exp_val,
                value_u64(input.observer_seen_at_ms)?,
                value_u64(input.probe_max_age_ms)?,
                value_u64(input.grant_count_on_client)?,
                value_u64(u64::from(input.volume_uuid_matched))?,
                value_opt_string(input.last_error_code.as_deref()),
                value_string(observation_request_id),
                value_u64(now_ms)?,
                value_u64(prev.grant_revision)?,
                value_u64(prev.observer_seen_at_ms)?,
            ])
    } else {
        database
            .prepare(
                "INSERT INTO credential_health (
                     grant_id, sink_id, observed_by_executor_id, observed_by_executor_generation,
                     grant_revision, account_id, endpoint_generation, auth_state,
                     last_probe_ok_at_ms, refresh_expires_at_ms, observer_seen_at_ms,
                     probe_max_age_ms, grant_count_on_client, volume_uuid_matched,
                     last_error_code, last_observation_request_id, updated_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            )
            .bind(&[
                value_string(grant_id),
                value_string(&input.sink_id),
                value_string(executor_id),
                value_u64(executor_generation)?,
                value_u64(input.grant_revision)?,
                value_string(&input.account_id),
                value_string(&input.endpoint_generation),
                value_string(input.auth_state.as_str()),
                last_probe_val,
                refresh_exp_val,
                value_u64(input.observer_seen_at_ms)?,
                value_u64(input.probe_max_age_ms)?,
                value_u64(input.grant_count_on_client)?,
                value_u64(u64::from(input.volume_uuid_matched))?,
                value_opt_string(input.last_error_code.as_deref()),
                value_string(observation_request_id),
                value_u64(now_ms)?,
            ])
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "single helper constructing atomic credential_health upsert + auto sink hold + audit batch"
)]
fn build_credential_health_batch(
    database: &D1Database,
    executor_id: &str,
    executor_generation: u64,
    grant_id: &str,
    existing: Option<&ExistingHealthRow>,
    input: &ObserveCredentialHealthRequest,
    observation_request_id: &str,
    auto_sink_hold_id: Option<&str>,
    now_ms: u64,
) -> Result<Vec<worker::d1::D1PreparedStatement>> {
    let primary = build_credential_health_primary_stmt(
        database,
        executor_id,
        executor_generation,
        grant_id,
        existing,
        input,
        observation_request_id,
        now_ms,
    )?;
    let mut stmts = vec![primary];
    if let Some(hold_id) = auto_sink_hold_id {
        let reason = format!(
            "Auto sink hold: grant {} entered {}",
            grant_id,
            input.auth_state.as_str()
        );
        let actor = format!("executor:{executor_id}");
        stmts.push(
            database
                .prepare(
                    "INSERT INTO v2_extended_holds (
                         v2_hold_id, scope_kind, scope_id, reason, created_by, created_at_ms
                     )
                     SELECT ?1, 'sink', ?2, ?3, ?4, ?5
                      WHERE EXISTS (
                          SELECT 1 FROM credential_health
                           WHERE grant_id = ?6 AND last_observation_request_id = ?7
                      )",
                )
                .bind(&[
                    value_string(hold_id),
                    value_string(&input.sink_id),
                    value_string(&reason),
                    value_string(&actor),
                    value_u64(now_ms)?,
                    value_string(grant_id),
                    value_string(observation_request_id),
                ])?,
        );
    }
    let audit_id = format!("audit_cred_{}", &observation_request_id[..32]);
    let audit_detail = serde_json::to_string(&json!({
        "sink_id": input.sink_id,
        "grant_revision": input.grant_revision,
        "auth_state": input.auth_state.as_str(),
        "auto_sink_hold_id": auto_sink_hold_id,
        "observation_request_id": observation_request_id,
        "audit_reason": input.audit_reason
    }))?;
    stmts.push(
        database
            .prepare(
                "INSERT INTO audit_events (
                     audit_event_id, actor, action, resource_kind, resource_id,
                     detail_json, created_at_ms
                 )
                 SELECT ?1, ?2, 'v2_credential_health_observed', 'credential_health', ?3, ?4, ?5
                  WHERE EXISTS (
                      SELECT 1 FROM credential_health
                       WHERE grant_id = ?3 AND last_observation_request_id = ?6
                  )",
            )
            .bind(&[
                value_string(&audit_id),
                value_string(&format!("executor:{executor_id}")),
                value_string(grant_id),
                value_string(&audit_detail),
                value_u64(now_ms)?,
                value_string(observation_request_id),
            ])?,
    );
    Ok(stmts)
}

struct ValidatedV2Hold {
    v2_hold_id: String,
    scope_kind_str: &'static str,
    scope_id: String,
    dataset_id: Option<String>,
    target_copy_table: Option<&'static str>,
    target_physical_key: Option<String>,
    target_incarnation_id: Option<String>,
    delivery_sink_id: Option<String>,
    reason: String,
    expires_at_ms: Option<u64>,
}

async fn validate_create_v2_hold(
    database: &D1Database,
    input: CreateV2HoldRequest,
    now_ms: u64,
) -> Result<std::result::Result<ValidatedV2Hold, Response>> {
    if !valid_v2_id(&input.v2_hold_id)
        || !valid_short_text(&input.reason, 512)
        || input.reason.trim().len() < 4
    {
        return Ok(Err(error_response(
            "invalid_v2_hold",
            "v2_hold_id and reason (>= 4 chars) are required",
            400,
        )?));
    }
    if let Some(exp) = input.expires_at_ms
        && (exp <= now_ms || exp > MAX_D1_SAFE_INTEGER)
    {
        return Ok(Err(error_response(
            "invalid_v2_hold",
            "expires_at_ms must be strictly in the future and within D1 safe integer bounds",
            400,
        )?));
    }
    match input.scope_kind {
        V2HoldScopeKind::Sink => {
            let Some(sink_id) = input.sink_id.filter(|s| valid_v2_id(s)) else {
                return Ok(Err(error_response(
                    "invalid_v2_hold",
                    "sink hold requires a valid sink_id",
                    400,
                )?));
            };
            if input.dataset_id.is_some()
                || input.copy_table.is_some()
                || input.physical_key.is_some()
                || input.incarnation_id.is_some()
                || input.delivery_sink_id.is_some()
            {
                return Ok(Err(error_response(
                    "invalid_v2_hold",
                    "sink hold must not specify consumer_lease copy or dataset fields",
                    400,
                )?));
            }
            let exists = database
                .prepare("SELECT 1 AS present FROM v2_archive_sink_inventory WHERE sink_id = ?1")
                .bind(&[value_string(&sink_id)])?
                .first::<ExistsFlagRow>(None)
                .await?
                .is_some();
            if !exists {
                return Ok(Err(error_response(
                    "v2_archive_sink_not_found",
                    "Referenced v2_archive_sink_inventory sink does not exist",
                    404,
                )?));
            }
            Ok(Ok(ValidatedV2Hold {
                v2_hold_id: input.v2_hold_id,
                scope_kind_str: "sink",
                scope_id: sink_id,
                dataset_id: None,
                target_copy_table: None,
                target_physical_key: None,
                target_incarnation_id: None,
                delivery_sink_id: None,
                reason: input.reason,
                expires_at_ms: input.expires_at_ms,
            }))
        }
        V2HoldScopeKind::ConsumerLease => {
            validate_consumer_lease_hold(database, input, now_ms).await
        }
    }
}

async fn validate_consumer_lease_hold(
    database: &D1Database,
    input: CreateV2HoldRequest,
    now_ms: u64,
) -> Result<std::result::Result<ValidatedV2Hold, Response>> {
    let (Some(dataset_id), Some(copy_table), Some(physical_key), Some(incarnation_id), Some(exp)) = (
        input.dataset_id.filter(|v| valid_v2_id(v)),
        input.copy_table,
        input.physical_key.filter(|v| valid_short_text(v, 512)),
        input.incarnation_id.filter(|v| valid_v2_id(v)),
        input.expires_at_ms,
    ) else {
        return Ok(Err(error_response(
            "invalid_v2_hold",
            "consumer_lease requires dataset_id, copy_table, physical_key, incarnation_id, and future expires_at_ms",
            400,
        )?));
    };
    if input.sink_id.is_some() || exp <= now_ms {
        return Ok(Err(error_response(
            "invalid_v2_hold",
            "consumer_lease must not set sink_id and must have future expires_at_ms",
            400,
        )?));
    }
    if let Some(ds_sink) = input.delivery_sink_id.as_deref() {
        if !valid_v2_id(ds_sink) {
            return Ok(Err(error_response(
                "invalid_v2_hold",
                "Invalid delivery_sink_id on consumer_lease",
                400,
            )?));
        }
        let fenced = database
            .prepare(
                "SELECT 1 AS present FROM dataset_policy_revocation_fences
                  WHERE dataset_id = ?1
                    AND reader_kind = 'delivery_sink'
                    AND reader_id = ?2
                    AND state = 'fenced_pending_reconcile'",
            )
            .bind(&[value_string(&dataset_id), value_string(ds_sink)])?
            .first::<ExistsFlagRow>(None)
            .await?
            .is_some();
        if fenced {
            return Ok(Err(error_response(
                "v2_consumer_lease_reader_fenced",
                "Delivery sink is fenced pending policy revocation reconcile and cannot acquire consumer_lease",
                409,
            )?));
        }
    }
    let table_name = copy_table.as_str();
    let Some(copy_row) = database
        .prepare(format!(
            "SELECT dataset_id, state FROM {table_name}
              WHERE physical_key = ?1 AND incarnation_id = ?2"
        ))
        .bind(&[value_string(&physical_key), value_string(&incarnation_id)])?
        .first::<CopyStateCheckRow>(None)
        .await?
    else {
        return Ok(Err(error_response(
            "v2_copy_not_found",
            "Referenced copy row does not exist for consumer_lease",
            404,
        )?));
    };
    if copy_row.dataset_id != dataset_id {
        return Ok(Err(error_response(
            "v2_consumer_lease_dataset_mismatch",
            "Referenced copy belongs to a different dataset_id",
            409,
        )?));
    }
    if matches!(
        copy_row.state.as_str(),
        "delete_committed" | "deletion_verified"
    ) {
        return Ok(Err(error_response(
            "v2_consumer_lease_rejected",
            "Copy already reached delete_committed or deletion_verified; consumer_lease forbidden",
            409,
        )?));
    }
    let scope_id = format!("{table_name}:{physical_key}:{incarnation_id}");
    Ok(Ok(ValidatedV2Hold {
        v2_hold_id: input.v2_hold_id,
        scope_kind_str: "consumer_lease",
        scope_id,
        dataset_id: Some(dataset_id),
        target_copy_table: Some(table_name),
        target_physical_key: Some(physical_key),
        target_incarnation_id: Some(incarnation_id),
        delivery_sink_id: input.delivery_sink_id,
        reason: input.reason,
        expires_at_ms: Some(exp),
    }))
}

fn build_create_v2_hold_batch(
    database: &D1Database,
    hold: &ValidatedV2Hold,
    now_ms: u64,
) -> Result<Vec<worker::d1::D1PreparedStatement>> {
    let expires_val = match hold.expires_at_ms {
        Some(v) => value_u64(v)?,
        None => worker::wasm_bindgen::JsValue::NULL,
    };
    let insert_stmt = database
        .prepare(
            "INSERT INTO v2_extended_holds (
                 v2_hold_id, scope_kind, scope_id, dataset_id, target_copy_table,
                 target_physical_key, target_incarnation_id, delivery_sink_id,
                 reason, created_by, created_at_ms, expires_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'control-api-token', ?10, ?11)",
        )
        .bind(&[
            value_string(&hold.v2_hold_id),
            value_string(hold.scope_kind_str),
            value_string(&hold.scope_id),
            value_opt_string(hold.dataset_id.as_deref()),
            value_opt_string(hold.target_copy_table),
            value_opt_string(hold.target_physical_key.as_deref()),
            value_opt_string(hold.target_incarnation_id.as_deref()),
            value_opt_string(hold.delivery_sink_id.as_deref()),
            value_string(&hold.reason),
            value_u64(now_ms)?,
            expires_val,
        ])?;
    let audit_id = format!(
        "audit_v2hold_{}",
        &sha256_hex(format!("{}\0{now_ms}", hold.v2_hold_id))[..32]
    );
    let audit_detail = serde_json::to_string(&json!({
        "scope_kind": hold.scope_kind_str,
        "scope_id": hold.scope_id,
        "dataset_id": hold.dataset_id,
        "reason": hold.reason
    }))?;
    let audit_stmt = database
        .prepare(
            "INSERT INTO audit_events (
                 audit_event_id, actor, action, resource_kind, resource_id,
                 detail_json, created_at_ms
             ) VALUES (?1, 'control-api-token', 'v2_extended_hold_created', 'v2_extended_holds', ?2, ?3, ?4)",
        )
        .bind(&[
            value_string(&audit_id),
            value_string(&hold.v2_hold_id),
            value_string(&audit_detail),
            value_u64(now_ms)?,
        ])?;
    Ok(vec![insert_stmt, audit_stmt])
}

/// Create a co-located V2 extended hold (`sink` or copy-level `consumer_lease`),
/// bumping `control_hold_state.hold_epoch` atomically and returning an
/// epoch-pinned paginated `pending_reconcile_cursor`.
///
/// # Errors
///
/// Returns a Workers runtime error on request, D1, or serialization failures.
pub async fn create_v2_hold(request: &mut Request, database: &D1Database) -> Result<Response> {
    let now_ms = Date::now().as_millis();
    let scope = "v2-holds:create";
    let (idempotency_key, input) = match read_idempotent_json::<CreateV2HoldRequest>(
        request,
        MAX_PRESET_REQUEST_BYTES,
        "invalid_v2_hold",
        "V2 hold payload is invalid",
    )
    .await?
    {
        Ok(value) => value,
        Err(resp) => return Ok(resp),
    };
    let request_hash = sha256_hex(serde_json::to_vec(&input)?);
    if let Some(existing) = find_idempotency(database, scope, &idempotency_key).await? {
        return replay_idempotency(&existing, &request_hash);
    }
    let hold = match validate_create_v2_hold(database, input, now_ms).await? {
        Ok(valid) => valid,
        Err(resp) => return Ok(resp),
    };
    let stmts = build_create_v2_hold_batch(database, &hold, now_ms)?;
    if d1_compat::batch_changes(database, stmts).await.is_err() {
        return conflict_or_replay(
            database,
            scope,
            &idempotency_key,
            &request_hash,
            "v2_hold_conflict",
            "V2 hold creation rejected (duplicate v2_hold_id, fenced reader, or copy already delete_committed)",
        )
        .await;
    }
    let epochs = current_epochs(database).await?;
    let cursor = pending_reconcile_cursor_value(
        database,
        hold.dataset_id.as_deref(),
        None,
        DEFAULT_CURSOR_PREVIEW_LIMIT,
    )
    .await?;
    let response_value = json!({
        "v2_hold": {
            "v2_hold_id": hold.v2_hold_id,
            "scope_kind": hold.scope_kind_str,
            "scope_id": hold.scope_id,
            "dataset_id": hold.dataset_id,
            "delivery_sink_id": hold.delivery_sink_id,
            "reason": hold.reason,
            "created_at_ms": now_ms,
            "expires_at_ms": hold.expires_at_ms,
            "hold_epoch": epochs.hold_epoch,
            "policy_epoch": epochs.policy_epoch
        },
        "pending_reconcile_cursor": cursor
    });
    let response_json = serde_json::to_string(&response_value)?;
    store_idempotency_record(
        database,
        scope,
        &idempotency_key,
        &request_hash,
        201,
        &response_json,
        now_ms,
    )
    .await?;
    json_response(&response_value, 201)
}

fn build_release_v2_hold_batch(
    database: &D1Database,
    v2_hold_id: &str,
    existing: &ExistingV2HoldRow,
    audit_reason: &str,
    now_ms: u64,
) -> Result<Vec<worker::d1::D1PreparedStatement>> {
    let update_stmt = database
        .prepare(
            "UPDATE v2_extended_holds
                SET released_at_ms = MAX(
                        created_at_ms,
                        CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
                    )
              WHERE v2_hold_id = ?1 AND released_at_ms IS NULL",
        )
        .bind(&[value_string(v2_hold_id)])?;
    let audit_id = format!(
        "audit_v2hrel_{}",
        &sha256_hex(format!("{v2_hold_id}\0{now_ms}"))[..32]
    );
    let audit_detail = serde_json::to_string(&json!({
        "scope_kind": existing.scope_kind,
        "scope_id": existing.scope_id,
        "audit_reason": audit_reason
    }))?;
    let audit_stmt = database
        .prepare(
            "INSERT INTO audit_events (
                 audit_event_id, actor, action, resource_kind, resource_id,
                 detail_json, created_at_ms
             )
             SELECT ?1, 'control-api-token', 'v2_extended_hold_released', 'v2_extended_holds', ?2, ?3, ?4
              WHERE EXISTS (
                  SELECT 1 FROM v2_extended_holds
                   WHERE v2_hold_id = ?2 AND released_at_ms IS NOT NULL
              )",
        )
        .bind(&[
            value_string(&audit_id),
            value_string(v2_hold_id),
            value_string(&audit_detail),
            value_u64(now_ms)?,
        ])?;
    Ok(vec![update_stmt, audit_stmt])
}

/// Release an active co-located V2 extended hold (`sink` or `consumer_lease`),
/// bumping `control_hold_state.hold_epoch` and returning an epoch-pinned
/// `pending_reconcile_cursor`.
///
/// # Errors
///
/// Returns a Workers runtime error on request, D1, or serialization failures.
pub async fn release_v2_hold(
    request: &mut Request,
    database: &D1Database,
    v2_hold_id: &str,
) -> Result<Response> {
    let now_ms = Date::now().as_millis();
    let scope = format!("v2-holds:release:{v2_hold_id}");
    let (idempotency_key, input) = match read_idempotent_json::<ReleaseV2HoldRequest>(
        request,
        MAX_PRESET_REQUEST_BYTES,
        "invalid_v2_hold_release",
        "V2 hold release payload is invalid",
    )
    .await?
    {
        Ok(value) => value,
        Err(resp) => return Ok(resp),
    };
    let request_hash = sha256_hex(serde_json::to_vec(&input)?);
    if let Some(existing) = find_idempotency(database, &scope, &idempotency_key).await? {
        return replay_idempotency(&existing, &request_hash);
    }
    if !valid_v2_id(v2_hold_id) || !valid_audit_reason(&input.audit_reason) {
        return error_response(
            "invalid_v2_hold_release",
            "v2_hold_id and audit_reason (>= 8 chars) are required",
            400,
        );
    }
    let Some(existing) = database
        .prepare(
            "SELECT scope_kind, scope_id, dataset_id, released_at_ms
               FROM v2_extended_holds
              WHERE v2_hold_id = ?1",
        )
        .bind(&[value_string(v2_hold_id)])?
        .first::<ExistingV2HoldRow>(None)
        .await?
    else {
        return error_response("v2_hold_not_found", "V2 extended hold was not found", 404);
    };
    if existing.released_at_ms.is_some() {
        return conflict_or_replay(
            database,
            &scope,
            &idempotency_key,
            &request_hash,
            "v2_hold_already_released",
            "V2 extended hold is already released",
        )
        .await;
    }
    let stmts =
        build_release_v2_hold_batch(database, v2_hold_id, &existing, &input.audit_reason, now_ms)?;
    let counts = d1_compat::batch_changes(database, stmts).await?;
    if counts.first().copied().unwrap_or(0) == 0 {
        return conflict_or_replay(
            database,
            &scope,
            &idempotency_key,
            &request_hash,
            "v2_hold_already_released",
            "V2 extended hold was released concurrently",
        )
        .await;
    }
    let epochs = current_epochs(database).await?;
    let cursor = pending_reconcile_cursor_value(
        database,
        existing.dataset_id.as_deref(),
        None,
        DEFAULT_CURSOR_PREVIEW_LIMIT,
    )
    .await?;
    let response_value = json!({
        "v2_hold_release": {
            "v2_hold_id": v2_hold_id,
            "scope_kind": existing.scope_kind,
            "scope_id": existing.scope_id,
            "released_at_ms": now_ms,
            "hold_epoch": epochs.hold_epoch,
            "policy_epoch": epochs.policy_epoch,
            "audit_reason": input.audit_reason
        },
        "pending_reconcile_cursor": cursor
    });
    let response_json = serde_json::to_string(&response_value)?;
    store_idempotency_record(
        database,
        &scope,
        &idempotency_key,
        &request_hash,
        200,
        &response_json,
        now_ms,
    )
    .await?;
    json_response(&response_value, 200)
}

struct ValidatedRecoveryReceipt {
    input: RecordRecoveryReceiptRequest,
    sorted_key_ids: Vec<String>,
    key_ids_json: String,
    key_id_set_digest_hex: String,
    offline_domains_json: Option<String>,
    drill: Option<crate::cf_v2_phase1_drill::ValidatedDrill>,
}

#[expect(
    clippy::too_many_lines,
    reason = "legacy receipt validation and the additional isolated canary proof checks remain explicit"
)]
async fn validate_recovery_receipt(
    database: &D1Database,
    input: RecordRecoveryReceiptRequest,
    now_ms: u64,
) -> Result<std::result::Result<ValidatedRecoveryReceipt, Response>> {
    if !valid_v2_id(&input.receipt_id)
        || !valid_short_text(&input.archive_id, 128)
        || !valid_audit_reason(&input.audit_reason)
        || input.key_ids.is_empty()
        || input.key_ids.len() > 256
    {
        return Ok(Err(error_response(
            "invalid_recovery_receipt",
            "receipt_id, archive_id, non-empty key_ids, and audit_reason (>= 8 chars) are required",
            400,
        )?));
    }
    let mut sorted_set = BTreeSet::new();
    for key_id in &input.key_ids {
        if !sorted_set.insert(key_id.clone()) {
            return Ok(Err(error_response(
                "invalid_recovery_receipt",
                "Duplicate key_id in recovery receipt key_ids",
                400,
            )?));
        }
    }
    let sorted_key_ids: Vec<String> = sorted_set.into_iter().collect();
    let key_refs: Vec<&str> = sorted_key_ids.iter().map(String::as_str).collect();
    let Ok(key_id_set_digest_hex) = key_id_set_digest_from_parts(
        &input.archive_id,
        &input.ed25519_verify_public_key_b64,
        &key_refs,
    ) else {
        return Ok(Err(error_response(
            "invalid_recovery_receipt",
            "Invalid archive_id, ed25519_verify_public_key_b64, or 16-hex key_ids",
            400,
        )?));
    };
    let shadow = database
        .prepare("SELECT custody_domain_a,custody_domain_b FROM v2_shadow_enrollments WHERE archive_id=?1")
        .bind(&[value_string(&input.archive_id)])?
        .first::<ShadowCustody>(None)
        .await?;
    if shadow.is_some() && input.receipt_kind != RecoveryReceiptKind::KeyBackupVerifiedReceipt {
        return Ok(Err(error_response(
            "shadow_drill_authority",
            "Shadow archives require independent anchored drill receipts",
            409,
        )?));
    }
    let offline_domains_json = match input.receipt_kind {
        RecoveryReceiptKind::KeyBackupVerifiedReceipt => {
            if !validate_key_backup_fields(&input) {
                return Ok(Err(error_response(
                    "invalid_recovery_receipt",
                    "key_backup_verified_receipt requires export_bundle_sha256, offline_copy_count >= 2, and >= 2 distinct failure domains outside cloudflare and hawk",
                    400,
                )?));
            }
            Some(serde_json::to_string(&input.offline_failure_domains)?)
        }
        RecoveryReceiptKind::ApiCleanRestore | RecoveryReceiptKind::LocalDirRestore => {
            if !validate_restore_drill_fields(&input, now_ms) {
                return Ok(Err(error_response(
                    "invalid_recovery_receipt",
                    "Restore receipt requires generation_seq, sink_id, endpoint_generation, driver_revision, 64-hex roots, future expires_at_ms, and grant_id for api_clean_restore",
                    400,
                )?));
            }
            if let Err(resp) =
                verify_restore_proof_tuple(database, &input, &key_id_set_digest_hex).await?
            {
                return Ok(Err(resp));
            }
            None
        }
    };
    if let Some(custody) = shadow {
        if !verify_shadow_key_backup(database, &input, &sorted_key_ids, &custody).await? {
            return Ok(Err(error_response(
                "shadow_escrow_mismatch",
                "Shadow escrow requires the exact complete attested historical key set in both pinned offline custody domains",
                409,
            )?));
        }
    } else if let Err(resp) =
        verify_archive_keys_present(database, &input.archive_id, &sorted_key_ids).await?
    {
        return Ok(Err(resp));
    }
    let canary_restore = input.archive_id == crate::cf_v2_phase1_common::CANARY_ID
        && input.receipt_kind != RecoveryReceiptKind::KeyBackupVerifiedReceipt;
    let drill = if canary_restore {
        let Some(evidence) = input.drill_evidence.as_ref() else {
            return Ok(Err(error_response(
                "v2_canary_drill_evidence_required",
                "Independent offline and fetch provenance required",
                400,
            )?));
        };
        if input.expires_at_ms != Some(evidence.requested_expiry())
            || input.generation_seq != Some(1)
            || !input.driver_revision.as_deref().is_some_and(|s| {
                matches!(s.len(), 40 | 64)
                    && s.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
        {
            return Ok(Err(error_response(
                "v2_canary_drill_bounds",
                "Exact first generation, driver revision and 90-day drill expiry required",
                409,
            )?));
        }
        let Some(drill) = crate::cf_v2_phase1_drill::validate(
            database,
            evidence,
            input.receipt_kind.as_str(),
            input.grant_id.as_deref(),
            now_ms,
        )
        .await?
        else {
            return Ok(Err(error_response(
                "v2_canary_drill_mismatch",
                "Drill does not bind exact committed authority, independent custody and pinned fetch revisions",
                409,
            )?));
        };
        Some(drill)
    } else {
        if input.drill_evidence.is_some() {
            return Ok(Err(error_response(
                "invalid_recovery_receipt",
                "Canary drill provenance is scoped to canary restore receipts",
                400,
            )?));
        }
        None
    };
    let key_ids_json = serde_json::to_string(&sorted_key_ids)?;
    Ok(Ok(ValidatedRecoveryReceipt {
        input,
        sorted_key_ids,
        key_ids_json,
        key_id_set_digest_hex,
        offline_domains_json,
        drill,
    }))
}

#[derive(Deserialize)]
struct ShadowCustody {
    custody_domain_a: String,
    custody_domain_b: String,
}

impl ShadowCustody {
    fn matches(&self, domains: &[String]) -> bool {
        let normalized = domains
            .iter()
            .map(|d| d.trim().to_ascii_lowercase())
            .collect::<BTreeSet<_>>();
        self.custody_domain_a != self.custody_domain_b
            && normalized.contains(&self.custody_domain_a)
            && normalized.contains(&self.custody_domain_b)
    }
}

/// Shadow shares only attested key-backup receipts with legacy recovery.
/// The branch is attested-only even while a cutover is fenced, and never
/// invokes the historical-key fallback.
async fn verify_shadow_key_backup(
    database: &D1Database,
    input: &RecordRecoveryReceiptRequest,
    sorted_ids: &[String],
    custody: &ShadowCustody,
) -> Result<bool> {
    if !custody.matches(&input.offline_failure_domains)
        || input.grant_id.is_some()
        || input.driver_revision.is_some()
        || input.checkpoint_sha256.is_some()
        || input.namespace_root_sha256.is_some()
        || input.replica_root_sha256.is_some()
        || input.drill_evidence.is_some()
    {
        return Ok(false);
    }
    Ok(database.prepare("SELECT 1 AS allowed FROM crypto_keyring_cutover_state c
      WHERE c.singleton=1 AND c.mode='crypto_attested_only' AND c.attestation_issuer_pubkey_hex IS NOT NULL
        AND NOT EXISTS(SELECT 1 FROM crypto_attested_archive_keys k WHERE k.archive_id=?1
          AND (k.issuer_pubkey_hex!=c.attestation_issuer_pubkey_hex OR k.key_id NOT IN (SELECT value FROM json_each(?2))))
        AND NOT EXISTS(SELECT 1 FROM json_each(?2) id WHERE NOT EXISTS(SELECT 1 FROM crypto_attested_archive_keys k
          WHERE k.archive_id=?1 AND k.key_id=id.value AND k.issuer_pubkey_hex=c.attestation_issuer_pubkey_hex))")
        .bind(&[value_string(&input.archive_id),value_string(&serde_json::to_string(sorted_ids)?)])?
        .first::<u64>(Some("allowed")).await?.is_some())
}

async fn verify_restore_proof_tuple(
    database: &D1Database,
    input: &RecordRecoveryReceiptRequest,
    key_id_set_digest_hex: &str,
) -> Result<std::result::Result<(), Response>> {
    let proof_ok = database
        .prepare(
            "SELECT 1 AS present
               FROM archive_generations_v2 g
               JOIN replica_proofs_v2 rp
                 ON rp.dataset_id = g.dataset_id
                AND rp.generation_seq = g.generation_seq
               JOIN v2_archive_sink_inventory s
                 ON s.sink_id = rp.sink_id
                AND s.account_id = rp.account_id
                AND s.endpoint_generation = rp.endpoint_generation
              WHERE g.archive_id = ?1
                AND g.generation_seq = ?2
                AND g.state = 'committed'
                AND rp.sink_id = ?3
                AND rp.endpoint_generation = ?4
                AND rp.reserved_checkpoint_sha256 = ?5
                AND rp.namespace_root_sha256 = ?6
                AND rp.replica_root_sha256 = ?7
                AND rp.key_id_set_digest_hex = ?8",
        )
        .bind(&[
            value_string(&input.archive_id),
            value_u64(input.generation_seq.unwrap_or(0))?,
            value_string(input.sink_id.as_deref().unwrap_or_default()),
            value_string(input.endpoint_generation.as_deref().unwrap_or_default()),
            value_string(input.checkpoint_sha256.as_deref().unwrap_or_default()),
            value_string(input.namespace_root_sha256.as_deref().unwrap_or_default()),
            value_string(input.replica_root_sha256.as_deref().unwrap_or_default()),
            value_string(key_id_set_digest_hex),
        ])?
        .first::<ExistsFlagRow>(None)
        .await?
        .is_some();
    if !proof_ok {
        return Ok(Err(error_response(
            "v2_restore_receipt_proof_mismatch",
            "Restore receipt does not match an existing archive_generations_v2 and replica_proofs_v2 root/digest tuple",
            409,
        )?));
    }
    Ok(Ok(()))
}

#[derive(Deserialize)]
struct KeyringCutoverModeRow {
    mode: String,
}

async fn verify_archive_keys_present(
    database: &D1Database,
    archive_id: &str,
    sorted_key_ids: &[String],
) -> Result<std::result::Result<(), Response>> {
    let mode = database
        .prepare("SELECT mode FROM crypto_keyring_cutover_state WHERE singleton = 1")
        .first::<KeyringCutoverModeRow>(None)
        .await?
        .map_or_else(|| "legacy_only".to_owned(), |row| row.mode);

    let (query, err_code, err_msg) = match mode.as_str() {
        "cutover_fenced" => {
            return Ok(Err(error_response(
                "keyring_cutover_fenced",
                "Keyring receipt verification is fenced while K1 keyring cutover is in progress",
                409,
            )?));
        }
        "crypto_attested_only" => (
            "SELECT 1 AS present FROM crypto_attested_archive_keys
              WHERE archive_id = ?1
                AND key_id = ?2
                AND issuer_pubkey_hex = (
                    SELECT attestation_issuer_pubkey_hex
                      FROM crypto_keyring_cutover_state
                     WHERE singleton = 1
                )",
            "crypto_attested_archive_key_not_found",
            "Referenced key_id does not exist in crypto_attested_archive_keys for this archive_id",
        ),
        "legacy_only" => (
            "SELECT 1 AS present FROM archive_encryption_keys
              WHERE archive_id = ?1 AND key_id = ?2",
            "archive_encryption_key_not_found",
            "Referenced key_id does not exist in archive_encryption_keys for this archive_id",
        ),
        _ => {
            return Ok(Err(error_response(
                "invalid_keyring_cutover_state",
                "Unrecognized crypto_keyring_cutover_state mode",
                500,
            )?));
        }
    };

    for key_id in sorted_key_ids {
        let present = database
            .prepare(query)
            .bind(&[value_string(archive_id), value_string(key_id)])?
            .first::<ExistsFlagRow>(None)
            .await?
            .is_some();
        if !present {
            return Ok(Err(error_response(err_code, err_msg, 409)?));
        }
    }
    Ok(Ok(()))
}

fn validate_key_backup_fields(input: &RecordRecoveryReceiptRequest) -> bool {
    if input.generation_seq.is_some()
        || input.sink_id.is_some()
        || input.endpoint_generation.is_some()
        || input.expires_at_ms.is_some()
    {
        return false;
    }
    if !input
        .export_bundle_sha256
        .as_deref()
        .is_some_and(valid_hex64)
    {
        return false;
    }
    if input
        .offline_copy_count
        .is_none_or(|c| !(2..=100).contains(&c))
    {
        return false;
    }
    let mut domains = BTreeSet::new();
    for domain in &input.offline_failure_domains {
        let norm = domain.trim().to_ascii_lowercase();
        if norm.is_empty()
            || domain.len() > 128
            || matches!(norm.as_str(), "cloudflare" | "hawk")
            || domain.bytes().any(|b| b <= 0x1f || b == 0x7f)
        {
            return false;
        }
        domains.insert(norm);
    }
    domains.len() >= 2
}

fn validate_restore_drill_fields(input: &RecordRecoveryReceiptRequest, now_ms: u64) -> bool {
    if input.export_bundle_sha256.is_some()
        || input.offline_copy_count.is_some()
        || !input.offline_failure_domains.is_empty()
    {
        return false;
    }
    let base_ok = input
        .generation_seq
        .is_some_and(|g| g > 0 && g <= MAX_D1_SAFE_INTEGER)
        && input.sink_id.as_deref().is_some_and(valid_v2_id)
        && input
            .endpoint_generation
            .as_deref()
            .is_some_and(|v| valid_short_text(v, 128))
        && input
            .driver_revision
            .as_deref()
            .is_some_and(|v| valid_short_text(v, 128))
        && input.checkpoint_sha256.as_deref().is_some_and(valid_hex64)
        && input
            .namespace_root_sha256
            .as_deref()
            .is_some_and(valid_hex64)
        && input
            .replica_root_sha256
            .as_deref()
            .is_some_and(valid_hex64)
        && input
            .expires_at_ms
            .is_some_and(|e| e > now_ms && e <= MAX_D1_SAFE_INTEGER);
    if !base_ok {
        return false;
    }
    if input.receipt_kind == RecoveryReceiptKind::ApiCleanRestore {
        return input
            .grant_id
            .as_deref()
            .is_some_and(|g| valid_short_text(g, 128));
    }
    true
}

#[expect(
    clippy::too_many_lines,
    reason = "recovery provenance and receipt are atomically accepted with audit and replay evidence"
)]
fn build_recovery_receipt_batch(
    database: &D1Database,
    valid: &ValidatedRecoveryReceipt,
    scope: &str,
    idempotency_key: &str,
    request_hash: &str,
    response_json: &str,
    now_ms: u64,
) -> Result<Vec<worker::d1::D1PreparedStatement>> {
    let inp = &valid.input;
    let offline_count_val = match inp.offline_copy_count {
        Some(v) => value_u64(v)?,
        None => worker::wasm_bindgen::JsValue::NULL,
    };
    let gen_seq_val = match inp.generation_seq {
        Some(v) => value_u64(v)?,
        None => worker::wasm_bindgen::JsValue::NULL,
    };
    let expires_val = match inp.expires_at_ms {
        Some(v) => value_u64(v)?,
        None => worker::wasm_bindgen::JsValue::NULL,
    };
    let insert_stmt = database
        .prepare(
            "INSERT INTO recovery_verification_receipts (
                 receipt_id, receipt_kind, archive_id, key_id_set_digest_hex, key_ids_json,
                 export_bundle_sha256, offline_copy_count, offline_failure_domains_json,
                 generation_seq, sink_id, endpoint_generation, grant_id, driver_revision,
                 checkpoint_sha256, namespace_root_sha256, replica_root_sha256,
                 verified_by, audit_reason, verified_at_ms, expires_at_ms
             ) VALUES (
                 ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16,
                 'control-api-token', ?17,
                 CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                 CASE WHEN ?3='canary-v2-google-001' AND ?2 IN ('api_clean_restore','local_dir_restore')
                      THEN CAST(round(unixepoch('now','subsec') * 1000.0) AS INTEGER)+7776000000 ELSE ?18 END
             )",
        )
        .bind(&[
            value_string(&inp.receipt_id),
            value_string(inp.receipt_kind.as_str()),
            value_string(&inp.archive_id),
            value_string(&valid.key_id_set_digest_hex),
            value_string(&valid.key_ids_json),
            value_opt_string(inp.export_bundle_sha256.as_deref()),
            offline_count_val,
            value_opt_string(valid.offline_domains_json.as_deref()),
            gen_seq_val,
            value_opt_string(inp.sink_id.as_deref()),
            value_opt_string(inp.endpoint_generation.as_deref()),
            value_opt_string(inp.grant_id.as_deref()),
            value_opt_string(inp.driver_revision.as_deref()),
            value_opt_string(inp.checkpoint_sha256.as_deref()),
            value_opt_string(inp.namespace_root_sha256.as_deref()),
            value_opt_string(inp.replica_root_sha256.as_deref()),
            value_string(&inp.audit_reason),
            expires_val,
        ])?;
    let audit_id = format!(
        "audit_v2rec_{}",
        &sha256_hex(format!("{}\0{now_ms}", inp.receipt_id))[..32]
    );
    let audit_detail = serde_json::to_string(&json!({
        "receipt_kind": inp.receipt_kind.as_str(),
        "archive_id": inp.archive_id,
        "key_id_set_digest_hex": valid.key_id_set_digest_hex,
        "sink_id": inp.sink_id,
        "audit_reason": inp.audit_reason
    }))?;
    let audit_stmt = database
        .prepare(
            "INSERT INTO audit_events (
                 audit_event_id, actor, action, resource_kind, resource_id,
                 detail_json, created_at_ms
             ) VALUES (?1, 'control-api-token', 'v2_recovery_receipt_recorded',
                       'recovery_verification_receipts', ?2, ?3, ?4)",
        )
        .bind(&[
            value_string(&audit_id),
            value_string(&inp.receipt_id),
            value_string(&audit_detail),
            value_u64(now_ms)?,
        ])?;
    let idem_stmt = database
        .prepare(
            "INSERT OR IGNORE INTO idempotency_records (
                 scope, idempotency_key, request_sha256_hex, response_status,
                 response_json, created_at_ms, expires_at_ms
             ) VALUES (?1, ?2, ?3, 201, ?4, ?5, ?6)",
        )
        .bind(&[
            value_string(scope),
            value_string(idempotency_key),
            value_string(request_hash),
            value_string(response_json),
            value_u64(now_ms)?,
            value_u64(now_ms.saturating_add(IDEMPOTENCY_TTL_MS))?,
        ])?;
    let mut statements = Vec::new();
    if let (Some(drill), Some(evidence)) = (&valid.drill, &inp.drill_evidence) {
        statements.push(drill.insert(
            database,
            &inp.receipt_id,
            inp.receipt_kind.as_str(),
            evidence,
            now_ms,
        )?);
    }
    statements.extend([insert_stmt, audit_stmt, idem_stmt]);
    Ok(statements)
}

/// Append one verified recovery receipt (`key_backup_verified_receipt`,
/// `api_clean_restore`, or `local_dir_restore`) into Class C
/// `recovery_verification_receipts`, deriving `key_id_set_digest_hex`
/// server-side and checking every referenced `key_id` against
/// `archive_encryption_keys` (read-only `SELECT`).
///
/// # Errors
///
/// Returns a Workers runtime error on request, D1, or serialization failures.
#[derive(Deserialize)]
struct VerifiedAtRow {
    verified_at_ms: u64,
}

async fn load_recovery_receipt_verified_at_ms(
    database: &D1Database,
    receipt_id: &str,
) -> Result<Option<u64>> {
    let row = database
        .prepare("SELECT verified_at_ms FROM recovery_verification_receipts WHERE receipt_id = ?1")
        .bind(&[value_string(receipt_id)])?
        .first::<VerifiedAtRow>(None)
        .await?;
    Ok(row.map(|r| r.verified_at_ms))
}

/// Shadow escrow is an independent durable operation even though the key
/// backup receipt table is shared. The ordinary expiring HTTP cache cannot
/// re-authorize it. Non-key receipts never reach this helper.
async fn record_shadow_key_backup(
    database: &D1Database,
    key: &str,
    input: RecordRecoveryReceiptRequest,
) -> Result<Response> {
    use crate::cf_v2_phase1_common::shadow::{self, Operation};
    let op = Operation::new(&format!("escrow:receipt:{}", input.archive_id), key, &input)?;
    match op.replay(database).await {
        Ok(Some(replay)) => return json_response(&replay, 201),
        Ok(None) => {}
        Err(error) => return shadow::response(Err(error)),
    }
    let now = shadow::now(database).await?;
    let valid = match validate_recovery_receipt(database, input, now).await? {
        Ok(valid) => valid,
        Err(response) => return Ok(response),
    };
    let input = &valid.input;
    if input.receipt_kind != RecoveryReceiptKind::KeyBackupVerifiedReceipt {
        return error_response(
            "shadow_drill_authority",
            "Shadow requires anchored drill evidence",
            409,
        );
    }
    // Recheck the exact complete attested set at the insertion; the shared
    // receipt trigger also pins the current attestation-only cutover mode.
    let write=database.prepare("INSERT INTO recovery_verification_receipts(receipt_id,receipt_kind,archive_id,key_id_set_digest_hex,key_ids_json,
        export_bundle_sha256,offline_copy_count,offline_failure_domains_json,verified_by,audit_reason,verified_at_ms)
        SELECT ?1,'key_backup_verified_receipt',?2,?3,?4,?5,?6,?7,'control-api-token',?8,?9
        WHERE EXISTS(SELECT 1 FROM v2_shadow_enrollments e JOIN crypto_keyring_cutover_state c ON c.singleton=1
           WHERE e.archive_id=?2 AND c.mode='crypto_attested_only'
             AND e.custody_domain_a IN(SELECT lower(trim(value)) FROM json_each(?7))
             AND e.custody_domain_b IN(SELECT lower(trim(value)) FROM json_each(?7))
             AND NOT EXISTS(SELECT 1 FROM crypto_attested_archive_keys k WHERE k.archive_id=e.archive_id
               AND (k.issuer_pubkey_hex!=c.attestation_issuer_pubkey_hex OR k.key_id NOT IN(SELECT value FROM json_each(?4))))
             AND NOT EXISTS(SELECT 1 FROM json_each(?4) id WHERE NOT EXISTS(SELECT 1 FROM crypto_attested_archive_keys k
               WHERE k.archive_id=e.archive_id AND k.key_id=id.value AND k.issuer_pubkey_hex=c.attestation_issuer_pubkey_hex)))")
        .bind(&[value_string(&input.receipt_id),value_string(&input.archive_id),value_string(&valid.key_id_set_digest_hex),value_string(&valid.key_ids_json),
            value_opt_string(input.export_bundle_sha256.as_deref()),value_u64(input.offline_copy_count.unwrap_or(0))?,
            value_opt_string(valid.offline_domains_json.as_deref()),value_string(&input.audit_reason),value_u64(now)?])?;
    let result=op.complete_checked(database,&mut vec![write],"shadow_key_backup_receipt_recorded",&input.receipt_id,&input.audit_reason,now,
        json!({"recovery_verification_receipt":{"receipt_id":input.receipt_id,"receipt_kind":input.receipt_kind.as_str(),
            "archive_id":input.archive_id,"key_ids":valid.sorted_key_ids,"key_id_set_digest_hex":valid.key_id_set_digest_hex,
            "sink_id":null,"endpoint_generation":null,"verified_by":"control-api-token","verified_at_ms":now,
            "expires_at_ms":null,"audit_reason":input.audit_reason}}),Some(1)).await;
    match result {
        Ok(value) => json_response(&value, 201),
        Err(error) => shadow::response(Err(error)),
    }
}

pub async fn record_v2_recovery_receipt(
    request: &mut Request,
    database: &D1Database,
) -> Result<Response> {
    let now_ms = Date::now().as_millis();
    let scope = "v2-recovery-receipts:record";
    let (idempotency_key, input) = match read_idempotent_json::<RecordRecoveryReceiptRequest>(
        request,
        MAX_PRESET_REQUEST_BYTES,
        "invalid_recovery_receipt",
        "V2 recovery receipt payload is invalid",
    )
    .await?
    {
        Ok(value) => value,
        Err(resp) => return Ok(resp),
    };
    if database
        .prepare("SELECT enrollment_id FROM v2_shadow_enrollments WHERE archive_id=?1")
        .bind(&[value_string(&input.archive_id)])?
        .first::<String>(Some("enrollment_id"))
        .await?
        .is_some()
    {
        return record_shadow_key_backup(database, &idempotency_key, input).await;
    }
    let request_hash = sha256_hex(serde_json::to_vec(&input)?);
    if let Some(existing) = find_idempotency(database, scope, &idempotency_key).await? {
        return replay_idempotency(&existing, &request_hash);
    }
    let valid = match validate_recovery_receipt(database, input, now_ms).await? {
        Ok(v) => v,
        Err(resp) => return Ok(resp),
    };
    let inp = &valid.input;
    let response_value = json!({
        "recovery_verification_receipt": {
            "receipt_id": inp.receipt_id,
            "receipt_kind": inp.receipt_kind.as_str(),
            "archive_id": inp.archive_id,
            "key_ids": valid.sorted_key_ids,
            "key_id_set_digest_hex": valid.key_id_set_digest_hex,
            "sink_id": inp.sink_id,
            "endpoint_generation": inp.endpoint_generation,
            "verified_by": "control-api-token",
            "verified_at_ms": now_ms,
            "expires_at_ms": if valid.drill.is_some() {Some(now_ms+crate::cf_v2_phase1_drill::DRILL_VALIDITY_MS)} else {inp.expires_at_ms},
            "audit_reason": inp.audit_reason
        }
    });
    let response_json = serde_json::to_string(&response_value)?;
    let stmts = build_recovery_receipt_batch(
        database,
        &valid,
        scope,
        &idempotency_key,
        &request_hash,
        &response_json,
        now_ms,
    )?;
    if d1_compat::batch_changes(database, stmts).await.is_err() {
        return conflict_or_replay(
            database,
            scope,
            &idempotency_key,
            &request_hash,
            "v2_recovery_receipt_conflict",
            "Recovery receipt already exists or failed append-only D1 validation",
        )
        .await;
    }
    let stored_verified_at_ms = load_recovery_receipt_verified_at_ms(database, &inp.receipt_id)
        .await?
        .unwrap_or(now_ms);
    let mut final_response = response_value;
    if stored_verified_at_ms != now_ms {
        final_response["recovery_verification_receipt"]["verified_at_ms"] =
            json!(stored_verified_at_ms);
        if valid.drill.is_some() {
            final_response["recovery_verification_receipt"]["expires_at_ms"] =
                json!(stored_verified_at_ms + crate::cf_v2_phase1_drill::DRILL_VALIDITY_MS);
        }
        let final_json = serde_json::to_string(&final_response)?;
        let upd = database
            .prepare(
                "UPDATE idempotency_records
                    SET response_json = ?1
                  WHERE scope = ?2 AND idempotency_key = ?3",
            )
            .bind(&[
                value_string(&final_json),
                value_string(scope),
                value_string(&idempotency_key),
            ])?;
        let _ = d1_compat::run_changes(&upd).await?;
    }
    json_response(&final_response, 201)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shadow_escrow_requires_both_independently_pinned_domains() {
        let custody = ShadowCustody {
            custody_domain_a: "offline-one".into(),
            custody_domain_b: "offline-two".into(),
        };
        assert!(custody.matches(&[" Offline-One ".into(), "offline-two".into()]));
        assert!(!custody.matches(&["offline-one".into(), "OFFLINE-ONE".into()]));
        assert!(!custody.matches(&["offline-one".into(), "unapproved-domain".into()]));
    }

    #[test]
    fn validates_credential_health_and_key_backup_constraints() {
        assert!(CredentialAuthState::RotationOutcomeUnknown.requires_sink_system_hold());
        assert!(CredentialAuthState::ReauthorizationRequired.requires_sink_system_hold());
        assert!(!CredentialAuthState::Healthy.requires_sink_system_hold());
        assert!(!CredentialAuthState::DegradedTransient.requires_sink_system_hold());
        assert!(valid_v2_id("grant:gdrive-main:1"));
        assert!(!valid_v2_id("../escape"));
        assert!(valid_hex64(&"a".repeat(64)));
        assert!(!valid_hex64(&"A".repeat(64)));

        let bad_domains = RecordRecoveryReceiptRequest {
            receipt_id: "rcpt-1".to_owned(),
            receipt_kind: RecoveryReceiptKind::KeyBackupVerifiedReceipt,
            archive_id: "arch-1".to_owned(),
            ed25519_verify_public_key_b64: String::new(),
            key_ids: vec!["0123456789abcdef".to_owned()],
            export_bundle_sha256: Some("a".repeat(64)),
            offline_copy_count: Some(2),
            offline_failure_domains: vec!["yubikey-vault".to_owned(), "Hawk".to_owned()],
            generation_seq: None,
            sink_id: None,
            endpoint_generation: None,
            grant_id: None,
            driver_revision: None,
            checkpoint_sha256: None,
            namespace_root_sha256: None,
            replica_root_sha256: None,
            expires_at_ms: None,
            drill_evidence: None,
            audit_reason: "offline backup drill".to_owned(),
        };
        assert!(!validate_key_backup_fields(&bad_domains));

        let good_domains = RecordRecoveryReceiptRequest {
            offline_failure_domains: vec![
                "offline-usb-safe".to_owned(),
                "macbook-encrypted-dmg".to_owned(),
            ],
            ..bad_domains
        };
        assert!(validate_key_backup_fields(&good_domains));
    }
}
