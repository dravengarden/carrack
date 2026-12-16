//! Operator-authenticated HTTP handlers for Cloudflare backup data-plane
//! keyring cutover (`K1`/`K2`), sink refresh interlocks (`K3`/`K4`), and
//! periodic cost/performance rollups & graded drift alerts (`B4`/`B5`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use carrack_backup_contract::dataset_policy::RetrospectiveScope;
use carrack_backup_pack::{
    ArchiveKeyStatus, CryptoKeyAttestation, WrappedKeyOrigin, key_id_set_digest_from_parts,
};
use carrack_cf_data_plane::attempt_grant::{
    AttemptGrantPayload, ENV_CONTROL_GRANT_SIGNING_KEY_HEX, SignedAttemptGrant, sign_attempt_grant,
    signed_attempt_grant_digest_hex, valid_v2_attempt_key, valid_v2_staging_key,
};
use carrack_cf_data_plane::auth::{
    decode_p256_signing_key_hex, decode_p256_verifying_key_hex, valid_archive_id,
};
use carrack_cf_data_plane::crypto_keyring_attestation::{
    SignedKeyRetirementEvent, SignedKeyringAnchor, sign_keyring_anchor, verify_key_retirement_event,
};
use carrack_cf_data_plane::sink_byte_movers::SinkProviderKind;
use carrack_cf_data_plane::sink_receipt::{
    SignedRefreshPromotionProof, verify_refresh_promotion_proof,
};
use futures_util::StreamExt as _;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use worker::d1::{D1Database, D1PreparedStatement};
use worker::wasm_bindgen::JsValue;
use worker::{Env, Method, Request, Response, Result};

use crate::cf_cost_perf_observability::{
    CloudflarePricingSchedule, CostPerfBaseline, CostPerfDriftAlert, DriftAlertSeverity,
    GraphQlBillingMeters, RollupCadence, compute_cost_perf_rollup, evaluate_cost_perf_drift_alerts,
};
use crate::cf_v2_phase1_common::{self as phase1, CANARY_ID};
use crate::cf_v2_rollout_budget::{self as budget, Charge, RolloutMeters};
use crate::crypto_keyring_cutover::{KeyringCutoverMode, verify_crypto_key_attestation};
use crate::d1_compat;
use crate::dataset_policy_support::{
    MAX_PRESET_REQUEST_BYTES, json_response, value_opt_string, value_string, value_u64,
};
use crate::http::{CfDataPlaneOperatorRoute, error_response, valid_colon_control_id};
use crate::observability;

const DEFAULT_ROLLUP_RETENTION_MS: u64 = 180 * 86_400_000;
const COST_PERF_ALERT_RESOURCE_KIND: &str = "cf_data_plane_cost_perf";

fn valid_hex_exact(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn valid_non_empty_text(value: &str, max_bytes: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max_bytes && !value.as_bytes().contains(&0)
}

fn value_opt_u64(value: Option<u64>) -> Result<JsValue> {
    match value {
        Some(n) => value_u64(n),
        None => Ok(JsValue::NULL),
    }
}

fn value_f64(value: f64) -> Result<JsValue> {
    if !value.is_finite() || value < 0.0 {
        return Err(worker::Error::RustError(
            "D1 numeric value must be finite and non-negative".to_owned(),
        ));
    }
    Ok(JsValue::from_f64(value))
}

async fn read_json_body<T: serde::de::DeserializeOwned>(
    request: &mut Request,
) -> std::result::Result<T, Response> {
    let Ok(mut stream) = request.stream() else {
        return Err(
            error_response("invalid_body", "Could not open request body stream", 400)
                .expect("error response"),
        );
    };
    let mut buf = Vec::new();
    while let Some(chunk_res) = stream.next().await {
        let Ok(chunk) = chunk_res else {
            return Err(
                error_response("invalid_body", "Failed reading request body stream", 400)
                    .expect("error response"),
            );
        };
        if buf.len().saturating_add(chunk.len()) > MAX_PRESET_REQUEST_BYTES {
            return Err(
                error_response("body_too_large", "Request body exceeds maximum size", 413)
                    .expect("error response"),
            );
        }
        buf.extend_from_slice(&chunk);
    }
    serde_json::from_slice::<T>(&buf).map_err(|_| {
        error_response("invalid_json", "Request body is not valid JSON", 400)
            .expect("error response")
    })
}

fn d1_mutation_error(error: &worker::Error) -> Response {
    let message = error.to_string();
    let status = if message.contains("UNIQUE constraint")
        || message.contains("PRIMARY KEY")
        || message.contains("FOREIGN KEY")
        || message.contains("violates")
        || message.contains("forbidden")
        || message.contains("requires")
        || message.contains("fenced")
        || message.contains("must start")
        || message.contains("attempt_already_exists_cannot_replace")
        || message.contains("publication_winner_already_exists")
    {
        409
    } else {
        500
    };
    let code = if status == 409 {
        "state_constraint_conflict"
    } else {
        "d1_mutation_failed"
    };
    error_response(code, &message, status).expect("error response")
}

/// Dispatch operator-only keyring cutover, refresh interlock, and cost/perf
/// rollup routes.
///
/// # Errors
///
/// Returns a Worker runtime error only on unrecoverable I/O or D1 binding failures.
#[expect(
    clippy::too_many_lines,
    reason = "explicit method and authorization route dispatch"
)]
pub async fn handle_operator_ops_route(
    request: &mut Request,
    env: &Env,
    database: &D1Database,
    route: CfDataPlaneOperatorRoute<'_>,
    now_ms: u64,
) -> Result<Response> {
    match (request.method(), route) {
        (Method::Get, CfDataPlaneOperatorRoute::GoogleMigrationProfile) => {
            crate::cf_v2_generation_reservation::profile(request, database).await
        }
        (Method::Post, CfDataPlaneOperatorRoute::ReserveCanaryGeneration) => {
            crate::cf_v2_generation_reservation::reserve(request, env, database).await
        }
        (Method::Get, CfDataPlaneOperatorRoute::RolloutBudget) => {
            crate::cf_v2_rollout_budget::report(database, env).await
        }
        (Method::Post, CfDataPlaneOperatorRoute::RecordRolloutBudgetStop) => error_response(
            "permanent_budget_stop_disabled",
            "Use recoverable admission holds; permanent stops are not written",
            410,
        ),
        (Method::Post, CfDataPlaneOperatorRoute::ReconcileRolloutBudget) => {
            crate::cf_v2_rollout_budget::reconcile(request, database, env, now_ms).await
        }
        (Method::Post, CfDataPlaneOperatorRoute::OpenAdmissionHold) => {
            crate::cf_v2_rollout_budget::operator_open(request, database, now_ms).await
        }
        (Method::Post, CfDataPlaneOperatorRoute::ClearAdmissionHold) => {
            crate::cf_v2_rollout_budget::operator_clear(request, database, env, now_ms).await
        }
        (Method::Get, CfDataPlaneOperatorRoute::GetCanaryCapability) => {
            crate::cf_v2_phase1_identity::get_canary_capability(env, database).await
        }
        (Method::Post, CfDataPlaneOperatorRoute::EnableCanaryCapability) => {
            crate::cf_v2_phase1_identity::enable_canary_capability(request, env, database, now_ms)
                .await
        }
        (Method::Post, CfDataPlaneOperatorRoute::BootstrapCanaryIdentity) => {
            crate::cf_v2_phase1_identity::bootstrap(request, env, database, now_ms).await
        }
        (
            Method::Post,
            CfDataPlaneOperatorRoute::OpenCanaryStagingTask {
                dataset_id,
                generation_seq,
            },
        ) => {
            crate::cf_v2_phase1_identity::open_staging_task(
                request,
                env,
                database,
                dataset_id,
                generation_seq,
                now_ms,
            )
            .await
        }
        (Method::Get, CfDataPlaneOperatorRoute::RegisterAttestedKey) => {
            crate::cf_v2_phase1_identity::get_attested_keys(request, env, database).await
        }
        (
            Method::Post,
            CfDataPlaneOperatorRoute::FreezeCanaryPlan {
                dataset_id,
                generation_seq,
            },
        ) => {
            crate::cf_v2_phase1_generation::freeze_plan(
                request,
                env,
                database,
                dataset_id,
                generation_seq,
                now_ms,
            )
            .await
        }
        (
            Method::Post,
            CfDataPlaneOperatorRoute::CommitCanaryGeneration {
                dataset_id,
                generation_seq,
            },
        ) => {
            crate::cf_v2_phase1_generation::commit_generation(
                request,
                env,
                database,
                dataset_id,
                generation_seq,
            )
            .await
        }
        (
            Method::Get,
            CfDataPlaneOperatorRoute::CanaryRestoreAuthority {
                dataset_id,
                generation_seq,
            },
        ) => {
            crate::cf_v2_phase1_generation::restore_authority(
                env,
                database,
                dataset_id,
                generation_seq,
            )
            .await
        }
        (
            Method::Get,
            CfDataPlaneOperatorRoute::CanaryGenerationStatus {
                dataset_id,
                generation_seq,
            },
        ) => {
            crate::cf_v2_phase1_generation::generation_status(
                env,
                database,
                dataset_id,
                generation_seq,
            )
            .await
        }
        (Method::Post, CfDataPlaneOperatorRoute::KeyringAudits) => {
            crate::cf_v2_phase1_identity::post_keyring_audit(request, env, database, now_ms).await
        }
        (Method::Get, CfDataPlaneOperatorRoute::Scrubs) => {
            crate::cf_v2_phase1_scrub::list(request, env, database, now_ms).await
        }
        (Method::Post, CfDataPlaneOperatorRoute::IssueScrub) => {
            crate::cf_v2_phase1_scrub::issue(request, env, database, now_ms).await
        }
        (Method::Post, CfDataPlaneOperatorRoute::ScrubResult { scrub_id }) => {
            crate::cf_v2_phase1_scrub::result(request, database, scrub_id, now_ms).await
        }
        (Method::Post, CfDataPlaneOperatorRoute::ScrubInconclusive { scrub_id }) => {
            crate::cf_v2_phase1_scrub::inconclusive(request, database, scrub_id, now_ms).await
        }
        (Method::Get, CfDataPlaneOperatorRoute::TempRetirementStatus) => {
            crate::cf_v2_phase1_retirement::status(env, database).await
        }
        (Method::Post, CfDataPlaneOperatorRoute::TempRetirementInitialize) => {
            crate::cf_v2_phase1_retirement::initialize(request, env, database, now_ms).await
        }
        (Method::Post, CfDataPlaneOperatorRoute::TempRetirementDisarm) => {
            crate::cf_v2_phase1_retirement::disarm(request, env, database, now_ms).await
        }
        (Method::Post, CfDataPlaneOperatorRoute::TempRetirementReconcile) => {
            crate::cf_v2_phase1_retirement::recover_absence(request, env, database, now_ms).await
        }
        (Method::Post, CfDataPlaneOperatorRoute::TempRetirementRearm) => {
            crate::cf_v2_phase1_retirement::rearm(request, env, database, now_ms).await
        }
        (Method::Post, CfDataPlaneOperatorRoute::TempResolveQuarantine { attempt_id }) => {
            crate::cf_v2_phase1_retirement::resolve_quarantine(
                request, env, database, attempt_id, now_ms,
            )
            .await
        }
        (Method::Post, CfDataPlaneOperatorRoute::TempAbandonStarted { attempt_id }) => {
            crate::cf_v2_phase1_retirement::abandon_started(
                request, env, database, attempt_id, now_ms,
            )
            .await
        }
        (Method::Post, CfDataPlaneOperatorRoute::TempUnretire { attempt_id }) => {
            crate::cf_v2_phase1_retirement::unretire(request, database, attempt_id, now_ms).await
        }
        (Method::Get, CfDataPlaneOperatorRoute::KeyringCutoverState) => {
            get_keyring_cutover(database).await
        }
        (Method::Post, CfDataPlaneOperatorRoute::TransitionKeyringCutover) => {
            transition_keyring_cutover(request, database, now_ms).await
        }
        (Method::Post, CfDataPlaneOperatorRoute::RegisterAttestedKey) => {
            register_attested_key(request, database).await
        }
        (Method::Post, CfDataPlaneOperatorRoute::RetireAttestedKey) => {
            retire_attested_key(request, database).await
        }
        (Method::Get, CfDataPlaneOperatorRoute::RefreshInterlocksCollection) => {
            list_refresh_interlocks(request, database).await
        }
        (Method::Post, CfDataPlaneOperatorRoute::RefreshInterlocksCollection) => {
            create_refresh_interlock(request, env, database, now_ms).await
        }
        (Method::Get, CfDataPlaneOperatorRoute::RefreshInterlockResource { refresh_op_id }) => {
            get_refresh_interlock(database, refresh_op_id).await
        }
        (Method::Post, CfDataPlaneOperatorRoute::TransitionRefreshInterlock { refresh_op_id }) => {
            transition_refresh_interlock(request, env, database, refresh_op_id, now_ms).await
        }
        (Method::Post, CfDataPlaneOperatorRoute::IssueAttemptGrant) => {
            issue_attempt_grant(request, env, database, now_ms).await
        }
        (Method::Post, CfDataPlaneOperatorRoute::IssueKeyringAnchor) => {
            issue_keyring_anchor(request, env, database, now_ms).await
        }
        (Method::Get, CfDataPlaneOperatorRoute::CostPerfRollupsCollection) => {
            list_cost_perf_rollups(request, database).await
        }
        (Method::Post, CfDataPlaneOperatorRoute::EvaluateCostPerfRollup) => {
            evaluate_cost_perf_rollup(request, env, database, now_ms).await
        }
        _ => error_response("method_not_allowed", "Method is not allowed for route", 405),
    }
}

// ============================================================================
// Keyring Cutover Handlers (K1, K2) — zero key material ever touches D1
// ============================================================================

#[derive(Deserialize, Serialize)]
struct KeyringCutoverRow {
    mode: String,
    cutover_epoch: u64,
    attestation_issuer_pubkey_hex: Option<String>,
    rebind_verified_at_ms: Option<u64>,
    rebound_legacy_key_count: u64,
    rebound_key_id_set_digest_hex: Option<String>,
    updated_at_ms: u64,
}

#[derive(Deserialize)]
struct CountRow {
    total: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TransitionKeyringCutoverRequest {
    target_mode: String,
    expected_cutover_epoch: u64,
    #[serde(default)]
    attestation_issuer_pubkey_hex: Option<String>,
    #[serde(default)]
    rebind_verified_at_ms: Option<u64>,
    #[serde(default)]
    rebound_legacy_key_count: Option<u64>,
    #[serde(default)]
    rebound_key_id_set_digest_hex: Option<String>,
    /// Operator-only recovery flag allowing replacement of a demonstrably unusable malformed
    /// legacy `attestation_issuer_pubkey_hex` persisted by pre-0122 Control (which checked only
    /// 66-hex syntax without P-256 curve validation). Strictly rejected whenever the persisted
    /// key is already valid P-256, `mode == crypto_attested_only`, `target_mode != current.mode`,
    /// any attested key / tracked seal grant already exists, or no unexpired out-of-band
    /// approval in `crypto_keyring_issuer_recovery_authorizations` matches (`R12-M6`, `R13-H3`).
    #[serde(default)]
    repair_malformed_legacy_issuer: bool,
    /// Mandatory out-of-band approval reference minted by
    /// `POST /api/v1/v2-cf-data-plane/keyring-cutover/malformed-issuer-recovery:approve`
    /// (`DATASET_POLICY_APPROVAL_TOKEN`) when `repair_malformed_legacy_issuer == true` (`R13-H3`).
    #[serde(default)]
    recovery_approval_ref: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApproveMalformedKeyringIssuerRecoveryRequest {
    approval_ref: String,
    expected_cutover_epoch: u64,
    replacement_issuer_pubkey_hex: String,
    approved_by: String,
    audit_reason: String,
    #[serde(default)]
    ttl_ms: Option<u64>,
}

#[derive(Deserialize)]
struct MalformedIssuerRecoveryAuthRow {
    approval_ref: String,
    expires_at_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterAttestedKeyRequest {
    archive_id: String,
    key_id: String,
    status: ArchiveKeyStatus,
    created_at_ms: u64,
    attested_at_ms: u64,
    key_origin: WrappedKeyOrigin,
    issuer_pubkey_hex: String,
    attestation_signature_hex: String,
}

async fn get_keyring_cutover(database: &D1Database) -> Result<Response> {
    let state = database
        .prepare(
            "SELECT mode, cutover_epoch, attestation_issuer_pubkey_hex,
                    rebind_verified_at_ms, rebound_legacy_key_count,
                    rebound_key_id_set_digest_hex, updated_at_ms
               FROM crypto_keyring_cutover_state
              WHERE singleton = 1",
        )
        .first::<KeyringCutoverRow>(None)
        .await?;
    let attestation_issuer_pubkey_valid_p256 = state
        .as_ref()
        .and_then(|s| s.attestation_issuer_pubkey_hex.as_deref())
        .map(|pk| decode_p256_verifying_key_hex(pk).is_ok());
    let legacy_key_count = database
        .prepare("SELECT COUNT(*) AS total FROM archive_encryption_keys")
        .first::<CountRow>(None)
        .await?
        .map_or(0, |r| r.total);
    let attested_key_count = database
        .prepare("SELECT COUNT(*) AS total FROM crypto_attested_archive_keys")
        .first::<CountRow>(None)
        .await?
        .map_or(0, |r| r.total);

    json_response(
        &json!({
            "cutover_state": state,
            "attestation_issuer_pubkey_valid_p256": attestation_issuer_pubkey_valid_p256,
            "legacy_key_count": legacy_key_count,
            "attested_key_count": attested_key_count,
        }),
        200,
    )
}

const DEFAULT_RECOVERY_APPROVAL_TTL_MS: u64 = 900_000;
const MIN_RECOVERY_APPROVAL_TTL_MS: u64 = 60_000;
const MAX_RECOVERY_APPROVAL_TTL_MS: u64 = 3_600_000;

fn valid_approval_text_field(raw: &str, min_trimmed_len: usize, max_bytes: usize) -> bool {
    let trimmed = raw.trim();
    trimmed.len() >= min_trimmed_len
        && raw.len() <= max_bytes
        && !raw.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
}

/// Out-of-band approval handler (`POST /api/v1/v2-cf-data-plane/keyring-cutover/malformed-issuer-recovery:approve`),
/// authenticated strictly via `DATASET_POLICY_APPROVAL_TOKEN` (`R13-H3`).
///
/// Verifies that the persisted `crypto_keyring_cutover_state.attestation_issuer_pubkey_hex`
/// actually fails compressed SEC1 P-256 curve decoding, that `replacement_issuer_pubkey_hex`
/// decodes to a valid P-256 curve point, and that zero attested keys or `crypto_seal_encrypt`
/// attempt grants exist before recording a short-lived immutable row in Class C
/// `crypto_keyring_issuer_recovery_authorizations`.
#[expect(
    clippy::too_many_lines,
    reason = "validates out-of-band approval inputs, verifies persisted issuer is genuinely off-curve P-256, checks zero attested keys/grants, and records immutable Class C authorization"
)]
pub(crate) async fn approve_malformed_keyring_issuer_recovery(
    request: &mut Request,
    database: &D1Database,
    now_ms: u64,
) -> Result<Response> {
    let payload: ApproveMalformedKeyringIssuerRecoveryRequest = match read_json_body(request).await
    {
        Ok(p) => p,
        Err(resp) => return Ok(resp),
    };
    let approval_ref = payload.approval_ref.trim();
    if !valid_approval_text_field(&payload.approval_ref, 1, 256)
        || approval_ref != payload.approval_ref
    {
        return error_response(
            "invalid_approval_ref",
            "approval_ref must be trimmed printable ASCII (1..=256 bytes)",
            400,
        );
    }
    let approved_by = payload.approved_by.trim();
    if !valid_approval_text_field(&payload.approved_by, 1, 256)
        || approved_by != payload.approved_by
        || approved_by == "control-api-token"
    {
        return error_response(
            "invalid_approved_by",
            "approved_by must identify an out-of-band approver distinct from control-api-token",
            400,
        );
    }
    if !valid_approval_text_field(&payload.audit_reason, 8, 512) {
        return error_response(
            "invalid_audit_reason",
            "audit_reason must be printable ASCII (8..=512 bytes)",
            400,
        );
    }
    if decode_p256_verifying_key_hex(&payload.replacement_issuer_pubkey_hex).is_err() {
        return error_response(
            "invalid_issuer_pubkey",
            "replacement_issuer_pubkey_hex must be a valid 66 lowercase hex compressed SEC1 P-256 public key",
            400,
        );
    }
    let Some(current) = database
        .prepare(
            "SELECT mode, cutover_epoch, attestation_issuer_pubkey_hex,
                    rebind_verified_at_ms, rebound_legacy_key_count,
                    rebound_key_id_set_digest_hex, updated_at_ms
               FROM crypto_keyring_cutover_state
              WHERE singleton = 1",
        )
        .first::<KeyringCutoverRow>(None)
        .await?
    else {
        return error_response(
            "cutover_state_missing",
            "crypto_keyring_cutover_state singleton row is missing",
            500,
        );
    };
    if current.cutover_epoch != payload.expected_cutover_epoch {
        return error_response(
            "cutover_epoch_conflict",
            "expected_cutover_epoch does not match current crypto_keyring_cutover_state",
            409,
        );
    }
    if current.mode == "crypto_attested_only" {
        return error_response(
            "invalid_malformed_issuer_recovery",
            "Cannot approve malformed issuer recovery once crypto_attested_only has been reached",
            409,
        );
    }
    let Some(malformed_old) = current.attestation_issuer_pubkey_hex.as_deref() else {
        return error_response(
            "no_persisted_issuer_to_repair",
            "No persisted attestation_issuer_pubkey_hex exists to repair",
            409,
        );
    };
    if decode_p256_verifying_key_hex(malformed_old).is_ok() {
        return error_response(
            "issuer_pubkey_already_valid",
            "Persisted attestation_issuer_pubkey_hex is already a valid compressed SEC1 P-256 public key; immutable issuer pin cannot be replaced",
            409,
        );
    }
    let attested_under_old = database
        .prepare(
            "SELECT COUNT(*) AS total
               FROM crypto_attested_archive_keys
              WHERE issuer_pubkey_hex = ?1",
        )
        .bind(&[value_string(malformed_old)])?
        .first::<CountRow>(None)
        .await?
        .map_or(0, |r| r.total);
    if attested_under_old > 0 {
        return error_response(
            "malformed_issuer_has_attested_keys",
            "Cannot approve issuer recovery while crypto_attested_archive_keys references the persisted issuer",
            409,
        );
    }
    let existing_seal_grants = database
        .prepare(
            "SELECT COUNT(*) AS total
               FROM v2_attempt_grants
              WHERE grant_operation = 'crypto_seal_encrypt'",
        )
        .first::<CountRow>(None)
        .await?
        .map_or(0, |r| r.total);
    if existing_seal_grants > 0 {
        return error_response(
            "malformed_issuer_has_seal_grants",
            "Cannot approve issuer recovery after post-0122 crypto_seal_encrypt grants have been issued",
            409,
        );
    }
    let ttl_ms = payload
        .ttl_ms
        .unwrap_or(DEFAULT_RECOVERY_APPROVAL_TTL_MS)
        .clamp(MIN_RECOVERY_APPROVAL_TTL_MS, MAX_RECOVERY_APPROVAL_TTL_MS);
    let approved_at_ms = now_ms.max(1);
    let expires_at_ms = approved_at_ms.saturating_add(ttl_ms);

    let insert_stmt = database
        .prepare(
            "INSERT INTO crypto_keyring_issuer_recovery_authorizations (
                 approval_ref, expected_cutover_epoch, malformed_issuer_pubkey_hex,
                 replacement_issuer_pubkey_hex, approved_by, audit_reason,
                 approved_at_ms, expires_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )
        .bind(&[
            value_string(approval_ref),
            value_u64(payload.expected_cutover_epoch)?,
            value_string(malformed_old),
            value_string(&payload.replacement_issuer_pubkey_hex),
            value_string(approved_by),
            value_string(&payload.audit_reason),
            value_u64(approved_at_ms)?,
            value_u64(expires_at_ms)?,
        ])?;
    if let Err(err) = insert_stmt.run().await {
        return Ok(d1_mutation_error(&err));
    }
    json_response(
        &json!({
            "approval_ref": approval_ref,
            "expected_cutover_epoch": payload.expected_cutover_epoch,
            "malformed_issuer_pubkey_hex": malformed_old,
            "replacement_issuer_pubkey_hex": payload.replacement_issuer_pubkey_hex,
            "approved_by": approved_by,
            "approved_at_ms": approved_at_ms,
            "expires_at_ms": expires_at_ms,
        }),
        201,
    )
}

#[expect(
    clippy::too_many_lines,
    reason = "validates cutover mode, issuer key, CAS epoch, out-of-band approved malformed-legacy-issuer recovery, and applies guarded D1 update"
)]
async fn transition_keyring_cutover(
    request: &mut Request,
    database: &D1Database,
    now_ms: u64,
) -> Result<Response> {
    let payload: TransitionKeyringCutoverRequest = match read_json_body(request).await {
        Ok(p) => p,
        Err(resp) => return Ok(resp),
    };
    let Some(target_mode) = KeyringCutoverMode::parse(&payload.target_mode) else {
        return error_response(
            "invalid_cutover_mode",
            "target_mode must be legacy_only, cutover_fenced, or crypto_attested_only",
            400,
        );
    };
    // R10-M1: Decode the compressed SEC1 P-256 curve point BEFORE permanently pinning it!
    if let Some(pubkey) = payload.attestation_issuer_pubkey_hex.as_deref()
        && decode_p256_verifying_key_hex(pubkey).is_err()
    {
        return error_response(
            "invalid_issuer_pubkey",
            "attestation_issuer_pubkey_hex must be a valid 66 lowercase hex compressed SEC1 P-256 public key",
            400,
        );
    }
    if let Some(digest) = payload.rebound_key_id_set_digest_hex.as_deref()
        && !valid_hex_exact(digest, 64)
    {
        return error_response(
            "invalid_rebind_digest",
            "rebound_key_id_set_digest_hex must be 64 lowercase hex chars",
            400,
        );
    }
    let Some(current) = database
        .prepare(
            "SELECT mode, cutover_epoch, attestation_issuer_pubkey_hex,
                    rebind_verified_at_ms, rebound_legacy_key_count,
                    rebound_key_id_set_digest_hex, updated_at_ms
               FROM crypto_keyring_cutover_state
              WHERE singleton = 1",
        )
        .first::<KeyringCutoverRow>(None)
        .await?
    else {
        return error_response(
            "cutover_state_missing",
            "crypto_keyring_cutover_state singleton is missing",
            500,
        );
    };
    if current.cutover_epoch != payload.expected_cutover_epoch {
        return error_response(
            "cutover_epoch_mismatch",
            "expected_cutover_epoch does not match current D1 cutover_epoch",
            409,
        );
    }
    let next_epoch = current.cutover_epoch.saturating_add(1);
    // R11-M5 + R12-M6: Decode the effective `next_issuer` (supplied OR inherited persisted pin)
    // BEFORE committing ANY transition. If a malformed legacy off-curve pin is persisted, require
    // explicit mode-preserving audited recovery (`repair_malformed_legacy_issuer: true`).
    let (next_issuer, repairing_malformed_old) = match resolve_effective_cutover_issuer(
        payload.attestation_issuer_pubkey_hex.as_deref(),
        current.attestation_issuer_pubkey_hex.as_deref(),
        payload.repair_malformed_legacy_issuer,
    ) {
        Ok(v) => v,
        Err((code, msg, status)) => return error_response(code, msg, status),
    };
    if let Some(malformed_old) = repairing_malformed_old {
        if current.mode == "crypto_attested_only" || target_mode.as_str() != current.mode {
            return error_response(
                "invalid_malformed_issuer_recovery",
                "Malformed legacy issuer recovery must preserve the current pre-cutover mode (legacy_only or cutover_fenced)",
                409,
            );
        }
        let Some(recovery_approval_ref) = payload
            .recovery_approval_ref
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return error_response(
                "missing_recovery_approval_ref",
                "Malformed legacy issuer recovery requires an out-of-band recovery_approval_ref from malformed-issuer-recovery:approve",
                400,
            );
        };
        let attested_under_old = database
            .prepare(
                "SELECT COUNT(*) AS total
                   FROM crypto_attested_archive_keys
                  WHERE issuer_pubkey_hex = ?1",
            )
            .bind(&[value_string(malformed_old)])?
            .first::<CountRow>(None)
            .await?
            .map_or(0, |r| r.total);
        if attested_under_old > 0 {
            return error_response(
                "malformed_issuer_has_attested_keys",
                "Cannot replace persisted issuer key while crypto_attested_archive_keys references it",
                409,
            );
        }
        let Some(replacement_pk) = next_issuer else {
            return error_response(
                "invalid_issuer_pubkey",
                "Malformed legacy issuer recovery requires a valid replacement attestation_issuer_pubkey_hex",
                400,
            );
        };
        // R13-H3: Verify an unexpired out-of-band approval in Class C
        // `crypto_keyring_issuer_recovery_authorizations` (also independently enforced by D1's
        // `crypto_keyring_cutover_state_fsm_guard` trigger against live D1 clock!).
        let Some(auth_row) = database
            .prepare(
                "SELECT approval_ref, expires_at_ms
                   FROM crypto_keyring_issuer_recovery_authorizations
                  WHERE approval_ref = ?1
                    AND expected_cutover_epoch = ?2
                    AND malformed_issuer_pubkey_hex = ?3
                    AND replacement_issuer_pubkey_hex = ?4",
            )
            .bind(&[
                value_string(recovery_approval_ref),
                value_u64(payload.expected_cutover_epoch)?,
                value_string(malformed_old),
                value_string(replacement_pk),
            ])?
            .first::<MalformedIssuerRecoveryAuthRow>(None)
            .await?
        else {
            return error_response(
                "recovery_approval_invalid_or_expired",
                "No matching out-of-band malformed issuer recovery approval exists for this cutover epoch and issuer pair",
                409,
            );
        };
        if auth_row.expires_at_ms <= now_ms {
            return error_response(
                "recovery_approval_invalid_or_expired",
                "Out-of-band malformed issuer recovery approval has expired",
                409,
            );
        }
        let dedupe_key = format!(
            "keyring_malformed_issuer_recovery:{}:{malformed_old}->{replacement_pk}",
            current.cutover_epoch
        );
        let alert_id = format!("alert-keyring-issuer-repair-{}", current.cutover_epoch);
        let detail_json = serde_json::to_string(&json!({
            "approval_ref": auth_row.approval_ref,
            "cutover_epoch": current.cutover_epoch,
            "mode": current.mode,
            "malformed_legacy_issuer_pubkey_hex": malformed_old,
            "replacement_issuer_pubkey_hex": replacement_pk,
            "repaired_at_ms": now_ms,
        }))?;
        let insert_audit = database
            .prepare(
                "INSERT INTO control_alerts (
                     alert_id, alert_kind, severity, resource_kind, resource_id,
                     resource_generation, resource_revision, dedupe_key, state,
                     detail_json, first_observed_at_ms, last_observed_at_ms,
                     acknowledged_at_ms, acknowledged_by, acknowledgement_reason,
                     resolved_at_ms
                 )
                 SELECT ?1, 'crypto_keyring_malformed_issuer_recovered', 'warning',
                        'crypto_keyring_cutover', 'singleton', NULL, ?2, ?3, 'resolved',
                        ?4, ?5, ?5, NULL, NULL, NULL, ?5
                  WHERE EXISTS (
                            SELECT 1 FROM crypto_keyring_cutover_state c
                             WHERE c.singleton = 1
                               AND c.cutover_epoch = ?6
                               AND c.mode = ?7
                               AND c.attestation_issuer_pubkey_hex = ?8
                        )
                    AND EXISTS (
                            SELECT 1 FROM crypto_keyring_issuer_recovery_authorizations auth
                             WHERE auth.approval_ref = ?9
                               AND auth.expected_cutover_epoch = ?6
                               AND auth.malformed_issuer_pubkey_hex = ?8
                               AND auth.replacement_issuer_pubkey_hex = ?10
                               AND auth.expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
                        )",
            )
            .bind(&[
                value_string(&alert_id),
                value_u64(next_epoch)?,
                value_string(&dedupe_key),
                value_string(&detail_json),
                value_u64(now_ms)?,
                value_u64(payload.expected_cutover_epoch)?,
                value_string(&current.mode),
                value_string(malformed_old),
                value_string(recovery_approval_ref),
                value_string(replacement_pk),
            ])?;
        let update_cutover = database
            .prepare(
                "UPDATE crypto_keyring_cutover_state
                    SET mode = ?1,
                        cutover_epoch = ?2,
                        attestation_issuer_pubkey_hex = ?3,
                        updated_at_ms = ?4
                  WHERE singleton = 1
                    AND cutover_epoch = ?5
                    AND mode = ?1
                    AND attestation_issuer_pubkey_hex = ?6
                    AND EXISTS (
                        SELECT 1 FROM crypto_keyring_issuer_recovery_authorizations auth
                         WHERE auth.approval_ref = ?7
                           AND auth.expected_cutover_epoch = ?5
                           AND auth.malformed_issuer_pubkey_hex = ?6
                           AND auth.replacement_issuer_pubkey_hex = ?3
                           AND auth.expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
                    )",
            )
            .bind(&[
                value_string(&current.mode),
                value_u64(next_epoch)?,
                value_string(replacement_pk),
                value_u64(now_ms)?,
                value_u64(payload.expected_cutover_epoch)?,
                value_string(malformed_old),
                value_string(recovery_approval_ref),
            ])?;
        let changes_vec =
            match crate::d1_compat::batch_changes(database, vec![insert_audit, update_cutover])
                .await
            {
                Ok(v) => v,
                Err(err) => return Ok(d1_mutation_error(&err)),
            };
        let changes = changes_vec.get(1).copied().unwrap_or(0);
        if changes == 0 {
            return error_response(
                "cutover_epoch_conflict",
                "Concurrent keyring cutover state update detected during malformed issuer recovery",
                409,
            );
        }
        return get_keyring_cutover(database).await;
    }
    let next_rebind_ts = payload
        .rebind_verified_at_ms
        .or(current.rebind_verified_at_ms);
    let next_rebind_count = payload
        .rebound_legacy_key_count
        .unwrap_or(current.rebound_legacy_key_count);
    let next_rebind_digest = payload
        .rebound_key_id_set_digest_hex
        .as_deref()
        .or(current.rebound_key_id_set_digest_hex.as_deref());

    let stmt = database
        .prepare(
            "UPDATE crypto_keyring_cutover_state
                SET mode = ?1,
                    cutover_epoch = ?2,
                    attestation_issuer_pubkey_hex = ?3,
                    rebind_verified_at_ms = ?4,
                    rebound_legacy_key_count = ?5,
                    rebound_key_id_set_digest_hex = ?6,
                    updated_at_ms = ?7
              WHERE singleton = 1
                AND cutover_epoch = ?8",
        )
        .bind(&[
            value_string(target_mode.as_str()),
            value_u64(next_epoch)?,
            value_opt_string(next_issuer),
            value_opt_u64(next_rebind_ts)?,
            value_u64(next_rebind_count)?,
            value_opt_string(next_rebind_digest),
            value_u64(now_ms)?,
            value_u64(payload.expected_cutover_epoch)?,
        ])?;
    let changes = match d1_compat::run_changes(&stmt).await {
        Ok(changes) => changes,
        Err(err) => return Ok(d1_mutation_error(&err)),
    };
    if changes == 0 {
        return error_response(
            "cutover_epoch_conflict",
            "Concurrent keyring cutover state update detected",
            409,
        );
    }
    get_keyring_cutover(database).await
}

async fn register_attested_key(request: &mut Request, database: &D1Database) -> Result<Response> {
    let payload: RegisterAttestedKeyRequest = match read_json_body(request).await {
        Ok(p) => p,
        Err(resp) => return Ok(resp),
    };
    let Some(cutover) = database
        .prepare(
            "SELECT mode, cutover_epoch, attestation_issuer_pubkey_hex,
                    rebind_verified_at_ms, rebound_legacy_key_count,
                    rebound_key_id_set_digest_hex, updated_at_ms
               FROM crypto_keyring_cutover_state
              WHERE singleton = 1",
        )
        .first::<KeyringCutoverRow>(None)
        .await?
    else {
        return error_response(
            "cutover_state_missing",
            "crypto_keyring_cutover_state singleton is missing",
            500,
        );
    };
    let Some(pinned_issuer) = cutover.attestation_issuer_pubkey_hex.as_deref() else {
        return error_response(
            "attestation_issuer_not_pinned",
            "attestation_issuer_pubkey_hex must be pinned before registering attested keys",
            409,
        );
    };

    let attestation = CryptoKeyAttestation {
        archive_id: payload.archive_id,
        key_id: payload.key_id,
        status: payload.status,
        created_at_ms: payload.created_at_ms,
        attested_at_ms: payload.attested_at_ms,
        key_origin: payload.key_origin,
        issuer_pubkey_hex: payload.issuer_pubkey_hex,
        attestation_signature_hex: payload.attestation_signature_hex,
    };
    if let Err(msg) = verify_crypto_key_attestation(&attestation, pinned_issuer) {
        return error_response("invalid_key_attestation", msg, 403);
    }

    let status_str = match attestation.status {
        ArchiveKeyStatus::Active => "active",
        ArchiveKeyStatus::RetiredReadOnly => "retired_read_only",
    };
    let stmt = database
        .prepare(
            "INSERT INTO crypto_attested_archive_keys (
                 archive_id, key_id, status, created_at_ms, attested_at_ms,
                 key_origin, issuer_pubkey_hex, attestation_signature_hex
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )
        .bind(&[
            value_string(&attestation.archive_id),
            value_string(&attestation.key_id),
            value_string(status_str),
            value_u64(attestation.created_at_ms)?,
            value_u64(attestation.attested_at_ms)?,
            value_string(attestation.key_origin.as_str()),
            value_string(&attestation.issuer_pubkey_hex),
            value_string(&attestation.attestation_signature_hex),
        ])?;
    if let Err(err) = d1_compat::run_changes(&stmt).await {
        return Ok(d1_mutation_error(&err));
    }

    json_response(
        &json!({
            "archive_id": attestation.archive_id,
            "key_id": attestation.key_id,
            "status": status_str,
            "key_origin": attestation.key_origin.as_str(),
            "attested_at_ms": attestation.attested_at_ms,
        }),
        201,
    )
}

#[derive(Deserialize)]
struct ExistingAttestedKeyRow {
    status: String,
    created_at_ms: u64,
    key_origin: String,
}

#[derive(Deserialize)]
struct KeyIdOnlyRow {
    key_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueKeyringAnchorRequest {
    archive_id: String,
    anchor_epoch: u64,
    ed25519_verify_public_key_b64: String,
    anchored_key_ids: Vec<String>,
    #[serde(default)]
    expected_export_sha256_hex: Option<String>,
    #[serde(default)]
    ttl_ms: Option<u64>,
}

fn key_origin_as_str(origin: WrappedKeyOrigin) -> &'static str {
    match origin {
        WrappedKeyOrigin::CryptoWorkerGenerated => "crypto_worker_generated",
        WrappedKeyOrigin::LegacyRebound => "legacy_rebound",
        WrappedKeyOrigin::OfflineRehydrated => "offline_rehydrated",
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "verifies distinct SignedKeyRetirementEvent against pinned issuer and atomically appends immutable retirement event plus status transition"
)]
async fn retire_attested_key(request: &mut Request, database: &D1Database) -> Result<Response> {
    let event: SignedKeyRetirementEvent = match read_json_body(request).await {
        Ok(p) => p,
        Err(resp) => return Ok(resp),
    };
    let Some(cutover) = database
        .prepare(
            "SELECT mode, cutover_epoch, attestation_issuer_pubkey_hex,
                    rebind_verified_at_ms, rebound_legacy_key_count,
                    rebound_key_id_set_digest_hex, updated_at_ms
               FROM crypto_keyring_cutover_state
              WHERE singleton = 1",
        )
        .first::<KeyringCutoverRow>(None)
        .await?
    else {
        return error_response(
            "cutover_state_missing",
            "crypto_keyring_cutover_state singleton is missing",
            500,
        );
    };
    let Some(pinned_issuer) = cutover.attestation_issuer_pubkey_hex.as_deref() else {
        return error_response(
            "attestation_issuer_not_pinned",
            "attestation_issuer_pubkey_hex must be pinned before retiring attested keys",
            409,
        );
    };
    if let Err(msg) = verify_key_retirement_event(&event, pinned_issuer) {
        return error_response("invalid_key_retirement_event", msg, 403);
    }

    let Some(existing) = database
        .prepare(
            "SELECT status, created_at_ms, key_origin
               FROM crypto_attested_archive_keys
              WHERE archive_id = ?1
                AND key_id = ?2",
        )
        .bind(&[value_string(&event.archive_id), value_string(&event.key_id)])?
        .first::<ExistingAttestedKeyRow>(None)
        .await?
    else {
        return error_response(
            "attested_key_not_found",
            "Attested archive key does not exist in Control metadata keyring",
            404,
        );
    };
    if existing.created_at_ms != event.created_at_ms
        || existing.key_origin != key_origin_as_str(event.key_origin)
    {
        return error_response(
            "key_retirement_metadata_mismatch",
            "Retirement event created_at_ms or key_origin disagrees with registered key row",
            409,
        );
    }
    if existing.status == "retired_read_only" {
        return json_response(
            &json!({
                "archive_id": event.archive_id,
                "key_id": event.key_id,
                "status": "retired_read_only",
                "idempotent": true,
            }),
            200,
        );
    }
    let insert_event = database
        .prepare(
            "INSERT INTO crypto_key_retirement_events (
                 key_id, archive_id, created_at_ms, retired_at_ms,
                 key_origin, issuer_pubkey_hex, retirement_signature_hex
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )
        .bind(&[
            value_string(&event.key_id),
            value_string(&event.archive_id),
            value_u64(event.created_at_ms)?,
            value_u64(event.retired_at_ms)?,
            value_string(key_origin_as_str(event.key_origin)),
            value_string(&event.issuer_pubkey_hex),
            value_string(&event.retirement_signature_hex),
        ])?;
    let update_key = database
        .prepare(
            "UPDATE crypto_attested_archive_keys
                SET status = 'retired_read_only'
              WHERE archive_id = ?1
                AND key_id = ?2
                AND status = 'active'",
        )
        .bind(&[value_string(&event.archive_id), value_string(&event.key_id)])?;
    if let Err(err) = d1_compat::batch_changes(database, vec![insert_event, update_key]).await {
        return Ok(d1_mutation_error(&err));
    }
    json_response(
        &json!({
            "archive_id": event.archive_id,
            "key_id": event.key_id,
            "status": "retired_read_only",
            "retired_at_ms": event.retired_at_ms,
            "idempotent": false,
        }),
        200,
    )
}

async fn issue_keyring_anchor(
    request: &mut Request,
    env: &Env,
    database: &D1Database,
    now_ms: u64,
) -> Result<Response> {
    let Ok(sk_secret) = env.secret(ENV_CONTROL_GRANT_SIGNING_KEY_HEX) else {
        return error_response(
            "grant_signing_key_unavailable",
            "CARRACK_CF_DATA_PLANE_GRANT_SIGNING_KEY_HEX is not configured",
            503,
        );
    };
    let signing_key = match decode_p256_signing_key_hex(&sk_secret.to_string()) {
        Ok(k) => k,
        Err(msg) => return error_response("invalid_grant_signing_key", msg, 500),
    };
    let req: IssueKeyringAnchorRequest = match read_json_body(request).await {
        Ok(p) => p,
        Err(resp) => return Ok(resp),
    };
    if !valid_archive_id(&req.archive_id) || req.anchor_epoch == 0 {
        return error_response(
            "invalid_keyring_anchor_request",
            "archive_id or anchor_epoch is invalid",
            400,
        );
    }
    let mut anchored_key_ids = req.anchored_key_ids;
    anchored_key_ids.sort();
    anchored_key_ids.dedup();
    let anchored_refs: Vec<&str> = anchored_key_ids.iter().map(String::as_str).collect();
    let anchored_digest = match key_id_set_digest_from_parts(
        &req.archive_id,
        &req.ed25519_verify_public_key_b64,
        &anchored_refs,
    ) {
        Ok(d) => d,
        Err(err) => return error_response("invalid_keyring_anchor_request", &err.to_string(), 400),
    };

    // Collect authoritative retired key IDs from Control's metadata keyring so
    // rebuilding a wiped CryptoKeyringDO can never reactivate a retired key (H9).
    let retired_rows = database
        .prepare(
            "SELECT key_id
               FROM crypto_attested_archive_keys
              WHERE archive_id = ?1
                AND status = 'retired_read_only'
              ORDER BY key_id ASC",
        )
        .bind(&[value_string(&req.archive_id)])?
        .all()
        .await?
        .results::<KeyIdOnlyRow>()?;
    let mut retired_key_ids: Vec<String> = retired_rows.into_iter().map(|r| r.key_id).collect();
    retired_key_ids.sort();
    retired_key_ids.dedup();
    for rkid in &retired_key_ids {
        if !anchored_key_ids.contains(rkid) {
            return error_response(
                "anchor_missing_retired_key",
                "Anchored key set omits a key known retired_read_only in Control D1",
                409,
            );
        }
    }

    let ttl = req
        .ttl_ms
        .unwrap_or(DEFAULT_ATTEMPT_GRANT_TTL_MS)
        .clamp(1_000, MAX_ATTEMPT_GRANT_TTL_MS);
    let signed = match sign_keyring_anchor(
        &signing_key,
        SignedKeyringAnchor {
            archive_id: req.archive_id,
            anchor_epoch: req.anchor_epoch,
            ed25519_verify_public_key_b64: req.ed25519_verify_public_key_b64,
            anchored_key_ids,
            retired_key_ids,
            anchored_key_id_set_digest_hex: anchored_digest,
            expected_export_sha256_hex: req.expected_export_sha256_hex,
            issued_at_ms: now_ms,
            expires_at_ms: now_ms.saturating_add(ttl),
            issuer_pubkey_hex: String::new(),
            signature_hex: String::new(),
        },
    ) {
        Ok(a) => a,
        Err(msg) => return error_response("invalid_keyring_anchor_request", msg, 400),
    };
    json_response(&json!(signed), 200)
}

// ============================================================================
// Sink Refresh Interlock Handlers (K3, K4)
// ============================================================================

#[derive(Deserialize, Serialize)]
struct RefreshInterlockRow {
    refresh_op_id: String,
    grant_id: String,
    sink_id: String,
    account_id: String,
    endpoint_generation: String,
    base_grant_revision: u64,
    promoted_grant_revision: Option<u64>,
    phase: String,
    created_at_ms: u64,
    updated_at_ms: u64,
    cleared_at_ms: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateRefreshInterlockRequest {
    refresh_op_id: String,
    grant_id: String,
    sink_id: String,
    account_id: String,
    endpoint_generation: String,
    base_grant_revision: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[expect(
    clippy::struct_field_names,
    reason = "wire schema uses explicit *_at_ms Unix epoch millisecond fields"
)]
struct AtomicHealthClearanceUpdate {
    last_probe_ok_at_ms: u64,
    observer_seen_at_ms: u64,
    #[serde(default)]
    refresh_expires_at_ms: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TransitionRefreshInterlockRequest {
    target_phase: String,
    #[serde(default)]
    promoted_grant_revision: Option<u64>,
    #[serde(default)]
    atomic_health_update: Option<AtomicHealthClearanceUpdate>,
    /// Mandatory P-256 signed promotion proof from `SinkAccountDO` for `promoted`
    /// and `cleared` transitions (`H1`/`H8`/`M3`).
    #[serde(default)]
    promotion_proof: Option<SignedRefreshPromotionProof>,
}

#[derive(Deserialize)]
struct SinkTagsOnlyRow {
    tags_json: String,
}

async fn resolve_sink_pinned_verifier_pubkey(
    env: &Env,
    database: &D1Database,
    sink_id: &str,
) -> Result<Option<String>> {
    let Some(row) = database
        .prepare(
            "SELECT tags_json
               FROM v2_archive_sink_inventory
              WHERE sink_id = ?1",
        )
        .bind(&[value_string(sink_id)])?
        .first::<SinkTagsOnlyRow>(None)
        .await?
    else {
        return Ok(None);
    };
    let tags: BTreeMap<String, String> = serde_json::from_str(&row.tags_json).unwrap_or_default();
    if let Some(pk) = tags
        .get("cf_verifier_pubkey_hex")
        .map(|s| s.trim().to_owned())
        .filter(|s| valid_hex_exact(s, 66))
    {
        return Ok(Some(pk));
    }
    let fallback = env
        .var("CARRACK_V2_SINK_VERIFIER_PUBKEY_HEX")
        .ok()
        .map(|v| v.to_string())
        .or_else(|| {
            env.secret("CARRACK_V2_SINK_VERIFIER_PUBKEY_HEX")
                .ok()
                .map(|s| s.to_string())
        })
        .map(|s| s.trim().to_owned())
        .filter(|s| valid_hex_exact(s, 66));
    Ok(fallback)
}

async fn list_refresh_interlocks(request: &Request, database: &D1Database) -> Result<Response> {
    let url = request.url()?;
    let grant_filter = url
        .query_pairs()
        .find(|(k, _)| k == "grant_id")
        .map(|(_, v)| v.into_owned());
    let sink_filter = url
        .query_pairs()
        .find(|(k, _)| k == "sink_id")
        .map(|(_, v)| v.into_owned());

    let rows = if let Some(grant_id) = grant_filter.as_deref() {
        if !valid_colon_control_id(grant_id) {
            return error_response("invalid_grant_id", "Invalid grant_id filter", 400);
        }
        database
            .prepare(
                "SELECT refresh_op_id, grant_id, sink_id, account_id, endpoint_generation,
                        base_grant_revision, promoted_grant_revision, phase,
                        created_at_ms, updated_at_ms, cleared_at_ms
                   FROM credential_refresh_interlocks
                  WHERE grant_id = ?1
                  ORDER BY updated_at_ms DESC
                  LIMIT 100",
            )
            .bind(&[value_string(grant_id)])?
            .all()
            .await?
            .results::<RefreshInterlockRow>()?
    } else if let Some(sink_id) = sink_filter.as_deref() {
        if !valid_colon_control_id(sink_id) {
            return error_response("invalid_sink_id", "Invalid sink_id filter", 400);
        }
        database
            .prepare(
                "SELECT refresh_op_id, grant_id, sink_id, account_id, endpoint_generation,
                        base_grant_revision, promoted_grant_revision, phase,
                        created_at_ms, updated_at_ms, cleared_at_ms
                   FROM credential_refresh_interlocks
                  WHERE sink_id = ?1
                  ORDER BY updated_at_ms DESC
                  LIMIT 100",
            )
            .bind(&[value_string(sink_id)])?
            .all()
            .await?
            .results::<RefreshInterlockRow>()?
    } else {
        database
            .prepare(
                "SELECT refresh_op_id, grant_id, sink_id, account_id, endpoint_generation,
                        base_grant_revision, promoted_grant_revision, phase,
                        created_at_ms, updated_at_ms, cleared_at_ms
                   FROM credential_refresh_interlocks
                  ORDER BY updated_at_ms DESC
                  LIMIT 100",
            )
            .all()
            .await?
            .results::<RefreshInterlockRow>()?
    };

    json_response(&json!({ "interlocks": rows }), 200)
}

// A shadow credential may share the same physical principal as the
// canary while naming a different sink/grant. Preserve the canary's atomic
// retirement predicate using an exact existing sink hold for that operation.
fn shared_refresh_hold_id(op: &str) -> String {
    format!(
        "google-refresh:{}",
        hex::encode(Sha256::digest(op.as_bytes()))
    )
}

fn shared_refresh_hold_release(
    db: &D1Database,
    op: &str,
    now: u64,
) -> Result<worker::d1::D1PreparedStatement> {
    db.prepare("UPDATE v2_extended_holds SET released_at_ms=?2
        WHERE v2_hold_id=?1 AND scope_kind='sink' AND scope_id='gdrive-canary'
         AND created_by='google-account-refresh' AND released_at_ms IS NULL
         AND EXISTS(SELECT 1 FROM credential_refresh_interlocks i WHERE i.refresh_op_id=?3 AND i.phase IN ('cleared','fenced_aborted'))")
        .bind(&[value_string(&shared_refresh_hold_id(op)),value_u64(now)?,value_string(op)])
}

async fn create_refresh_interlock(
    request: &mut Request,
    env: &Env,
    database: &D1Database,
    now_ms: u64,
) -> Result<Response> {
    let payload: CreateRefreshInterlockRequest = match read_json_body(request).await {
        Ok(p) => p,
        Err(resp) => return Ok(resp),
    };
    if !valid_colon_control_id(&payload.refresh_op_id)
        || !valid_colon_control_id(&payload.grant_id)
        || !valid_non_empty_text(&payload.sink_id, 128)
        || !valid_non_empty_text(&payload.account_id, 128)
        || !valid_non_empty_text(&payload.endpoint_generation, 128)
        || payload.base_grant_revision == 0
    {
        return error_response(
            "invalid_refresh_interlock",
            "Invalid refresh_op_id, grant_id, sink identity, or base_grant_revision",
            400,
        );
    }

    // Bind refresh interlocks strictly to enrolled sinks with a pinned P-256 verifier key (H1).
    if resolve_sink_pinned_verifier_pubkey(env, database, &payload.sink_id)
        .await?
        .is_none()
    {
        return error_response(
            "sink_verifier_not_pinned",
            "Sink is not enrolled with a pinned P-256 verifier key for managed refresh interlocks",
            403,
        );
    }

    // Atomically verify the authoritative credential_health tuple on the retention
    // shard before creating the interlock so a stale endpoint_generation or old
    // grant_revision can never arm an interlock against the wrong grant.
    let stmt = database
        .prepare(
            "INSERT INTO credential_refresh_interlocks (
                 refresh_op_id, grant_id, sink_id, account_id, endpoint_generation,
                 base_grant_revision, promoted_grant_revision, phase,
                 created_at_ms, updated_at_ms, cleared_at_ms
             )
             SELECT ?1, ?2, ?3, ?4, ?5, ?6, NULL, 'intent', ?7, ?7, NULL
              WHERE EXISTS (
                        SELECT 1 FROM credential_health ch
                         WHERE ch.grant_id = ?2
                           AND ch.sink_id = ?3
                           AND ch.account_id = ?4
                           AND ch.endpoint_generation = ?5
                           AND ch.grant_revision = ?6
                    )
                AND (NOT EXISTS (SELECT 1 FROM v2_archive_sink_inventory canary
                    WHERE canary.sink_id='gdrive-canary' AND canary.account_id=?4)
                  OR (NOT EXISTS (SELECT 1 FROM v2_temp_copy_retirements WHERE state IN ('retire_committed','delete_started'))
                    AND NOT EXISTS (SELECT 1 FROM v2_temp_fence_transitions WHERE completed_at_ms IS NULL)))
                AND (NOT EXISTS(SELECT 1 FROM v2_archive_sink_inventory dest WHERE dest.sink_id=?3
                    AND json_extract(dest.tags_json,'$.cf_provider_kind')='google_drive')
                    OR NOT EXISTS(SELECT 1 FROM credential_refresh_interlocks i WHERE i.account_id=?4
                        AND i.phase NOT IN ('cleared','fenced_aborted')))
                AND NOT EXISTS(SELECT 1 FROM v2_shadow_retirement_live d JOIN v2_shadow_attempts a USING(attempt_id)
                    JOIN v2_shadow_generations g USING(reservation_id) JOIN v2_shadow_policy_activations p USING(enrollment_id,activation_seq)
                    WHERE p.account_id=?4)
                AND NOT EXISTS(SELECT 1 FROM v2_shadow_started_retirements d JOIN v2_shadow_attempts a USING(attempt_id)
                    JOIN v2_shadow_generations g USING(reservation_id) JOIN v2_shadow_policy_activations p USING(enrollment_id,activation_seq)
                    WHERE p.account_id=?4)",
        )
        .bind(&[
            value_string(&payload.refresh_op_id),
            value_string(&payload.grant_id),
            value_string(&payload.sink_id),
            value_string(&payload.account_id),
            value_string(&payload.endpoint_generation),
            value_u64(payload.base_grant_revision)?,
            value_u64(now_ms)?,
        ])?;
    // A lost create response may leave the exact intent and its hold
    // durable. The append-only hold trigger also rejects OR IGNORE, so
    // exclude an existing hold before attempting another insert.
    let hold=database.prepare("INSERT INTO v2_extended_holds(v2_hold_id,scope_kind,scope_id,reason,created_by,created_at_ms)
        SELECT ?1,'sink','gdrive-canary','Shared Google account credential refresh','google-account-refresh',?2
        FROM credential_refresh_interlocks i
        JOIN v2_archive_sink_inventory s ON s.sink_id='gdrive-canary' AND s.account_id=i.account_id
        WHERE i.refresh_op_id=?3 AND i.phase='intent' AND i.sink_id!='gdrive-canary'
          AND NOT EXISTS(SELECT 1 FROM v2_extended_holds h WHERE h.v2_hold_id=?1)")
        .bind(&[value_string(&shared_refresh_hold_id(&payload.refresh_op_id)),value_u64(now_ms)?,value_string(&payload.refresh_op_id)])?;
    let inserted = match d1_compat::batch_changes(database, vec![stmt, hold]).await {
        Ok(c) => c.first().copied().unwrap_or(0),
        Err(err) => return Ok(d1_mutation_error(&err)),
    };
    if inserted == 0 {
        return error_response(
            "authoritative_grant_mismatch",
            "credential_health does not match (grant_id, sink_id, account_id, endpoint_generation, base_grant_revision)",
            409,
        );
    }

    json_response(
        &json!({
            "refresh_op_id": payload.refresh_op_id,
            "grant_id": payload.grant_id,
            "sink_id": payload.sink_id,
            "phase": "intent",
            "created_at_ms": now_ms,
        }),
        201,
    )
}

async fn get_refresh_interlock(database: &D1Database, refresh_op_id: &str) -> Result<Response> {
    let Some(row) = database
        .prepare(
            "SELECT refresh_op_id, grant_id, sink_id, account_id, endpoint_generation,
                    base_grant_revision, promoted_grant_revision, phase,
                    created_at_ms, updated_at_ms, cleared_at_ms
               FROM credential_refresh_interlocks
              WHERE refresh_op_id = ?1",
        )
        .bind(&[value_string(refresh_op_id)])?
        .first::<RefreshInterlockRow>(None)
        .await?
    else {
        return error_response(
            "refresh_interlock_not_found",
            "Credential refresh interlock not found",
            404,
        );
    };
    json_response(&json!(row), 200)
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum IssueAttemptGrantRequest {
    CryptoSealEncrypt {
        attempt_id: String,
        archive_id: String,
        key_id: String,
        staging_bucket: String,
        staging_key: String,
        staging_etag: String,
        expected_plaintext_sha256_hex: String,
        expected_plaintext_bytes: u64,
        expected_frame_manifest_digest_hex: String,
        #[serde(default)]
        ttl_ms: Option<u64>,
    },
    CryptoDecryptStream {
        archive_id: String,
        key_id: String,
        ciphertext_bucket: String,
        ciphertext_key: String,
        ciphertext_etag: String,
        #[serde(default)]
        source_ciphertext_url: Option<String>,
        expected_plaintext_sha256_hex: String,
        expected_plaintext_total_bytes: u64,
        #[serde(default)]
        allowed_range_start: Option<u64>,
        #[serde(default)]
        allowed_range_end: Option<u64>,
        #[serde(default)]
        ttl_ms: Option<u64>,
    },
    SinkCopyVerify {
        attempt_id: String,
        ciphertext_bucket: String,
        ciphertext_key: String,
        ciphertext_etag: String,
        cipher_sha256_hex: String,
        encoded_bytes: u64,
        #[serde(default)]
        ttl_ms: Option<u64>,
    },
    /// Post-R2-retirement repair copy grant authorized from a verified surviving cloud-sink
    /// replica (`source_sink_id`) without requiring the retired R2 ciphertext object (`R14-H1`).
    BackupRepairCopy {
        attempt_id: String,
        source_sink_id: String,
        source_remote_file_id: String,
        source_remote_revision_id: String,
        cipher_sha256_hex: String,
        encoded_bytes: u64,
        #[serde(default)]
        ttl_ms: Option<u64>,
    },
}

#[derive(Deserialize)]
struct GrantAttemptRow {
    attempt_id: String,
    attempt_kind: String,
    dataset_id: String,
    #[serde(default)]
    task_id: Option<String>,
    generation_seq: u64,
    winner_scope_id: String,
    logical_object_id: String,
    repair_seq: u64,
    plan_binding_digest_hex: String,
    bucket: String,
    physical_key: String,
    created_at_ms: u64,
    upload_deadline_ms: u64,
    publication_deadline_ms: u64,
    late_write_window_ends_at_ms: u64,
    state: String,
    #[serde(default)]
    grant_ledger_epoch: u64,
}

#[derive(Deserialize)]
struct SurvivingSinkWinnerRow {
    repair_seq: u64,
    remote_drive_id: Option<String>,
    remote_file_id: Option<String>,
    remote_revision_id: Option<String>,
    remote_content_hash: Option<String>,
    cipher_sha256_hex: String,
    encoded_bytes: u64,
}

#[derive(Deserialize)]
struct PredecessorWinnerDigestRow {
    cipher_sha256_hex: String,
    encoded_bytes: u64,
}

#[derive(Deserialize)]
struct RepairTaskBindingRow {
    dataset_id: String,
    generation_seq: u64,
    target_sink_id: String,
    source_sink_id: String,
}

#[derive(Deserialize)]
struct ExistsFlagRow {
    present: u64,
}

/// Surviving-sink source replica preconditions rechecked atomically inside
/// `INSERT INTO v2_attempt_grants` for post-R2-retirement `backup_repair_copy` grants (`R14-H1`).
struct BackupRepairSourceGuard {
    logical_object_id: String,
    target_sink_id: String,
    predecessor_repair_seq: u64,
    source_sink_id: String,
    source_account_id: String,
    source_grant_id: String,
    source_grant_revision: u64,
    source_endpoint_generation: String,
    source_winner_repair_seq: u64,
    source_remote_drive_id: String,
    source_remote_file_id: String,
    source_remote_revision_id: String,
    source_remote_content_hash: String,
    cipher_sha256_hex: String,
    encoded_bytes: u64,
    require_source_replica_proof: bool,
}

/// Operation-specific live D1 eligibility rechecked atomically inside `INSERT INTO v2_attempt_grants` (`R9-M1`, `R10-H7`, `R14-H1`, `R14-H2`).
enum AttemptGrantEligibilityGuard {
    CryptoSeal {
        keyring_mode: String,
        cutover_epoch: u64,
        attestation_issuer_pubkey_hex: String,
        archive_id: String,
        key_id: String,
    },
    SinkCopy {
        sink_id: String,
        account_id: String,
        endpoint_generation: String,
        tags_json: String,
        credential_grant_id: String,
        credential_grant_revision: u64,
        dataset_id: String,
        generation_seq: u64,
        dataset_policy_head: Option<(u64, String)>,
        generation_bound_activation_seq: Option<u64>,
        repair_source: Option<Box<BackupRepairSourceGuard>>,
    },
}

/// Conditioned write-once D1 grant ledger insertion context (`R8-H2`, `R8-H3`, `R8-H6`, `R8-M2`, `R9-M1`, `R10-H7`).
struct AttemptGrantLedgerWrite {
    attempt_id: String,
    grant_operation: &'static str,
    credential_grant_id: Option<String>,
    credential_grant_revision: Option<u64>,
    late_window_end_ms: u64,
    snapshot_freeze_epoch: u64,
    snapshot_d1_crypto_v2: bool,
    snapshot_d1_byte_mover_v2: bool,
    scope_kind: &'static str,
    scope_id: String,
    scope_config_revision: u64,
    eligibility: AttemptGrantEligibilityGuard,
}

/// Production helper that validates `plan_binding_digest_hex == expected_plaintext_sha256_hex`,
/// resolves `frozen_ciphertext_part_bytes` from an atomic D1 snapshot + Worker env flag,
/// clamps grant TTL against the attempt deadline, and signs a `CryptoSealEncrypt`
/// [`SignedAttemptGrant`] (`R8-H6`, `R8-M2`, `R8-L1`).
#[expect(
    clippy::too_many_arguments,
    reason = "binds exact attempt fields, atomic Tier-1 snapshot, signing key, and issuance deadline in one testable production path"
)]
pub(crate) fn build_signed_crypto_seal_grant_from_snapshot(
    signing_key: &p256::ecdsa::SigningKey,
    attempt_id: String,
    dataset_id: String,
    generation_seq: u64,
    logical_object_id: String,
    archive_id: String,
    key_id: String,
    cutover_epoch: u64,
    staging_bucket: String,
    staging_key: String,
    staging_etag: String,
    ciphertext_bucket: String,
    ciphertext_key: String,
    plan_binding_digest_hex: String,
    expected_plaintext_sha256_hex: String,
    expected_plaintext_bytes: u64,
    expected_frame_manifest_digest_hex: String,
    dp_snapshot: &crate::ai_tuning_routes::AtomicTier1GrantSnapshot<
        carrack_backup_contract::ai_tuning::DataPlaneTier1Tunables,
    >,
    env_crypto_v2: bool,
    scoped_streaming_part_bytes: Option<u64>,
    req_ttl_ms: Option<u64>,
    issued_at_ms: u64,
    hard_deadline_ms: u64,
) -> std::result::Result<(SignedAttemptGrant, u64), (&'static str, &'static str, u16)> {
    let canary = dataset_id == CANARY_ID;
    if canary
        && (!env_crypto_v2
            || scoped_streaming_part_bytes != Some(268_435_456)
            || archive_id != CANARY_ID)
    {
        return Err((
            "canary_streaming_profile_required",
            "Phase 1 requires the pinned tracked v4 and 256 MiB profile",
            409,
        ));
    }
    if !canary && expected_plaintext_sha256_hex != plan_binding_digest_hex {
        return Err((
            "plan_binding_digest_mismatch",
            "expected_plaintext_sha256_hex disagrees with attempt plan_binding_digest_hex",
            409,
        ));
    }
    // R10-M6: Enforce identical segment-level key validation at issuance as Crypto Worker!
    if !valid_v2_staging_key(&staging_key) {
        return Err((
            "invalid_staging_key",
            "staging_key is not a valid canonical V2 dataset staging path",
            400,
        ));
    }
    if !valid_v2_attempt_key(&ciphertext_key, &attempt_id) {
        return Err((
            "invalid_ciphertext_key",
            "ciphertext_key is not a valid canonical attempt-scoped V2 ciphertext path",
            400,
        ));
    }
    let frozen_ciphertext_part_bytes = if let Some(bytes) = scoped_streaming_part_bytes {
        if !carrack_backup_contract::ai_tuning::valid_scoped_crypto_streaming_part_bytes(bytes) {
            return Err((
                "invalid_streaming_part_profile",
                "Scoped streaming part must be 128..=256 MiB, MiB aligned",
                409,
            ));
        }
        Some(bytes)
    } else {
        resolve_crypto_seal_frozen_part_bytes(
            dp_snapshot.scope_config.as_ref(),
            env_crypto_v2 && dp_snapshot.d1_crypto_grant_v2_enabled,
        )
        .map_err(|(code, msg)| (code, msg, 409))?
    };
    let ttl = req_ttl_ms
        .unwrap_or(DEFAULT_ATTEMPT_GRANT_TTL_MS)
        .clamp(1_000, MAX_ATTEMPT_GRANT_TTL_MS);
    let expires_at_ms = issued_at_ms.saturating_add(ttl).min(hard_deadline_ms);
    if expires_at_ms <= issued_at_ms {
        return Err((
            "attempt_deadline_expired",
            "Write attempt upload/late-write deadline has already passed before grant issuance",
            409,
        ));
    }
    let payload = AttemptGrantPayload::CryptoSealEncrypt {
        attempt_id,
        dataset_id,
        generation_seq,
        logical_object_id,
        archive_id,
        key_id,
        cutover_epoch,
        staging_bucket,
        staging_key,
        staging_etag,
        ciphertext_bucket,
        ciphertext_key,
        plan_binding_digest_hex,
        expected_plaintext_sha256_hex,
        expected_plaintext_bytes,
        expected_frame_manifest_digest_hex,
        expected_pack_wire_version: canary.then_some(4),
        // R10-H2: Always sign receipt-digest requirement independently of Tier-1 tuning!
        require_grant_digest_in_receipt: Some(true),
        frozen_ciphertext_part_bytes,
    };
    let signed = sign_attempt_grant(signing_key, payload, issued_at_ms, expires_at_ms)
        .map_err(|msg| ("invalid_attempt_grant", msg, 400))?;
    Ok((signed, expires_at_ms))
}

#[derive(Deserialize)]
struct CiphertextWinnerRow {
    bucket: String,
    physical_key: String,
    cipher_sha256_hex: String,
    encoded_bytes: u64,
}

#[derive(Deserialize)]
struct GrantSinkInventoryRow {
    sink_id: String,
    account_id: String,
    endpoint_generation: String,
    status: String,
    tags_json: String,
}

#[derive(Deserialize)]
struct GrantCredentialHealthRow {
    grant_id: String,
    grant_revision: u64,
    auth_state: String,
    last_probe_ok_at_ms: Option<u64>,
    observer_seen_at_ms: u64,
    probe_max_age_ms: u64,
    refresh_expires_at_ms: Option<u64>,
}

/// Normalizes a live R2 `HEAD` `ETag` and requested `ETag` to the bare R2 binding
/// representation (`abc`, stripping whitespace and surrounding S3 quotes) and returns the
/// authoritative bare `HEAD` `ETag` for grant signing (`R12-M8`).
fn normalize_and_verify_r2_head_etag(
    head_etag: &str,
    requested_etag: &str,
    mismatch_code: &'static str,
    mismatch_msg: &'static str,
) -> std::result::Result<String, (&'static str, &'static str, u16)> {
    fn bare(value: &str) -> Option<&str> {
        let value = value.trim();
        let value = if let Some(inner) = value.strip_prefix('"') {
            inner.strip_suffix('"')?
        } else {
            value
        };
        (!value.is_empty()
            && !value.starts_with("W/")
            && value.bytes().all(|b| b.is_ascii_graphic() && b != b'"'))
        .then_some(value)
    }
    match (bare(head_etag), bare(requested_etag)) {
        (Some(head), Some(request)) if head == request => Ok(head.to_owned()),
        _ => Err((mismatch_code, mismatch_msg, 409)),
    }
}

/// Validates the effective `next_issuer` pubkey (supplied in request OR inherited from
/// persisted D1 state) as a compressed SEC1 P-256 curve point BEFORE advancing the
/// keyring cutover epoch (`R11-M5`, `R12-M6`).
///
/// Returns `(next_issuer, repairing_malformed_old)`. When a malformed legacy off-curve
/// pin is persisted, replacement requires explicit `repair_malformed_legacy_issuer == true`
/// and a valid replacement P-256 pubkey; a valid persisted P-256 pin is immutable.
#[expect(
    clippy::type_complexity,
    reason = "returns effective next issuer and optional malformed legacy issuer being audited for recovery"
)]
fn resolve_effective_cutover_issuer<'a>(
    supplied: Option<&'a str>,
    persisted: Option<&'a str>,
    repair_malformed_legacy_issuer: bool,
) -> std::result::Result<(Option<&'a str>, Option<&'a str>), (&'static str, &'static str, u16)> {
    if let Some(pubkey) = supplied
        && decode_p256_verifying_key_hex(pubkey).is_err()
    {
        return Err((
            "invalid_issuer_pubkey",
            "attestation_issuer_pubkey_hex must be a valid 66 lowercase hex compressed SEC1 P-256 public key",
            400,
        ));
    }
    if let Some(old_pubkey) = persisted {
        if decode_p256_verifying_key_hex(old_pubkey).is_err() {
            if repair_malformed_legacy_issuer {
                let Some(replacement) = supplied else {
                    return Err((
                        "invalid_issuer_pubkey",
                        "repair_malformed_legacy_issuer=true requires a valid replacement attestation_issuer_pubkey_hex",
                        400,
                    ));
                };
                return Ok((Some(replacement), Some(old_pubkey)));
            }
            return Err((
                "invalid_persisted_issuer_pubkey",
                "Persisted attestation_issuer_pubkey_hex is not a valid compressed SEC1 P-256 public key; quiesce writes and supply a valid replacement attestation_issuer_pubkey_hex with repair_malformed_legacy_issuer=true while preserving the current mode",
                409,
            ));
        }
        if repair_malformed_legacy_issuer {
            return Err((
                "issuer_pubkey_already_valid",
                "Persisted attestation_issuer_pubkey_hex is already a valid compressed SEC1 P-256 public key; immutable issuer pin cannot be replaced",
                409,
            ));
        }
        // R13-H3: Never forward a differing supplied issuer key over an already-valid
        // immutable persisted pin; fail closed in Rust BEFORE touching D1.
        if supplied.is_some_and(|req_pk| req_pk != old_pubkey) {
            return Err((
                "cutover_issuer_immutable",
                "Persisted valid attestation_issuer_pubkey_hex is immutable and cannot be replaced",
                409,
            ));
        }
        return Ok((Some(old_pubkey), None));
    }
    if repair_malformed_legacy_issuer {
        return Err((
            "no_persisted_issuer_to_repair",
            "No persisted attestation_issuer_pubkey_hex exists to repair",
            409,
        ));
    }
    Ok((supplied, None))
}

/// Validates Control's configured sink receipt verifier P-256 public key against the
/// mandatory authoritative sink inventory `cf_verifier_pubkey_hex` tag BEFORE consuming a
/// write-once sink attempt OR publishing a sink receipt (`R11-M2`, `R12-M7`, `R13-H7`).
pub(crate) fn validate_sink_verifier_pin_for_tags(
    env_pubkey_raw: Option<&str>,
    tags: &BTreeMap<String, String>,
) -> std::result::Result<String, (&'static str, &'static str, u16)> {
    let Some(env_pubkey) = env_pubkey_raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err((
            "sink_verifier_pubkey_unavailable",
            "CARRACK_V2_SINK_VERIFIER_PUBKEY_HEX is not configured on this Worker; refusing sink grant issuance",
            503,
        ));
    };
    if decode_p256_verifying_key_hex(env_pubkey).is_err() {
        return Err((
            "invalid_sink_verifier_pubkey_config",
            "CARRACK_V2_SINK_VERIFIER_PUBKEY_HEX is not a valid compressed SEC1 P-256 public key",
            503,
        ));
    }
    // R12-M7: Tracked sink grant issuance MUST verify the sink's enrolled `cf_verifier_pubkey_hex`
    // pin rather than falling back to Control's global verifier key when the tag is absent.
    let Some(tag_pubkey) = tags
        .get("cf_verifier_pubkey_hex")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err((
            "sink_verifier_pubkey_not_pinned",
            "Authoritative D1 sink tags_json lacks pinned cf_verifier_pubkey_hex",
            409,
        ));
    };
    if decode_p256_verifying_key_hex(tag_pubkey).is_err() {
        return Err((
            "invalid_sink_verifier_pubkey",
            "Archive sink inventory cf_verifier_pubkey_hex is not a valid compressed SEC1 P-256 public key",
            409,
        ));
    }
    if tag_pubkey != env_pubkey {
        return Err((
            "sink_verifier_pubkey_mismatch",
            "Authoritative D1 sink cf_verifier_pubkey_hex disagrees with Worker pinned verifier key",
            409,
        ));
    }
    Ok(env_pubkey.to_owned())
}

/// Validates that an explicitly enrolled upload credential health row is currently
/// healthy, probed (`last_probe_ok_at_ms IS NOT NULL`), and fresh before minting a sink
/// copy grant (`R11-H2`, `R12-M9`, `R13-L1`).
fn validate_sink_credential_health_row(
    health: &GrantCredentialHealthRow,
    now_ms: u64,
) -> std::result::Result<(), (&'static str, &'static str, u16)> {
    if health.grant_revision == 0 {
        return Err((
            "sink_credential_not_healthy",
            "Enrolled sink upload credential_health row has uninitialized grant_revision",
            409,
        ));
    }
    // R13-L1: Migration 0113 forbids `auth_state = 'healthy'` with `last_probe_ok_at_ms IS NULL`,
    // so check missing probe timestamp BEFORE `auth_state != "healthy"` to return exact
    // `sink_credential_unprobed` for real `probe_pending` rows.
    let Some(last_probe_ok_at_ms) = health.last_probe_ok_at_ms else {
        return Err((
            "sink_credential_unprobed",
            "Enrolled sink upload credential_health row lacks a completed live probe timestamp",
            409,
        ));
    };
    if health.auth_state != "healthy" {
        return Err((
            "sink_credential_not_healthy",
            "Enrolled sink upload credential_health row is not in healthy state",
            409,
        ));
    }
    if last_probe_ok_at_ms.saturating_add(health.probe_max_age_ms) <= now_ms
        || health
            .observer_seen_at_ms
            .saturating_add(health.probe_max_age_ms)
            <= now_ms
        || health
            .refresh_expires_at_ms
            .is_some_and(|exp| exp <= now_ms)
    {
        return Err((
            "sink_credential_stale_or_expired",
            "Enrolled sink upload credential_health probe or refresh token is stale or expired",
            409,
        ));
    }
    Ok(())
}

/// Derives the immutable `v2_attempt_grants.grant_schema_version` column directly from
/// the signed canonical domain envelope (`uses_v2_grant_envelope()`, `R11-M4`).
const fn grant_schema_version_for_payload(payload: &AttemptGrantPayload) -> u64 {
    if payload.uses_v2_grant_envelope() {
        2
    } else {
        1
    }
}

#[derive(Deserialize)]
struct GenerationBirthBindingRow {
    generation_id: String,
    activation_seq: u64,
}

#[derive(Deserialize)]
struct DatasetPolicyActivationHistoryRow {
    activation_seq: u64,
    policy_content_digest_hex: String,
    retrospective_scope_json: Option<String>,
    approval_verified: u64,
    payload_json: String,
}

#[derive(Clone, Debug)]
struct LookupVerifyActivationRecord {
    activation_seq: u64,
    policy_content_digest_hex: String,
    retrospective_scope: Option<RetrospectiveScope>,
    approval_verified: bool,
    payload_json: String,
}

#[derive(Clone, Debug)]
struct GenerationBirthBinding {
    generation_id: String,
    activation_seq: u64,
}

/// Authoritative dataset verification policy resolution with exact D1 activation head
/// AND generation birth binding snapshot for atomic grant issuance and sink winner
/// publication (`R10-H5`, `R10-H7`, `R11-M1`, `R11-M6`, `R14-H2`, `R15-M1..M2`, `R15-L3`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LookupVerifyPolicyResolution {
    pub allowed: bool,
    pub active_activation_seq: Option<u64>,
    pub active_policy_content_digest_hex: Option<String>,
    pub generation_bound_activation_seq: Option<u64>,
    pub denial_reason: Option<&'static str>,
}

const DEFAULT_ATTEMPT_GRANT_TTL_MS: u64 = 300_000;
const MAX_ATTEMPT_GRANT_TTL_MS: u64 = 600_000;

const MAX_POLICY_JSON_DEPTH: usize = 64;

struct NoDupJsonValueSeed {
    depth: usize,
}

impl<'de> DeserializeSeed<'de> for NoDupJsonValueSeed {
    type Value = serde_json::Value;

    fn deserialize<D>(self, deserializer: D) -> std::result::Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        if self.depth > MAX_POLICY_JSON_DEPTH {
            return Err(de::Error::custom("JSON nesting depth exceeds policy limit"));
        }
        deserializer.deserialize_any(NoDupJsonValueVisitor { depth: self.depth })
    }
}

struct NoDupJsonValueVisitor {
    depth: usize,
}

impl<'de> Visitor<'de> for NoDupJsonValueVisitor {
    type Value = serde_json::Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value without duplicate object keys")
    }

    fn visit_bool<E>(self, v: bool) -> std::result::Result<Self::Value, E> {
        Ok(serde_json::Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> std::result::Result<Self::Value, E> {
        Ok(serde_json::Value::Number(serde_json::Number::from(v)))
    }

    fn visit_u64<E>(self, v: u64) -> std::result::Result<Self::Value, E> {
        Ok(serde_json::Value::Number(serde_json::Number::from(v)))
    }

    fn visit_f64<E>(self, v: f64) -> std::result::Result<Self::Value, E>
    where
        E: de::Error,
    {
        let num = serde_json::Number::from_f64(v)
            .ok_or_else(|| E::custom("non-finite floating-point JSON number"))?;
        Ok(serde_json::Value::Number(num))
    }

    fn visit_str<E>(self, v: &str) -> std::result::Result<Self::Value, E> {
        Ok(serde_json::Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> std::result::Result<Self::Value, E> {
        Ok(serde_json::Value::String(v))
    }

    fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
        Ok(serde_json::Value::Null)
    }

    fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
        Ok(serde_json::Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(NoDupJsonValueSeed {
            depth: self.depth + 1,
        })? {
            items.push(item);
        }
        Ok(serde_json::Value::Array(items))
    }

    fn visit_map<A>(self, mut map: A) -> std::result::Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut out = serde_json::Map::new();
        let mut seen = BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(de::Error::custom(format!("duplicate JSON key '{key}'")));
            }
            let val = map.next_value_seed(NoDupJsonValueSeed {
                depth: self.depth + 1,
            })?;
            out.insert(key, val);
        }
        Ok(serde_json::Value::Object(out))
    }
}

/// Parses a policy JSON payload while rejecting any duplicate object key anywhere in the
/// document (`R13-H5`), preventing `SQLite` `json_extract` (first-key) vs `serde_json`
/// (last-key) disagreement on `/policy/backup/drive_checksum_plus_envelope_verify`.
fn parse_json_no_duplicate_keys(
    raw: &str,
) -> std::result::Result<serde_json::Value, serde_json::Error> {
    let mut deserializer = serde_json::Deserializer::from_str(raw);
    let value = NoDupJsonValueSeed { depth: 0 }.deserialize(&mut deserializer)?;
    deserializer.end()?;
    Ok(value)
}

/// Fail-closed extractor for `/policy/backup/drive_checksum_plus_envelope_verify` (`R13-H5`).
/// Returns `false` if the JSON payload is malformed, contains any duplicate object key,
/// or does not explicitly set the boolean to `true`.
pub(crate) fn extract_lookup_verify_opt_in(payload_json: &str) -> bool {
    parse_json_no_duplicate_keys(payload_json)
        .ok()
        .and_then(|val| {
            val.pointer("/policy/backup/drive_checksum_plus_envelope_verify")
                .and_then(serde_json::Value::as_bool)
        })
        == Some(true)
}

/// Pure evaluator enforcing generation-bound lookup-verify policy resolution (`R14-H2`, `R15-M1`, `R15-M2`, `R15-L3`):
/// - Captures the dataset's live `dataset_policy_activations` head AND the generation's
///   birth `archive_generations_v2.activation_seq` (if present).
/// - Fails closed (`allowed = false`, `denial_reason = Some("generation_unbound")` when
///   sink + head opt in) whenever `archive_generations_v2` has no row for
///   `(dataset_id, generation_seq)`.
/// - Forward-only relaxations (`retrospective_scope = None`) NEVER weaken older generations
///   born under full read-back (`drive_checksum_plus_envelope_verify = false`).
/// - Only an approved `retrospective_scope` matching `(generation_seq, generation_id,
///   copy_created_at_ms)` can advance `effective_base_seq`, and EVERY activation at or after
///   `effective_base_seq` (regardless of `change_class`, including mixed-class structural or
///   privileged changes) MUST keep `drive_checksum_plus_envelope_verify = true`!
fn evaluate_generation_lookup_verify_permission(
    dataset_id: &str,
    generation_seq: u64,
    copy_created_at_ms: u64,
    generation: Option<&GenerationBirthBinding>,
    activations: &[LookupVerifyActivationRecord],
    sink_tags: &BTreeMap<String, String>,
) -> LookupVerifyPolicyResolution {
    let head_record = activations.iter().max_by_key(|act| act.activation_seq);
    let head = head_record.map(|act| (act.activation_seq, act.policy_content_digest_hex.clone()));
    let active_activation_seq = head.as_ref().map(|(seq, _)| *seq);
    let active_policy_content_digest_hex = head.map(|(_, digest)| digest);
    let generation_bound_activation_seq = generation.map(|g| g.activation_seq);

    let sink_allows = sink_tags
        .get("cf_policy_allows_lookup_verify")
        .is_some_and(|v| v.eq_ignore_ascii_case("true"));
    let dataset_in_sink_allowlist = sink_tags
        .get("cf_lookup_verify_datasets")
        .is_some_and(|csv| {
            csv.split(',')
                .map(str::trim)
                .any(|ds| !ds.is_empty() && ds == dataset_id)
        });
    if !sink_allows || !dataset_in_sink_allowlist {
        return LookupVerifyPolicyResolution {
            allowed: false,
            active_activation_seq,
            active_policy_content_digest_hex,
            generation_bound_activation_seq,
            denial_reason: None,
        };
    }
    let Some(birth) = generation else {
        // R14-H2 + R15-M1: Fail closed to full read-back whenever the generation has no
        // authoritative birth binding in `archive_generations_v2`; surface `generation_unbound`
        // when the active head policy itself opts into lookup-verify.
        let head_opts_in =
            head_record.is_some_and(|act| extract_lookup_verify_opt_in(&act.payload_json));
        return LookupVerifyPolicyResolution {
            allowed: false,
            active_activation_seq,
            active_policy_content_digest_hex,
            generation_bound_activation_seq: None,
            denial_reason: head_opts_in.then_some("generation_unbound"),
        };
    };

    let mut effective_base_seq = birth.activation_seq;
    for act in activations {
        if act.activation_seq <= birth.activation_seq {
            continue;
        }
        if act.approval_verified
            && let Some(scope) = act.retrospective_scope.as_ref()
            && crate::v2_linearized_delete::retrospective_scope_matches(
                scope,
                generation_seq,
                &birth.generation_id,
                copy_created_at_ms,
            )
            && act.activation_seq > effective_base_seq
        {
            effective_base_seq = act.activation_seq;
        }
    }
    // R15-M2: Intersect EVERY activation at or after `effective_base_seq` regardless of
    // `change_class` so mixed-class activations that disable `drive_checksum_plus_envelope_verify`
    // immediately revoke lookup-verify for older generations as well!
    let mut governing: Vec<&LookupVerifyActivationRecord> = activations
        .iter()
        .filter(|act| act.activation_seq >= effective_base_seq)
        .collect();
    governing.sort_by_key(|act| act.activation_seq);
    let allowed = governing.first().map(|act| act.activation_seq) == Some(effective_base_seq)
        && governing
            .iter()
            .all(|act| extract_lookup_verify_opt_in(&act.payload_json));

    LookupVerifyPolicyResolution {
        allowed,
        active_activation_seq,
        active_policy_content_digest_hex,
        generation_bound_activation_seq,
        denial_reason: None,
    }
}

/// Resolves the dataset's live `dataset_policy_activations` head, generation birth activation
/// binding (`archive_generations_v2.activation_seq`), AND whether Google Drive lookup-plus-range
/// verification is authorized for `(dataset_id, generation_seq, copy_created_at_ms, sink_tags)`
/// (`H7`, `R10-H5`, `R10-H7`, `R11-M1`, `R11-M6`, `R13-H5`, `R14-H2`, `R15-M1..M2`, `R15-L3`).
pub(crate) async fn resolve_dataset_lookup_verify_permission(
    database: &D1Database,
    dataset_id: &str,
    generation_seq: u64,
    copy_created_at_ms: u64,
    sink_tags: &BTreeMap<String, String>,
) -> Result<LookupVerifyPolicyResolution> {
    let generation = database
        .prepare(
            "SELECT generation_id, activation_seq
               FROM archive_generations_v2
              WHERE dataset_id = ?1
                AND generation_seq = ?2",
        )
        .bind(&[value_string(dataset_id), value_u64(generation_seq)?])?
        .first::<GenerationBirthBindingRow>(None)
        .await?
        .map(|row| GenerationBirthBinding {
            generation_id: row.generation_id,
            activation_seq: row.activation_seq,
        });

    let rows = database
        .prepare(
            "SELECT act.activation_seq, act.policy_content_digest_hex,
                    act.retrospective_scope_json,
                    CASE
                        WHEN act.approval_ref IS NOT NULL
                         AND act.retrospective_scope_digest_hex IS NOT NULL
                         AND EXISTS (
                             SELECT 1 FROM dataset_policy_approvals ap
                              WHERE ap.approval_ref = act.approval_ref
                                AND ap.dataset_id = act.dataset_id
                                AND ap.proposed_policy_content_digest_hex = act.policy_content_digest_hex
                                AND ap.retrospective_scope_digest_hex = act.retrospective_scope_digest_hex
                         )
                        THEN 1 ELSE 0
                    END AS approval_verified,
                    rev.payload_json
               FROM dataset_policy_activations act
               JOIN policy_and_topology_revisions rev
                 ON rev.record_kind = 'effective_dataset_policy'
                AND rev.content_digest_hex = act.policy_content_digest_hex
              WHERE act.dataset_id = ?1
              ORDER BY act.activation_seq ASC",
        )
        .bind(&[value_string(dataset_id)])?
        .all()
        .await?
        .results::<DatasetPolicyActivationHistoryRow>()?;

    let mut activations = Vec::with_capacity(rows.len());
    for row in rows {
        let retrospective_scope = row
            .retrospective_scope_json
            .as_deref()
            .and_then(|raw| serde_json::from_str::<RetrospectiveScope>(raw).ok());
        activations.push(LookupVerifyActivationRecord {
            activation_seq: row.activation_seq,
            policy_content_digest_hex: row.policy_content_digest_hex,
            retrospective_scope,
            approval_verified: row.approval_verified == 1,
            payload_json: row.payload_json,
        });
    }

    Ok(evaluate_generation_lookup_verify_permission(
        dataset_id,
        generation_seq,
        copy_created_at_ms,
        generation.as_ref(),
        &activations,
        sink_tags,
    ))
}

struct ResolvedDestinationSinkGrantContext {
    sink: GrantSinkInventoryRow,
    provider_kind: SinkProviderKind,
    drive_id: String,
    root_folder_id: String,
    object_prefix: String,
    health: GrantCredentialHealthRow,
    policy_allows_lookup_verify: bool,
    dataset_policy_head: Option<(u64, String)>,
    generation_bound_activation_seq: Option<u64>,
    sink_snapshot: crate::ai_tuning_routes::AtomicTier1GrantSnapshot<
        carrack_backup_contract::ai_tuning::SinkTier1Tunables,
    >,
    resolved_sink: ResolvedSinkGrantTunables,
}

#[expect(
    clippy::too_many_lines,
    reason = "resolves authoritative destination sink inventory, verifier pin, healthy upload credential, generation-bound lookup policy, and atomic Tier-1 sink snapshot for both SinkCopyVerify and BackupRepairCopy grants"
)]
async fn resolve_destination_sink_for_grant(
    env: &Env,
    database: &D1Database,
    sink_id: &str,
    dataset_id: &str,
    generation_seq: u64,
    copy_created_at_ms: u64,
    now_ms: u64,
) -> Result<
    std::result::Result<ResolvedDestinationSinkGrantContext, (&'static str, &'static str, u16)>,
> {
    let Some(sink) = database
        .prepare(
            "SELECT sink_id, account_id, endpoint_generation, status, tags_json
               FROM v2_archive_sink_inventory
              WHERE sink_id = ?1",
        )
        .bind(&[value_string(sink_id)])?
        .first::<GrantSinkInventoryRow>(None)
        .await?
    else {
        return Ok(Err((
            "sink_not_registered",
            "Sink not registered in D1",
            409,
        )));
    };
    if sink.status != "active" {
        return Ok(Err(("sink_not_active", "Sink is not active", 409)));
    }
    let tags: BTreeMap<String, String> = serde_json::from_str(&sink.tags_json)
        .map_err(|_| worker::Error::RustError("invalid sink tags_json".to_owned()))?;
    let provider_kind = match tags.get("cf_provider_kind").map(String::as_str) {
        Some("google_drive") => SinkProviderKind::GoogleDrive,
        Some("aliyun_drive") => SinkProviderKind::AliyunDrive,
        _ => {
            return Ok(Err((
                "sink_scope_not_pinned",
                "Sink lacks pinned cf_provider_kind",
                409,
            )));
        }
    };
    let Some(drive_id) = tags.get("cf_drive_id").cloned() else {
        return Ok(Err((
            "sink_scope_not_pinned",
            "Sink lacks cf_drive_id",
            409,
        )));
    };
    let Some(root_folder_id) = tags.get("cf_root_folder_id").cloned() else {
        return Ok(Err((
            "sink_scope_not_pinned",
            "Sink lacks cf_root_folder_id",
            409,
        )));
    };
    let Some(object_prefix) = tags.get("cf_object_prefix").cloned() else {
        return Ok(Err((
            "sink_scope_not_pinned",
            "Sink lacks cf_object_prefix",
            409,
        )));
    };
    // R11-M2: Validate Control's receipt-verifier P-256 key pin against `cf_verifier_pubkey_hex`
    // BEFORE inserting the write-once sink attempt grant so a misconfigured or rotating
    // verifier cannot consume a write-once attempt and upload bytes whose receipt will be rejected.
    let env_verifier_pubkey = env
        .var("CARRACK_V2_SINK_VERIFIER_PUBKEY_HEX")
        .ok()
        .map(|v| v.to_string())
        .or_else(|| {
            env.secret("CARRACK_V2_SINK_VERIFIER_PUBKEY_HEX")
                .ok()
                .map(|s| s.to_string())
        });
    if let Err(err) = validate_sink_verifier_pin_for_tags(env_verifier_pubkey.as_deref(), &tags) {
        return Ok(Err(err));
    }
    // R11-H2: Bind sink grants strictly to the broker's explicitly enrolled upload grant
    // (`cf_upload_grant_id`), verifying healthy auth_state + live freshness rather than
    // selecting by highest `grant_revision` across unrelated grants on the same sink.
    let Some(upload_grant_id) = tags
        .get("cf_upload_grant_id")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
    else {
        return Ok(Err((
            "sink_upload_grant_not_pinned",
            "Sink lacks pinned cf_upload_grant_id in authoritative tags_json",
            409,
        )));
    };
    let Some(health) = database
        .prepare(
            "SELECT grant_id, grant_revision, auth_state,
                    last_probe_ok_at_ms, observer_seen_at_ms,
                    probe_max_age_ms, refresh_expires_at_ms
               FROM credential_health
              WHERE grant_id = ?1
                AND sink_id = ?2
                AND account_id = ?3
                AND endpoint_generation = ?4",
        )
        .bind(&[
            value_string(&upload_grant_id),
            value_string(&sink.sink_id),
            value_string(&sink.account_id),
            value_string(&sink.endpoint_generation),
        ])?
        .first::<GrantCredentialHealthRow>(None)
        .await?
    else {
        return Ok(Err((
            "grant_not_found",
            "No authoritative credential_health row matches pinned cf_upload_grant_id for sink/account/endpoint_generation",
            409,
        )));
    };
    if let Err(err) = validate_sink_credential_health_row(&health, now_ms) {
        return Ok(Err(err));
    }
    // R11-M1 + R14-H2 + R15-M1 + R15-L3: Always capture BOTH the dataset's live
    // `dataset_policy_activations` head AND the generation's `archive_generations_v2` birth
    // binding for EVERY sink grant, evaluating retrospective scopes against `copy_created_at_ms`!
    let lookup_policy = resolve_dataset_lookup_verify_permission(
        database,
        dataset_id,
        generation_seq,
        copy_created_at_ms,
        &tags,
    )
    .await?;
    if matches!(provider_kind, SinkProviderKind::GoogleDrive)
        && let Some(reason) = lookup_policy.denial_reason
    {
        worker::console_warn!(
            "lookup_verify_denied dataset_id={} generation_seq={} sink_id={} reason={}",
            dataset_id,
            generation_seq,
            sink.sink_id,
            reason
        );
    }
    let policy_allows_lookup_verify =
        matches!(provider_kind, SinkProviderKind::GoogleDrive) && lookup_policy.allowed;
    let dataset_policy_head = lookup_policy
        .active_activation_seq
        .zip(lookup_policy.active_policy_content_digest_hex);
    let generation_bound_activation_seq = lookup_policy.generation_bound_activation_seq;
    // R8-H6: Read sink scope revision AND D1 capability epoch in one atomic snapshot!
    let sink_snapshot =
        crate::ai_tuning_routes::load_atomic_sink_grant_snapshot(database, &sink.sink_id).await?;
    let canary_defaults = carrack_backup_contract::ai_tuning::SinkTier1Tunables::default();
    let resolved_sink = match resolve_sink_copy_frozen_tunables(
        provider_kind,
        if dataset_id == CANARY_ID {
            Some(&canary_defaults)
        } else {
            sink_snapshot.scope_config.as_ref()
        },
        if dataset_id == CANARY_ID {
            crate::cf_v2_phase1_identity::canary_grants_enabled(env, database, dataset_id).await?
        } else {
            byte_mover_grant_v2_enabled(env) && sink_snapshot.d1_byte_mover_grant_v2_enabled
        },
    ) {
        Ok(v) => v,
        Err((code, msg)) => return Ok(Err((code, msg, 409))),
    };
    Ok(Ok(ResolvedDestinationSinkGrantContext {
        sink,
        provider_kind,
        drive_id,
        root_folder_id,
        object_prefix,
        health,
        policy_allows_lookup_verify,
        dataset_policy_head,
        generation_bound_activation_seq,
        sink_snapshot,
        resolved_sink,
    }))
}

fn configured_bucket_name(env: &Env, primary: &str, fallback: &str) -> Option<String> {
    env.var(primary)
        .ok()
        .map(|v| v.to_string())
        .or_else(|| env.var(fallback).ok().map(|v| v.to_string()))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// Control Worker feature-capability env flags gating v2 signed attempt grants
/// on deployed remote verifier capability (R4-H4). Both default to `false` so
/// deploying Control ahead of Crypto/Byte-Mover or rolling a remote Worker back
/// to v1 never breaks untuned datasets or silently drops active overrides.
pub(crate) const ENV_CF_CRYPTO_GRANT_V2_ENABLED: &str = "CARRACK_CF_CRYPTO_GRANT_V2_ENABLED";
pub(crate) const ENV_CF_BYTE_MOVER_GRANT_V2_ENABLED: &str =
    "CARRACK_CF_BYTE_MOVER_GRANT_V2_ENABLED";

pub(crate) fn crypto_grant_v2_enabled(env: &Env) -> bool {
    env.var(ENV_CF_CRYPTO_GRANT_V2_ENABLED)
        .ok()
        .is_some_and(|v| v.to_string().eq_ignore_ascii_case("true"))
}

pub(crate) fn byte_mover_grant_v2_enabled(env: &Env) -> bool {
    env.var(ENV_CF_BYTE_MOVER_GRANT_V2_ENABLED)
        .ok()
        .is_some_and(|v| v.to_string().eq_ignore_ascii_case("true"))
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ResolvedSinkGrantTunables {
    pub(crate) aliyun_part_bytes: Option<u64>,
    pub(crate) aliyun_part_stall_timeout_ms: Option<u64>,
    pub(crate) gdrive_resumable_chunk_bytes: Option<u64>,
    pub(crate) retry_backoff_base_ms: Option<u64>,
    pub(crate) retry_backoff_max_ms: Option<u64>,
}

/// Resolves `frozen_ciphertext_part_bytes` for `CryptoSealEncrypt` grants (R4-H4):
/// - Unenrolled (`None`): always `Ok(None)` (v1 grant — safe during Control-first deploy).
/// - Enrolled + `v2_enabled`: always `Ok(Some(override_or_default))` (v2 grant).
/// - Enrolled + `!v2_enabled`: `Ok(None)` when cleared to `{}`, otherwise fail closed.
pub(crate) fn resolve_crypto_seal_frozen_part_bytes(
    frozen_dp: Option<&carrack_backup_contract::ai_tuning::DataPlaneTier1Tunables>,
    v2_enabled: bool,
) -> std::result::Result<Option<u64>, (&'static str, &'static str)> {
    match (frozen_dp, v2_enabled) {
        (None, _) => Ok(None),
        (Some(cfg), true)
            if cfg.crypto_ciphertext_part_bytes.is_some_and(|bytes| {
                bytes > carrack_backup_contract::ai_tuning::TIER1_GLOBAL_CRYPTO_PART_BYTES_MAX
            }) =>
        {
            Err((
                "streaming_profile_admission_closed",
                "Elevated crypto multipart geometry is outside global Tier-1 scope",
            ))
        }
        (Some(cfg), true) => Ok(Some(
            cfg.crypto_ciphertext_part_bytes
                .unwrap_or(carrack_backup_contract::ai_tuning::TIER1_DEFAULT_CRYPTO_PART_BYTES),
        )),
        (Some(cfg), false) if cfg.crypto_ciphertext_part_bytes.is_none() => Ok(None),
        (Some(_), false) => Err((
            "crypto_grant_v2_disabled",
            "Active data_plane Tier-1 override requires CARRACK_CF_CRYPTO_GRANT_V2_ENABLED=true after Crypto Worker v2 rollout",
        )),
    }
}

/// Resolves all signed transport & retry defaults for `SinkCopyVerify` grants (R4-H4, R4-M11):
/// - Unenrolled (`None`): all `None` (v1 grant — safe during Control-first deploy).
/// - Enrolled + `v2_enabled`: resolves and signs ALL effective provider AND retry defaults,
///   even after the last override is cleared (`{}`), so mixed-release Workers execute identical
///   signed transport and backoff bounds.
/// - Enrolled + `!v2_enabled`: all `None` (v1) when `{}` for rollback safety; fail closed if any
///   override remains active.
pub(crate) fn resolve_sink_copy_frozen_tunables(
    provider_kind: SinkProviderKind,
    frozen_sink: Option<&carrack_backup_contract::ai_tuning::SinkTier1Tunables>,
    v2_enabled: bool,
) -> std::result::Result<ResolvedSinkGrantTunables, (&'static str, &'static str)> {
    match (provider_kind, frozen_sink, v2_enabled) {
        (_, None, _) => Ok(ResolvedSinkGrantTunables::default()),
        (SinkProviderKind::AliyunDrive, Some(cfg), true) => {
            Ok(ResolvedSinkGrantTunables {
                aliyun_part_bytes: Some(cfg.aliyun_part_bytes.unwrap_or(
                    carrack_backup_contract::ai_tuning::TIER1_DEFAULT_ALIYUN_PART_BYTES,
                )),
                aliyun_part_stall_timeout_ms: Some(cfg.aliyun_part_stall_timeout_ms.unwrap_or(
                    carrack_backup_contract::ai_tuning::TIER1_DEFAULT_ALIYUN_STALL_TIMEOUT_MS,
                )),
                gdrive_resumable_chunk_bytes: None,
                retry_backoff_base_ms: Some(cfg.retry_backoff_base_ms.unwrap_or(
                    carrack_backup_contract::ai_tuning::TIER1_DEFAULT_RETRY_BACKOFF_BASE_MS,
                )),
                retry_backoff_max_ms: Some(cfg.retry_backoff_max_ms.unwrap_or(
                    carrack_backup_contract::ai_tuning::TIER1_DEFAULT_RETRY_BACKOFF_MAX_MS,
                )),
            })
        }
        (SinkProviderKind::GoogleDrive, Some(cfg), true) => {
            Ok(ResolvedSinkGrantTunables {
                aliyun_part_bytes: None,
                aliyun_part_stall_timeout_ms: None,
                gdrive_resumable_chunk_bytes: Some(cfg.gdrive_resumable_chunk_bytes.unwrap_or(
                    carrack_backup_contract::ai_tuning::TIER1_DEFAULT_GDRIVE_CHUNK_BYTES,
                )),
                retry_backoff_base_ms: Some(cfg.retry_backoff_base_ms.unwrap_or(
                    carrack_backup_contract::ai_tuning::TIER1_DEFAULT_RETRY_BACKOFF_BASE_MS,
                )),
                retry_backoff_max_ms: Some(cfg.retry_backoff_max_ms.unwrap_or(
                    carrack_backup_contract::ai_tuning::TIER1_DEFAULT_RETRY_BACKOFF_MAX_MS,
                )),
            })
        }
        (_, Some(cfg), false)
            if *cfg == carrack_backup_contract::ai_tuning::SinkTier1Tunables::default() =>
        {
            Ok(ResolvedSinkGrantTunables::default())
        }
        (_, Some(_), false) => Err((
            "byte_mover_grant_v2_disabled",
            "Active sink Tier-1 override requires CARRACK_CF_BYTE_MOVER_GRANT_V2_ENABLED=true after Byte Mover Worker v2 rollout",
        )),
    }
}

struct CanaryGrantSource {
    attempt_id: String,
    generation_seq: u64,
    etag: String,
    plain: Option<String>,
    frames: Option<String>,
    wire_version: Option<u64>,
    charge: Charge,
}

#[expect(
    clippy::too_many_lines,
    reason = "seal and sink grant source tuples and operation meters are explicit"
)]
async fn load_canary_grant_binding(
    db: &D1Database,
    signed: &SignedAttemptGrant,
) -> Result<Option<CanaryGrantSource>> {
    let (
        attempt_id,
        seq,
        ordinal,
        bucket,
        key,
        etag,
        digest,
        bytes,
        source_kind,
        plain,
        frames,
        version,
        meters,
    ) = match &signed.payload {
        AttemptGrantPayload::CryptoSealEncrypt {
            attempt_id,
            generation_seq,
            logical_object_id,
            staging_bucket,
            staging_key,
            staging_etag,
            expected_plaintext_sha256_hex,
            expected_plaintext_bytes,
            expected_frame_manifest_digest_hex,
            expected_pack_wire_version,
            ..
        } => {
            let cipher = carrack_backup_pack::carrenc1_encoded_bytes(*expected_plaintext_bytes)
                .map_err(|_| phase1::invalid("Invalid frozen ciphertext geometry"))?;
            (
                attempt_id,
                *generation_seq,
                logical_object_id,
                staging_bucket,
                staging_key,
                staging_etag,
                expected_plaintext_sha256_hex,
                *expected_plaintext_bytes,
                "client_staging_upload",
                Some(expected_plaintext_sha256_hex.clone()),
                Some(expected_frame_manifest_digest_hex.clone()),
                expected_pack_wire_version.map(u64::from),
                RolloutMeters {
                    r2_class_a_ops: cipher.div_ceil(256 * 1024 * 1024) + 2,
                    r2_class_b_ops: 4,
                    worker_cpu_ms: expected_plaintext_bytes.div_ceil(1 << 20) * 5 + 300,
                    worker_requests: 1,
                    do_requests: 2,
                    do_duration_gb_ms: 2_000,
                    do_rows_read: 20,
                    do_rows_written: 5,
                    r2_egress_bytes: *expected_plaintext_bytes,
                    ..Default::default()
                },
            )
        }
        AttemptGrantPayload::SinkCopyVerify {
            attempt_id,
            generation_seq,
            logical_object_id,
            ciphertext_bucket,
            ciphertext_key,
            ciphertext_etag,
            cipher_sha256_hex,
            encoded_bytes,
            ..
        } => {
            let chunks = encoded_bytes.div_ceil(64 * 1024 * 1024);
            (
                attempt_id,
                *generation_seq,
                logical_object_id,
                ciphertext_bucket,
                ciphertext_key,
                ciphertext_etag,
                cipher_sha256_hex,
                *encoded_bytes,
                "crypto_seal_encrypt",
                None,
                None,
                None,
                RolloutMeters {
                    r2_class_b_ops: chunks + 5,
                    worker_cpu_ms: encoded_bytes.div_ceil(1 << 20) * 3 + 300,
                    worker_requests: 1,
                    do_requests: chunks + 4,
                    do_duration_gb_ms: encoded_bytes.div_ceil(1 << 20) * 200 + 16_000,
                    do_rows_read: chunks * 8 + 20,
                    do_rows_written: chunks * 4 + 10,
                    r2_egress_bytes: *encoded_bytes,
                    ..Default::default()
                },
            )
        }
        _ => return Ok(None),
    };
    let source=db.prepare("SELECT w.winning_attempt_id FROM v2_publication_winners w
        JOIN v2_write_attempts s ON s.attempt_id=w.winning_attempt_id
        JOIN v2_published_r2_identities i ON i.attempt_id=s.attempt_id
        JOIN v2_write_attempts a ON a.attempt_id=?1
        WHERE w.dataset_id='canary-v2-google-001' AND w.generation_seq=?2 AND w.logical_object_id=?3
        AND w.bucket=?4 AND w.physical_key=?5 AND w.cipher_sha256_hex=?6 AND w.encoded_bytes=?7
        AND i.r2_etag=?8 AND s.attempt_kind=?9 AND s.state='published'
        AND a.plan_binding_digest_hex=s.plan_binding_digest_hex
        AND ((s.attempt_kind='client_staging_upload' AND w.winner_scope_id='staging')
            OR (s.attempt_kind='crypto_seal_encrypt' AND w.winner_scope_id='ciphertext'
                AND EXISTS (SELECT 1 FROM v2_seal_publication_evidence WHERE attempt_id=s.attempt_id)))
        AND NOT EXISTS (SELECT 1 FROM v2_temp_copy_retirements r WHERE r.attempt_id=s.attempt_id
            AND (r.state IN ('retire_committed','delete_started','absent_confirmed')
                OR EXISTS(SELECT 1 FROM v2_temp_retirement_fence_log l WHERE l.attempt_id=r.attempt_id AND l.event_kind='delete_start')))")
        .bind(&[value_string(attempt_id),value_u64(seq)?,value_string(ordinal),value_string(bucket),value_string(key),
            value_string(digest),value_u64(bytes)?,value_string(etag),value_string(source_kind)])?
        .first::<String>(Some("winning_attempt_id")).await?;
    source
        .map(|attempt_id| {
            Ok(CanaryGrantSource {
                attempt_id,
                generation_seq: seq,
                etag: etag.clone(),
                plain,
                frames,
                wire_version: version,
                charge: Charge::operation(meters)?,
            })
        })
        .transpose()
}

#[expect(
    clippy::too_many_lines,
    reason = "authorizes and signs all three D1-backed Control capability grant types with live R2 source binding and deadline clamping"
)]
async fn issue_attempt_grant(
    request: &mut Request,
    env: &Env,
    database: &D1Database,
    now_ms: u64,
) -> Result<Response> {
    let Ok(sk_secret) = env.secret(ENV_CONTROL_GRANT_SIGNING_KEY_HEX) else {
        return error_response(
            "grant_signing_key_unavailable",
            "CARRACK_CF_DATA_PLANE_GRANT_SIGNING_KEY_HEX is not configured",
            503,
        );
    };
    let signing_key = match decode_p256_signing_key_hex(&sk_secret.to_string()) {
        Ok(k) => k,
        Err(msg) => return error_response("invalid_grant_signing_key", msg, 500),
    };
    let req: IssueAttemptGrantRequest = match read_json_body(request).await {
        Ok(p) => p,
        Err(resp) => return Ok(resp),
    };

    let (signed, issued_at_ms, expires_at_ms, ledger_write) = match req {
        IssueAttemptGrantRequest::CryptoSealEncrypt {
            attempt_id,
            archive_id,
            key_id,
            staging_bucket,
            staging_key,
            staging_etag,
            expected_plaintext_sha256_hex,
            expected_plaintext_bytes,
            expected_frame_manifest_digest_hex,
            ttl_ms,
        } => {
            if !valid_archive_id(&archive_id) {
                return error_response("invalid_archive_id", "archive_id is invalid", 400);
            }
            let Some(att) = database
                .prepare(
                    "SELECT attempt_id, attempt_kind, dataset_id, generation_seq,
                            winner_scope_id, logical_object_id, repair_seq,
                            plan_binding_digest_hex, bucket, physical_key,
                            created_at_ms, upload_deadline_ms, publication_deadline_ms,
                            late_write_window_ends_at_ms, state, grant_ledger_epoch
                       FROM v2_write_attempts
                      WHERE attempt_id = ?1",
                )
                .bind(&[value_string(&attempt_id)])?
                .first::<GrantAttemptRow>(None)
                .await?
            else {
                return error_response("attempt_not_found", "Write attempt not found", 404);
            };
            if att.grant_ledger_epoch < 1 {
                return error_response(
                    "pre_migration_attempt_requires_fresh_id",
                    "Pre-migration or stale-issuer attempt is fenced across cutover; allocate a fresh attempt_id",
                    409,
                );
            }
            if att.attempt_kind != "crypto_seal_encrypt" || att.state != "live_uploading" {
                return error_response(
                    "attempt_not_eligible",
                    "Seal grant requires live_uploading crypto_seal_encrypt attempt",
                    409,
                );
            }
            // Clamp seal-encrypt grants strictly inside the attempt's upload & late-write window (H5).
            let deadline = att.upload_deadline_ms.min(att.late_write_window_ends_at_ms);
            if now_ms >= deadline {
                return error_response(
                    "attempt_deadline_expired",
                    "Write attempt upload/late-write deadline has already passed",
                    409,
                );
            }
            if att.dataset_id == CANARY_ID {
                let plan = phase1::object_plan(
                    database,
                    &att.dataset_id,
                    att.generation_seq,
                    &att.logical_object_id,
                )
                .await?;
                if plan.is_none_or(|p| {
                    p.plan_binding_digest_hex != att.plan_binding_digest_hex
                        || p.plaintext_sha256_hex != expected_plaintext_sha256_hex
                        || p.plaintext_bytes != expected_plaintext_bytes
                        || p.frame_manifest_digest_hex != expected_frame_manifest_digest_hex
                        || p.wire_version != 4
                }) || archive_id != CANARY_ID
                    || staging_bucket != phase1::Buckets::load(env)?.staging
                    || !phase1::enabled(env, &att.dataset_id)
                {
                    return error_response(
                        "canary_seal_plan_mismatch",
                        "Seal grant must match the exact frozen Phase 1 plan",
                        409,
                    );
                }
            } else if expected_plaintext_sha256_hex != att.plan_binding_digest_hex {
                return error_response(
                    "plan_binding_digest_mismatch",
                    "Expected plaintext does not match legacy attempt binding",
                    409,
                );
            }
            // Bind staging bucket + live R2 HEAD (size + exact ETag) before minting grant (H4).
            let Some(expected_staging_bucket) = configured_bucket_name(
                env,
                "CARRACK_V2_STAGING_R2_BUCKET",
                "CARRACK_V2_STAGING_R2_BUCKET_NAME",
            ) else {
                return error_response(
                    "staging_bucket_unconfigured",
                    "V2 staging bucket is not configured",
                    503,
                );
            };
            if staging_bucket != expected_staging_bucket {
                return error_response(
                    "staging_bucket_mismatch",
                    "staging_bucket disagrees with Control's authoritative V2 staging R2 bucket",
                    409,
                );
            }
            let staging_etag = if let Ok(r2_staging) = env.bucket("V2_STAGING_R2") {
                let Some(head) = r2_staging.head(&staging_key).await? else {
                    return error_response(
                        "staging_object_missing",
                        "Staging object does not exist in V2_STAGING_R2",
                        409,
                    );
                };
                if head.size() != expected_plaintext_bytes {
                    return error_response(
                        "staging_size_mismatch",
                        "V2_STAGING_R2 HEAD size disagrees with expected_plaintext_bytes",
                        409,
                    );
                }
                match normalize_and_verify_r2_head_etag(
                    &head.etag(),
                    &staging_etag,
                    "staging_etag_mismatch",
                    "V2_STAGING_R2 HEAD ETag disagrees with staging_etag",
                ) {
                    Ok(bare_etag) => bare_etag,
                    Err((code, msg, status)) => return error_response(code, msg, status),
                }
            } else {
                return error_response(
                    "staging_r2_unavailable",
                    "V2_STAGING_R2 binding is unavailable on Control Worker",
                    503,
                );
            };

            let Some(cutover) = database
                .prepare(
                    "SELECT mode, cutover_epoch, attestation_issuer_pubkey_hex,
                            rebind_verified_at_ms, rebound_legacy_key_count,
                            rebound_key_id_set_digest_hex, updated_at_ms
                       FROM crypto_keyring_cutover_state
                      WHERE singleton = 1",
                )
                .first::<KeyringCutoverRow>(None)
                .await?
            else {
                return error_response(
                    "cutover_state_missing",
                    "crypto_keyring_cutover_state singleton is missing",
                    500,
                );
            };
            if cutover.mode == "cutover_fenced" {
                return error_response(
                    "keyring_cutover_fenced",
                    "Cannot issue seal-encrypt grants while keyring cutover is fenced",
                    409,
                );
            }
            // R9-M1 + R10-M1: Require a pinned AND decodable compressed SEC1 P-256 Crypto
            // receipt issuer BEFORE consuming the write-once seal attempt in `v2_attempt_grants`!
            let Some(pinned_attestation_issuer) = cutover
                .attestation_issuer_pubkey_hex
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
            else {
                return error_response(
                    "crypto_issuer_not_pinned",
                    "crypto_keyring_cutover_state attestation_issuer_pubkey_hex is not pinned; refusing to consume write-once seal attempt",
                    409,
                );
            };
            if decode_p256_verifying_key_hex(&pinned_attestation_issuer).is_err() {
                return error_response(
                    "invalid_pinned_crypto_issuer_pubkey",
                    "Stored crypto_keyring_cutover_state attestation_issuer_pubkey_hex is not a valid compressed SEC1 P-256 public key",
                    500,
                );
            }
            if !env
                .var("CARRACK_ENVIRONMENT")
                .is_ok_and(|v| v.to_string() == "development")
                && !crate::cf_v2_generation_reservation::has_generation_escrow(
                    database,
                    &att.dataset_id,
                    att.generation_seq,
                    &archive_id,
                    &key_id,
                )
                .await?
            {
                return error_response(
                    "generation_key_backup_not_verified",
                    "Seal requires a reserved generation and matching Falcon/MacBook Air verified key backup evidence",
                    409,
                );
            }
            let key_active = if cutover.mode == "crypto_attested_only" {
                database
                    .prepare(
                        "SELECT COUNT(*) AS total
                           FROM crypto_attested_archive_keys
                          WHERE archive_id = ?1 AND key_id = ?2 AND status = 'active'",
                    )
                    .bind(&[value_string(&archive_id), value_string(&key_id)])?
                    .first::<CountRow>(None)
                    .await?
                    .map_or(0, |r| r.total)
                    > 0
            } else {
                database
                    .prepare(
                        "SELECT COUNT(*) AS total
                           FROM archive_encryption_keys
                          WHERE archive_id = ?1 AND key_id = ?2 AND status = 'active'",
                    )
                    .bind(&[value_string(&archive_id), value_string(&key_id)])?
                    .first::<CountRow>(None)
                    .await?
                    .map_or(0, |r| r.total)
                    > 0
            };
            if !key_active {
                return error_response(
                    "archive_key_not_active",
                    "Requested archive key is not active in Control's authoritative keyring",
                    409,
                );
            }
            // R8-H6: Read data_plane scope revision AND D1 capability epoch in one atomic snapshot!
            let dp_snapshot =
                crate::ai_tuning_routes::load_atomic_data_plane_grant_snapshot(database).await?;
            let crypto_ledger_write = AttemptGrantLedgerWrite {
                attempt_id: att.attempt_id.clone(),
                grant_operation: "crypto_seal_encrypt",
                credential_grant_id: None,
                credential_grant_revision: None,
                late_window_end_ms: att.late_write_window_ends_at_ms,
                snapshot_freeze_epoch: dp_snapshot.freeze_epoch,
                snapshot_d1_crypto_v2: dp_snapshot.d1_crypto_grant_v2_enabled,
                snapshot_d1_byte_mover_v2: dp_snapshot.d1_byte_mover_grant_v2_enabled,
                scope_kind: "data_plane",
                scope_id: "global".to_owned(),
                scope_config_revision: dp_snapshot.scope_config_revision,
                eligibility: AttemptGrantEligibilityGuard::CryptoSeal {
                    keyring_mode: cutover.mode,
                    cutover_epoch: cutover.cutover_epoch,
                    attestation_issuer_pubkey_hex: pinned_attestation_issuer,
                    archive_id: archive_id.clone(),
                    key_id: key_id.clone(),
                },
            };
            // R8-M2 + R8-L1: Sample issuance clock AFTER all prerequisite reads and sign via
            // the shared production CryptoSealEncrypt grant builder.
            let issued_at_ms = worker::Date::now().as_millis().max(now_ms).max(1);
            // A separate measured profile can be selected only for one
            // exact rehearsal dataset. The production budget fence is still
            // closed; never promote this value into data_plane:global.
            let scoped_streaming_part_bytes = if phase1::enabled(env, &att.dataset_id)
                || env
                    .var("CARRACK_ENVIRONMENT")
                    .is_ok_and(|v| v.to_string() == "development")
                    && env
                        .var("CARRACK_V2_CANARY_DATASET_ID")
                        .is_ok_and(|v| v.to_string() == att.dataset_id)
            {
                match env.var("CARRACK_V2_STREAMING_PROFILE_PART_BYTES") {
                    Ok(raw) => match raw.to_string().parse::<u64>() {
                        Ok(bytes) => Some(bytes),
                        Err(_) => {
                            return error_response(
                                "invalid_streaming_part_profile",
                                "Invalid scoped streaming profile",
                                409,
                            );
                        }
                    },
                    Err(_) => None,
                }
            } else {
                None
            };
            let scoped_grant_capability = if att.dataset_id == CANARY_ID {
                crate::cf_v2_phase1_identity::canary_grants_enabled(env, database, &att.dataset_id)
                    .await?
            } else {
                crypto_grant_v2_enabled(env)
            };
            let (signed, expires_at_ms) = match build_signed_crypto_seal_grant_from_snapshot(
                &signing_key,
                att.attempt_id,
                att.dataset_id,
                att.generation_seq,
                att.logical_object_id,
                archive_id,
                key_id,
                cutover.cutover_epoch,
                staging_bucket,
                staging_key,
                staging_etag,
                att.bucket,
                att.physical_key,
                att.plan_binding_digest_hex,
                expected_plaintext_sha256_hex,
                expected_plaintext_bytes,
                expected_frame_manifest_digest_hex,
                &dp_snapshot,
                scoped_grant_capability,
                scoped_streaming_part_bytes,
                ttl_ms,
                issued_at_ms,
                deadline,
            ) {
                Ok(pair) => pair,
                Err((code, msg, status)) => return error_response(code, msg, status),
            };
            (
                signed,
                issued_at_ms,
                expires_at_ms,
                Some(crypto_ledger_write),
            )
        }
        IssueAttemptGrantRequest::CryptoDecryptStream {
            archive_id,
            key_id,
            ciphertext_bucket,
            ciphertext_key,
            ciphertext_etag,
            source_ciphertext_url,
            expected_plaintext_sha256_hex,
            expected_plaintext_total_bytes,
            allowed_range_start,
            allowed_range_end,
            ttl_ms,
        } => {
            if !valid_archive_id(&archive_id) {
                return error_response("invalid_archive_id", "archive_id is invalid", 400);
            }
            let issued_at_ms = worker::Date::now().as_millis().max(now_ms).max(1);
            let ttl = ttl_ms
                .unwrap_or(DEFAULT_ATTEMPT_GRANT_TTL_MS)
                .clamp(1_000, MAX_ATTEMPT_GRANT_TTL_MS);
            let expires_at_ms = issued_at_ms.saturating_add(ttl);
            let signed = match sign_attempt_grant(
                &signing_key,
                AttemptGrantPayload::CryptoDecryptStream {
                    archive_id,
                    key_id,
                    ciphertext_bucket,
                    ciphertext_key,
                    ciphertext_etag,
                    source_ciphertext_url,
                    expected_plaintext_sha256_hex,
                    expected_plaintext_total_bytes,
                    allowed_range_start,
                    allowed_range_end,
                },
                issued_at_ms,
                expires_at_ms,
            ) {
                Ok(g) => g,
                Err(msg) => return error_response("invalid_attempt_grant", msg, 400),
            };
            (signed, issued_at_ms, expires_at_ms, None)
        }
        IssueAttemptGrantRequest::SinkCopyVerify {
            attempt_id,
            ciphertext_bucket,
            ciphertext_key,
            ciphertext_etag,
            cipher_sha256_hex,
            encoded_bytes,
            ttl_ms,
        } => {
            let Some(att) = database
                .prepare(
                    "SELECT attempt_id, attempt_kind, dataset_id, task_id, generation_seq,
                            winner_scope_id, logical_object_id, repair_seq,
                            plan_binding_digest_hex, bucket, physical_key,
                            created_at_ms, upload_deadline_ms, publication_deadline_ms,
                            late_write_window_ends_at_ms, state, grant_ledger_epoch
                       FROM v2_write_attempts
                      WHERE attempt_id = ?1",
                )
                .bind(&[value_string(&attempt_id)])?
                .first::<GrantAttemptRow>(None)
                .await?
            else {
                return error_response("attempt_not_found", "Write attempt not found", 404);
            };
            if att.grant_ledger_epoch < 1 {
                return error_response(
                    "pre_migration_attempt_requires_fresh_id",
                    "Pre-migration or stale-issuer attempt is fenced across cutover; allocate a fresh attempt_id",
                    409,
                );
            }
            if !matches!(
                att.attempt_kind.as_str(),
                "sink_copy_verify" | "backup_repair_copy"
            ) || !matches!(att.state.as_str(), "live_uploading" | "live_uploaded")
            {
                return error_response(
                    "attempt_not_eligible",
                    "Copy grant requires active sink_copy_verify or backup_repair_copy attempt",
                    409,
                );
            }
            // Clamp copy grants strictly inside the attempt's publication & late-write window (H5).
            let deadline = att
                .publication_deadline_ms
                .min(att.late_write_window_ends_at_ms);
            if now_ms >= deadline {
                return error_response(
                    "attempt_deadline_expired",
                    "Sink copy attempt deadline has already passed",
                    409,
                );
            }
            // Bind ciphertext source strictly to the authoritative published ciphertext winner
            // for THIS (dataset_id, generation_seq, logical_object_id) plus live R2 HEAD (H4).
            let Some(expected_cipher_bkt) = configured_bucket_name(
                env,
                "CARRACK_V2_CIPHERTEXT_R2_BUCKET_NAME",
                "CARRACK_V2_CIPHERTEXT_R2_BUCKET",
            ) else {
                return error_response(
                    "ciphertext_bucket_unconfigured",
                    "CARRACK_V2_CIPHERTEXT_R2_BUCKET_NAME is not configured",
                    503,
                );
            };
            let Some(winner) = database
                .prepare(
                    "SELECT bucket, physical_key, cipher_sha256_hex, encoded_bytes
                       FROM v2_publication_winners
                      WHERE dataset_id = ?1
                        AND generation_seq = ?2
                        AND logical_object_id = ?3
                        AND bucket = ?4
                      ORDER BY repair_seq DESC
                      LIMIT 1",
                )
                .bind(&[
                    value_string(&att.dataset_id),
                    value_u64(att.generation_seq)?,
                    value_string(&att.logical_object_id),
                    value_string(&expected_cipher_bkt),
                ])?
                .first::<CiphertextWinnerRow>(None)
                .await?
            else {
                return error_response(
                    "ciphertext_winner_not_published",
                    "No published R2 ciphertext winner exists for this (dataset_id, generation_seq, logical_object_id)",
                    409,
                );
            };
            if ciphertext_bucket != winner.bucket
                || ciphertext_key != winner.physical_key
                || cipher_sha256_hex != winner.cipher_sha256_hex
                || encoded_bytes != winner.encoded_bytes
                || (att.dataset_id != CANARY_ID
                    && att.plan_binding_digest_hex != winner.cipher_sha256_hex)
            {
                return error_response(
                    "ciphertext_source_mismatch",
                    "Requested ciphertext source disagrees with Control's published ciphertext winner or attempt plan binding",
                    409,
                );
            }
            if att.dataset_id == CANARY_ID {
                let plan = phase1::object_plan(
                    database,
                    &att.dataset_id,
                    att.generation_seq,
                    &att.logical_object_id,
                )
                .await?;
                if plan.is_none_or(|p| {
                    p.plan_binding_digest_hex != att.plan_binding_digest_hex
                        || p.ciphertext_bytes != encoded_bytes
                }) || !phase1::enabled(env, &att.dataset_id)
                    || att.winner_scope_id != phase1::SINK_ID
                    || ciphertext_bucket != phase1::Buckets::load(env)?.ciphertext
                {
                    return error_response(
                        "canary_sink_plan_mismatch",
                        "Sink grant must match the exact frozen Phase 1 object",
                        409,
                    );
                }
            }
            let r2_cipher = env.bucket("V2_CIPHERTEXT_R2").map_err(|_| {
                worker::Error::RustError("V2_CIPHERTEXT_R2 binding unavailable".to_owned())
            })?;
            let Some(head) = r2_cipher.head(&winner.physical_key).await? else {
                return error_response(
                    "ciphertext_object_missing",
                    "Published ciphertext winner does not exist in V2_CIPHERTEXT_R2",
                    409,
                );
            };
            if head.size() != winner.encoded_bytes {
                return error_response(
                    "ciphertext_etag_mismatch",
                    "V2_CIPHERTEXT_R2 HEAD size or ETag disagrees with published winner",
                    409,
                );
            }
            let ciphertext_etag = match normalize_and_verify_r2_head_etag(
                &head.etag(),
                &ciphertext_etag,
                "ciphertext_etag_mismatch",
                "V2_CIPHERTEXT_R2 HEAD size or ETag disagrees with published winner",
            ) {
                Ok(bare_etag) => bare_etag,
                Err((code, msg, status)) => return error_response(code, msg, status),
            };

            let dest = match resolve_destination_sink_for_grant(
                env,
                database,
                &att.winner_scope_id,
                &att.dataset_id,
                att.generation_seq,
                att.created_at_ms,
                now_ms,
            )
            .await?
            {
                Ok(ctx) => ctx,
                Err((code, msg, status)) => return error_response(code, msg, status),
            };
            if att.dataset_id == CANARY_ID
                && (!crate::cf_v2_phase1_identity::canary_grants_enabled(
                    env,
                    database,
                    &att.dataset_id,
                )
                .await?
                    || dest.sink.sink_id != phase1::SINK_ID
                    || dest.sink.account_id != phase1::ACCOUNT_ID
                    || dest.sink.endpoint_generation != phase1::ENDPOINT
                    || dest.health.grant_id != phase1::GRANT_ID
                    || dest.drive_id != "my_drive"
                    || dest.object_prefix != phase1::OBJECT_PREFIX
                    || !dest.policy_allows_lookup_verify)
            {
                return error_response(
                    "canary_sink_grant_required",
                    "Exact pinned Google sink and tracked capability required",
                    409,
                );
            }
            let canary = att.dataset_id == CANARY_ID;
            let sink_ledger_write = AttemptGrantLedgerWrite {
                attempt_id: att.attempt_id.clone(),
                grant_operation: "sink_copy_verify",
                credential_grant_id: Some(dest.health.grant_id.clone()),
                credential_grant_revision: Some(dest.health.grant_revision),
                late_window_end_ms: att.late_write_window_ends_at_ms,
                snapshot_freeze_epoch: dest.sink_snapshot.freeze_epoch,
                snapshot_d1_crypto_v2: dest.sink_snapshot.d1_crypto_grant_v2_enabled,
                snapshot_d1_byte_mover_v2: dest.sink_snapshot.d1_byte_mover_grant_v2_enabled,
                scope_kind: "sink",
                scope_id: dest.sink.sink_id.clone(),
                scope_config_revision: dest.sink_snapshot.scope_config_revision,
                eligibility: AttemptGrantEligibilityGuard::SinkCopy {
                    sink_id: dest.sink.sink_id.clone(),
                    account_id: dest.sink.account_id.clone(),
                    endpoint_generation: dest.sink.endpoint_generation.clone(),
                    tags_json: dest.sink.tags_json.clone(),
                    credential_grant_id: dest.health.grant_id.clone(),
                    credential_grant_revision: dest.health.grant_revision,
                    dataset_id: att.dataset_id.clone(),
                    generation_seq: att.generation_seq,
                    dataset_policy_head: dest.dataset_policy_head,
                    generation_bound_activation_seq: dest.generation_bound_activation_seq,
                    repair_source: None,
                },
            };
            let payload = AttemptGrantPayload::SinkCopyVerify {
                attempt_id: att.attempt_id,
                dataset_id: att.dataset_id,
                generation_seq: att.generation_seq,
                logical_object_id: att.logical_object_id,
                repair_seq: att.repair_seq,
                sink_id: dest.sink.sink_id,
                provider_kind: dest.provider_kind,
                account_id: dest.sink.account_id,
                grant_id: dest.health.grant_id,
                endpoint_generation: dest.sink.endpoint_generation,
                drive_id: dest.drive_id,
                root_folder_id: dest.root_folder_id,
                object_prefix: dest.object_prefix,
                remote_object_name: att.physical_key,
                ciphertext_bucket: winner.bucket,
                ciphertext_key: winner.physical_key,
                ciphertext_etag,
                cipher_sha256_hex: winner.cipher_sha256_hex,
                encoded_bytes: winner.encoded_bytes,
                policy_allows_lookup_verify: dest.policy_allows_lookup_verify,
                // R10-H2 + R12-H2: Always sign receipt-digest requirement AND exact eligible
                // credential `grant_revision` independently of Tier-1 tuning!
                require_grant_digest_in_receipt: Some(true),
                grant_revision: Some(dest.health.grant_revision),
                frozen_aliyun_part_bytes: dest.resolved_sink.aliyun_part_bytes,
                frozen_aliyun_part_stall_timeout_ms: dest
                    .resolved_sink
                    .aliyun_part_stall_timeout_ms,
                frozen_gdrive_resumable_chunk_bytes: if canary {
                    Some(64 * 1024 * 1024)
                } else {
                    dest.resolved_sink.gdrive_resumable_chunk_bytes
                },
                frozen_retry_backoff_base_ms: dest.resolved_sink.retry_backoff_base_ms,
                frozen_retry_backoff_max_ms: dest.resolved_sink.retry_backoff_max_ms,
            };
            // R8-M2: Sample issuance time AFTER body parsing, R2 HEAD, and all D1 prerequisite
            // reads so slow prerequisites cannot consume a write-once attempt with an already-expired
            // grant; re-clamp against the hard attempt deadline and stall timeout right before signing!
            let issued_at_ms = worker::Date::now().as_millis().max(now_ms).max(1);
            let ttl = ttl_ms
                .unwrap_or(DEFAULT_ATTEMPT_GRANT_TTL_MS)
                .clamp(1_000, MAX_ATTEMPT_GRANT_TTL_MS);
            let expires_at_ms = issued_at_ms.saturating_add(ttl).min(deadline);
            if expires_at_ms <= issued_at_ms {
                return error_response(
                    "attempt_deadline_expired",
                    "Attempt deadline has already passed before grant issuance",
                    409,
                );
            }
            if let Some(stall_ms) = dest.resolved_sink.aliyun_part_stall_timeout_ms {
                let grant_lifetime_ms = expires_at_ms.saturating_sub(issued_at_ms);
                if stall_ms > grant_lifetime_ms / 2 {
                    return error_response(
                        "stall_timeout_exceeds_grant_lifetime",
                        &format!(
                            "Frozen Aliyun stall timeout {stall_ms}ms exceeds half of clamped grant lifetime {grant_lifetime_ms}ms"
                        ),
                        409,
                    );
                }
            }
            let signed =
                match sign_attempt_grant(&signing_key, payload, issued_at_ms, expires_at_ms) {
                    Ok(g) => g,
                    Err(msg) => return error_response("invalid_attempt_grant", msg, 400),
                };
            (signed, issued_at_ms, expires_at_ms, Some(sink_ledger_write))
        }
        IssueAttemptGrantRequest::BackupRepairCopy {
            attempt_id,
            source_sink_id,
            source_remote_file_id,
            source_remote_revision_id,
            cipher_sha256_hex,
            encoded_bytes,
            ttl_ms,
        } => {
            // R14-H1: Issue a tracked v2 `backup_repair_copy` grant authorized strictly from a
            // verified surviving cloud-sink replica (`source_sink_id`) without touching R2!
            let Some(att) = database
                .prepare(
                    "SELECT attempt_id, attempt_kind, dataset_id, task_id, generation_seq,
                            winner_scope_id, logical_object_id, repair_seq,
                            plan_binding_digest_hex, bucket, physical_key,
                            created_at_ms, upload_deadline_ms, publication_deadline_ms,
                            late_write_window_ends_at_ms, state, grant_ledger_epoch
                       FROM v2_write_attempts
                      WHERE attempt_id = ?1",
                )
                .bind(&[value_string(&attempt_id)])?
                .first::<GrantAttemptRow>(None)
                .await?
            else {
                return error_response("attempt_not_found", "Write attempt not found", 404);
            };
            if att.grant_ledger_epoch < 1 {
                return error_response(
                    "pre_migration_attempt_requires_fresh_id",
                    "Pre-migration or stale-issuer attempt is fenced across cutover; allocate a fresh attempt_id",
                    409,
                );
            }
            if att.attempt_kind != "backup_repair_copy"
                || att.repair_seq == 0
                || !matches!(att.state.as_str(), "live_uploading" | "live_uploaded")
            {
                return error_response(
                    "attempt_not_eligible",
                    "Repair grant requires active backup_repair_copy attempt with repair_seq >= 1",
                    409,
                );
            }
            if source_sink_id == att.winner_scope_id {
                return error_response(
                    "repair_source_equals_target",
                    "Repair source_sink_id must differ from destination winner_scope_id",
                    409,
                );
            }
            let deadline = att
                .publication_deadline_ms
                .min(att.late_write_window_ends_at_ms);
            if now_ms >= deadline {
                return error_response(
                    "attempt_deadline_expired",
                    "Backup repair attempt deadline has already passed",
                    409,
                );
            }
            if let Some(ref tid) = att.task_id {
                let Some(task_binding) = database
                    .prepare(
                        "SELECT dataset_id, generation_seq, target_sink_id, source_sink_id
                           FROM v2_backup_repair_tasks
                          WHERE task_id = ?1",
                    )
                    .bind(&[value_string(tid)])?
                    .first::<RepairTaskBindingRow>(None)
                    .await?
                else {
                    return error_response(
                        "repair_task_not_found",
                        "Attempt task_id does not match an authoritative v2_backup_repair_tasks row",
                        409,
                    );
                };
                if task_binding.dataset_id != att.dataset_id
                    || task_binding.generation_seq != att.generation_seq
                    || task_binding.target_sink_id != att.winner_scope_id
                    || task_binding.source_sink_id != source_sink_id
                {
                    return error_response(
                        "repair_task_mismatch",
                        "Repair grant request disagrees with authoritative v2_backup_repair_tasks binding",
                        409,
                    );
                }
            }
            let predecessor_repair_seq = att.repair_seq - 1;
            let Some(predecessor) = database
                .prepare(
                    "SELECT cipher_sha256_hex, encoded_bytes
                       FROM v2_publication_winners
                      WHERE dataset_id = ?1
                        AND generation_seq = ?2
                        AND winner_scope_id = ?3
                        AND logical_object_id = ?4
                        AND repair_seq = ?5",
                )
                .bind(&[
                    value_string(&att.dataset_id),
                    value_u64(att.generation_seq)?,
                    value_string(&att.winner_scope_id),
                    value_string(&att.logical_object_id),
                    value_u64(predecessor_repair_seq)?,
                ])?
                .first::<PredecessorWinnerDigestRow>(None)
                .await?
            else {
                return error_response(
                    "repair_predecessor_missing",
                    "Destination sink lacks required repair_seq - 1 predecessor winner for backup_repair_copy",
                    409,
                );
            };
            if cipher_sha256_hex != predecessor.cipher_sha256_hex
                || encoded_bytes != predecessor.encoded_bytes
                || att.plan_binding_digest_hex != predecessor.cipher_sha256_hex
            {
                return error_response(
                    "repair_predecessor_digest_mismatch",
                    "Requested repair digest or size disagrees with destination predecessor winner or attempt plan binding",
                    409,
                );
            }
            let Some(source_sink) = database
                .prepare(
                    "SELECT sink_id, account_id, endpoint_generation, status, tags_json
                       FROM v2_archive_sink_inventory
                      WHERE sink_id = ?1",
                )
                .bind(&[value_string(&source_sink_id)])?
                .first::<GrantSinkInventoryRow>(None)
                .await?
            else {
                return error_response(
                    "source_sink_not_registered",
                    "Surviving repair source sink is not registered in D1",
                    409,
                );
            };
            if !matches!(source_sink.status.as_str(), "active" | "draining") {
                return error_response(
                    "source_sink_not_active",
                    "Surviving repair source sink must be active or draining",
                    409,
                );
            }
            let source_tags: BTreeMap<String, String> =
                serde_json::from_str(&source_sink.tags_json).map_err(|_| {
                    worker::Error::RustError("invalid source sink tags_json".to_owned())
                })?;
            let source_provider_kind = match source_tags.get("cf_provider_kind").map(String::as_str)
            {
                Some("google_drive") => SinkProviderKind::GoogleDrive,
                Some("aliyun_drive") => SinkProviderKind::AliyunDrive,
                _ => {
                    return error_response(
                        "source_sink_scope_not_pinned",
                        "Surviving repair source sink lacks pinned cf_provider_kind",
                        409,
                    );
                }
            };
            // R15-H1: Bind the surviving source sink's pinned broker credential grant + live
            // revision into the signed BackupRepairCopy grant so the source SinkAccountDO can
            // enforce exact credential revision parity during repair reads!
            let Some(source_upload_grant_id) = source_tags
                .get("cf_upload_grant_id")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
            else {
                return error_response(
                    "source_sink_credential_not_pinned",
                    "Surviving repair source sink lacks pinned cf_upload_grant_id in authoritative tags_json",
                    409,
                );
            };
            let Some(source_health) = database
                .prepare(
                    "SELECT grant_id, grant_revision, auth_state,
                            last_probe_ok_at_ms, observer_seen_at_ms,
                            probe_max_age_ms, refresh_expires_at_ms
                       FROM credential_health
                      WHERE grant_id = ?1
                        AND sink_id = ?2
                        AND account_id = ?3
                        AND endpoint_generation = ?4",
                )
                .bind(&[
                    value_string(&source_upload_grant_id),
                    value_string(&source_sink.sink_id),
                    value_string(&source_sink.account_id),
                    value_string(&source_sink.endpoint_generation),
                ])?
                .first::<GrantCredentialHealthRow>(None)
                .await?
            else {
                return error_response(
                    "source_grant_not_found",
                    "No authoritative credential_health row matches surviving source sink cf_upload_grant_id",
                    409,
                );
            };
            if let Err((code, msg, status)) =
                validate_sink_credential_health_row(&source_health, now_ms)
            {
                return error_response(code, msg, status);
            }
            let Some(source_winner) = database
                .prepare(
                    "SELECT repair_seq, remote_drive_id, remote_file_id,
                            remote_revision_id, remote_content_hash,
                            cipher_sha256_hex, encoded_bytes
                       FROM v2_publication_winners
                      WHERE dataset_id = ?1
                        AND generation_seq = ?2
                        AND winner_scope_id = ?3
                        AND logical_object_id = ?4
                      ORDER BY repair_seq DESC
                      LIMIT 1",
                )
                .bind(&[
                    value_string(&att.dataset_id),
                    value_u64(att.generation_seq)?,
                    value_string(&source_sink.sink_id),
                    value_string(&att.logical_object_id),
                ])?
                .first::<SurvivingSinkWinnerRow>(None)
                .await?
            else {
                return error_response(
                    "repair_source_winner_missing",
                    "No published surviving sink winner exists on source_sink_id for this object",
                    409,
                );
            };
            let (
                Some(source_remote_drive_id),
                Some(obs_source_file_id),
                Some(obs_source_rev_id),
                Some(source_remote_content_hash),
            ) = (
                source_winner
                    .remote_drive_id
                    .filter(|s| !s.trim().is_empty()),
                source_winner
                    .remote_file_id
                    .filter(|s| !s.trim().is_empty()),
                source_winner
                    .remote_revision_id
                    .filter(|s| !s.trim().is_empty()),
                source_winner
                    .remote_content_hash
                    .filter(|s| !s.trim().is_empty()),
            )
            else {
                return error_response(
                    "repair_source_identity_incomplete",
                    "Surviving source sink winner lacks complete remote locator identity",
                    409,
                );
            };
            if obs_source_file_id != source_remote_file_id
                || obs_source_rev_id != source_remote_revision_id
                || source_winner.cipher_sha256_hex != cipher_sha256_hex
                || source_winner.encoded_bytes != encoded_bytes
            {
                return error_response(
                    "repair_source_winner_mismatch",
                    "Requested repair source file_id, revision_id, digest, or size disagrees with authoritative surviving sink winner",
                    409,
                );
            }
            let dest = match resolve_destination_sink_for_grant(
                env,
                database,
                &att.winner_scope_id,
                &att.dataset_id,
                att.generation_seq,
                att.created_at_ms,
                now_ms,
            )
            .await?
            {
                Ok(ctx) => ctx,
                Err((code, msg, status)) => return error_response(code, msg, status),
            };
            // When `archive_generations_v2` tracks this generation, require a verified
            // `replica_proofs_v2` row on the surviving source sink too!
            let require_source_replica_proof = dest.generation_bound_activation_seq.is_some();
            if require_source_replica_proof {
                let proof_present = database
                    .prepare(
                        "SELECT 1 AS present
                           FROM replica_proofs_v2
                          WHERE dataset_id = ?1
                            AND generation_seq = ?2
                            AND sink_id = ?3
                            AND account_id = ?4
                            AND endpoint_generation = ?5
                          LIMIT 1",
                    )
                    .bind(&[
                        value_string(&att.dataset_id),
                        value_u64(att.generation_seq)?,
                        value_string(&source_sink.sink_id),
                        value_string(&source_sink.account_id),
                        value_string(&source_sink.endpoint_generation),
                    ])?
                    .first::<ExistsFlagRow>(None)
                    .await?
                    .is_some_and(|r| r.present == 1);
                if !proof_present {
                    return error_response(
                        "repair_source_replica_proof_missing",
                        "Surviving repair source sink lacks a verified replica_proofs_v2 row for this generation",
                        409,
                    );
                }
            }
            let repair_ledger_write = AttemptGrantLedgerWrite {
                attempt_id: att.attempt_id.clone(),
                grant_operation: "backup_repair_copy",
                credential_grant_id: Some(dest.health.grant_id.clone()),
                credential_grant_revision: Some(dest.health.grant_revision),
                late_window_end_ms: att.late_write_window_ends_at_ms,
                snapshot_freeze_epoch: dest.sink_snapshot.freeze_epoch,
                snapshot_d1_crypto_v2: dest.sink_snapshot.d1_crypto_grant_v2_enabled,
                snapshot_d1_byte_mover_v2: dest.sink_snapshot.d1_byte_mover_grant_v2_enabled,
                scope_kind: "sink",
                scope_id: dest.sink.sink_id.clone(),
                scope_config_revision: dest.sink_snapshot.scope_config_revision,
                eligibility: AttemptGrantEligibilityGuard::SinkCopy {
                    sink_id: dest.sink.sink_id.clone(),
                    account_id: dest.sink.account_id.clone(),
                    endpoint_generation: dest.sink.endpoint_generation.clone(),
                    tags_json: dest.sink.tags_json.clone(),
                    credential_grant_id: dest.health.grant_id.clone(),
                    credential_grant_revision: dest.health.grant_revision,
                    dataset_id: att.dataset_id.clone(),
                    generation_seq: att.generation_seq,
                    dataset_policy_head: dest.dataset_policy_head,
                    generation_bound_activation_seq: dest.generation_bound_activation_seq,
                    repair_source: Some(Box::new(BackupRepairSourceGuard {
                        logical_object_id: att.logical_object_id.clone(),
                        target_sink_id: dest.sink.sink_id.clone(),
                        predecessor_repair_seq,
                        source_sink_id: source_sink.sink_id.clone(),
                        source_account_id: source_sink.account_id.clone(),
                        source_grant_id: source_health.grant_id.clone(),
                        source_grant_revision: source_health.grant_revision,
                        source_endpoint_generation: source_sink.endpoint_generation.clone(),
                        source_winner_repair_seq: source_winner.repair_seq,
                        source_remote_drive_id: source_remote_drive_id.clone(),
                        source_remote_file_id: obs_source_file_id.clone(),
                        source_remote_revision_id: obs_source_rev_id.clone(),
                        source_remote_content_hash: source_remote_content_hash.clone(),
                        cipher_sha256_hex: source_winner.cipher_sha256_hex.clone(),
                        encoded_bytes: source_winner.encoded_bytes,
                        require_source_replica_proof,
                    })),
                },
            };
            let payload = AttemptGrantPayload::BackupRepairCopy {
                attempt_id: att.attempt_id,
                dataset_id: att.dataset_id,
                generation_seq: att.generation_seq,
                logical_object_id: att.logical_object_id,
                repair_seq: att.repair_seq,
                sink_id: dest.sink.sink_id,
                provider_kind: dest.provider_kind,
                account_id: dest.sink.account_id,
                grant_id: dest.health.grant_id,
                endpoint_generation: dest.sink.endpoint_generation,
                drive_id: dest.drive_id,
                root_folder_id: dest.root_folder_id,
                object_prefix: dest.object_prefix,
                remote_object_name: att.physical_key,
                source_sink_id: source_sink.sink_id,
                source_provider_kind,
                source_account_id: source_sink.account_id,
                source_grant_id: source_health.grant_id,
                source_grant_revision: source_health.grant_revision,
                source_endpoint_generation: source_sink.endpoint_generation,
                source_remote_drive_id,
                source_remote_file_id: obs_source_file_id,
                source_remote_revision_id: obs_source_rev_id,
                source_remote_content_hash,
                cipher_sha256_hex: source_winner.cipher_sha256_hex,
                encoded_bytes: source_winner.encoded_bytes,
                policy_allows_lookup_verify: dest.policy_allows_lookup_verify,
                require_grant_digest_in_receipt: Some(true),
                grant_revision: Some(dest.health.grant_revision),
                frozen_aliyun_part_bytes: dest.resolved_sink.aliyun_part_bytes,
                frozen_aliyun_part_stall_timeout_ms: dest
                    .resolved_sink
                    .aliyun_part_stall_timeout_ms,
                frozen_gdrive_resumable_chunk_bytes: dest
                    .resolved_sink
                    .gdrive_resumable_chunk_bytes,
                frozen_retry_backoff_base_ms: dest.resolved_sink.retry_backoff_base_ms,
                frozen_retry_backoff_max_ms: dest.resolved_sink.retry_backoff_max_ms,
            };
            let issued_at_ms = worker::Date::now().as_millis().max(now_ms).max(1);
            let ttl = ttl_ms
                .unwrap_or(DEFAULT_ATTEMPT_GRANT_TTL_MS)
                .clamp(1_000, MAX_ATTEMPT_GRANT_TTL_MS);
            let expires_at_ms = issued_at_ms.saturating_add(ttl).min(deadline);
            if expires_at_ms <= issued_at_ms {
                return error_response(
                    "attempt_deadline_expired",
                    "Attempt deadline has already passed before repair grant issuance",
                    409,
                );
            }
            if let Some(stall_ms) = dest.resolved_sink.aliyun_part_stall_timeout_ms {
                let grant_lifetime_ms = expires_at_ms.saturating_sub(issued_at_ms);
                if stall_ms > grant_lifetime_ms / 2 {
                    return error_response(
                        "stall_timeout_exceeds_grant_lifetime",
                        &format!(
                            "Frozen Aliyun stall timeout {stall_ms}ms exceeds half of clamped grant lifetime {grant_lifetime_ms}ms"
                        ),
                        409,
                    );
                }
            }
            let signed =
                match sign_attempt_grant(&signing_key, payload, issued_at_ms, expires_at_ms) {
                    Ok(g) => g,
                    Err(msg) => return error_response("invalid_attempt_grant", msg, 400),
                };
            (
                signed,
                issued_at_ms,
                expires_at_ms,
                Some(repair_ledger_write),
            )
        }
    };

    let signed_dataset = match &signed.payload {
        AttemptGrantPayload::CryptoSealEncrypt { dataset_id, .. }
        | AttemptGrantPayload::SinkCopyVerify { dataset_id, .. } => Some(dataset_id.as_str()),
        _ => None,
    };
    let canary = signed_dataset == Some(CANARY_ID);
    if !canary && !phase1::development(env) {
        return error_response(
            "v2_rollout_admission_closed",
            "Only Phase 1 tracked write grants are admitted",
            409,
        );
    }
    let source_binding = if canary {
        match load_canary_grant_binding(database, &signed).await? {
            Some(v) => Some(v),
            None => {
                return error_response(
                    "canary_grant_source_mismatch",
                    "Grant source must be the exact published frozen-plan winner",
                    409,
                );
            }
        }
    } else {
        None
    };
    // Check at the last possible point, after the signed expiry has been
    // frozen. A concurrent linearized commit drains all earlier (<= 10 min)
    // grants before the physical executor may delete. Later grants are fenced,
    // including after Class B copy tombstone compaction.
    let source_r2 = match &signed.payload {
        AttemptGrantPayload::CryptoSealEncrypt {
            staging_bucket,
            staging_key,
            ..
        } => Some((staging_bucket, staging_key)),
        AttemptGrantPayload::CryptoDecryptStream {
            ciphertext_bucket,
            ciphertext_key,
            source_ciphertext_url: None,
            ..
        }
        | AttemptGrantPayload::SinkCopyVerify {
            ciphertext_bucket,
            ciphertext_key,
            ..
        } => Some((ciphertext_bucket, ciphertext_key)),
        _ => None,
    };
    if let Some((bucket, key)) = source_r2
        && crate::v2_committed_r2_delete::source_retired(database, bucket, key).await?
    {
        return error_response(
            "source_r2_retirement_committed",
            "The linearized copy retirement has fenced new R2 read grants",
            409,
        );
    }

    // R11-M4: Derive ledger schema version from the actual signed canonical envelope
    // (`uses_v2_grant_envelope()`), so untuned tracked grants carrying `require_grant_digest_in_receipt: Some(true)`
    // record version `2` matching their signed v2 domain framing!
    let grant_schema_version = grant_schema_version_for_payload(&signed.payload);
    // R7-H5 + R8-H2 + R8-H3 + R8-H6 + R8-M2: Persist the write-once attempt grant digest,
    // schema version, optional provider credential grant_id, and strict grant expiry in D1
    // BEFORE releasing the signed grant — conditioned on BOTH capability epoch AND scope
    // revision still matching the atomic snapshot!
    if let Some(lw) = ledger_write {
        let attempt_grant_digest_hex = match signed_attempt_grant_digest_hex(&signed) {
            Ok(d) => d,
            Err(msg) => return error_response("invalid_attempt_grant", msg, 500),
        };
        let record_expires_at_ms = lw
            .late_window_end_ms
            .max(expires_at_ms)
            .saturating_add(30 * 86_400_000);
        let stmt = match &lw.eligibility {
            AttemptGrantEligibilityGuard::CryptoSeal {
                keyring_mode,
                cutover_epoch,
                attestation_issuer_pubkey_hex,
                archive_id,
                key_id,
            } => {
                let key_table_predicate = if keyring_mode == "crypto_attested_only" {
                    "EXISTS (
                         SELECT 1 FROM crypto_attested_archive_keys k
                          WHERE k.archive_id = ?19
                            AND k.key_id = ?20
                            AND k.status = 'active'
                     )"
                } else {
                    "EXISTS (
                         SELECT 1 FROM archive_encryption_keys k
                          WHERE k.archive_id = ?19
                            AND k.key_id = ?20
                            AND k.status = 'active'
                     )"
                };
                database
                    .prepare(format!(
                        "INSERT INTO v2_attempt_grants (
                             attempt_id, grant_operation, grant_schema_version,
                             attempt_grant_digest_hex, credential_grant_id,
                             credential_grant_revision,
                             issued_at_ms, grant_expires_at_ms, expires_at_ms
                         )
                         SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9
                          WHERE EXISTS (
                                    SELECT 1 FROM tier1_tuning_freeze_state f
                                     WHERE f.singleton = 1
                                       AND f.freeze_epoch = ?10
                                       AND f.crypto_grant_v2_enabled = ?11
                                       AND f.byte_mover_grant_v2_enabled = ?12
                                )
                            AND (
                                    (?13 = 0 AND NOT EXISTS (
                                        SELECT 1 FROM tier1_tuning_scopes s
                                         WHERE s.scope_kind = ?14
                                           AND s.scope_id = ?15
                                    ))
                                 OR (?13 > 0 AND EXISTS (
                                        SELECT 1 FROM tier1_tuning_scopes s
                                         WHERE s.scope_kind = ?14
                                           AND s.scope_id = ?15
                                           AND s.config_revision = ?13
                                    ))
                                )
                            AND EXISTS (
                                    SELECT 1 FROM crypto_keyring_cutover_state c
                                     WHERE c.singleton = 1
                                       AND c.mode = ?16
                                       AND c.cutover_epoch = ?17
                                       AND c.attestation_issuer_pubkey_hex = ?18
                                )
                            AND {key_table_predicate}"
                    ))
                    .bind(&[
                        value_string(&lw.attempt_id),
                        value_string(lw.grant_operation),
                        value_u64(grant_schema_version)?,
                        value_string(&attempt_grant_digest_hex),
                        value_opt_string(lw.credential_grant_id.as_deref()),
                        value_opt_u64(lw.credential_grant_revision)?,
                        value_u64(issued_at_ms)?,
                        value_u64(expires_at_ms)?,
                        value_u64(record_expires_at_ms)?,
                        value_u64(lw.snapshot_freeze_epoch)?,
                        value_u64(u64::from(lw.snapshot_d1_crypto_v2))?,
                        value_u64(u64::from(lw.snapshot_d1_byte_mover_v2))?,
                        value_u64(lw.scope_config_revision)?,
                        value_string(lw.scope_kind),
                        value_string(&lw.scope_id),
                        value_string(keyring_mode),
                        value_u64(*cutover_epoch)?,
                        value_string(attestation_issuer_pubkey_hex),
                        value_string(archive_id),
                        value_string(key_id),
                    ])?
            }
            AttemptGrantEligibilityGuard::SinkCopy {
                sink_id,
                account_id,
                endpoint_generation,
                tags_json,
                credential_grant_id,
                credential_grant_revision,
                dataset_id,
                generation_seq,
                dataset_policy_head,
                generation_bound_activation_seq,
                repair_source,
            } => {
                use std::fmt::Write as _;
                let mut sql = String::from(
                    "INSERT INTO v2_attempt_grants (
                         attempt_id, grant_operation, grant_schema_version,
                         attempt_grant_digest_hex, credential_grant_id,
                         credential_grant_revision,
                         issued_at_ms, grant_expires_at_ms, expires_at_ms
                     )
                     SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9
                      WHERE EXISTS (
                                SELECT 1 FROM tier1_tuning_freeze_state f
                                 WHERE f.singleton = 1
                                   AND f.freeze_epoch = ?10
                                   AND f.crypto_grant_v2_enabled = ?11
                                   AND f.byte_mover_grant_v2_enabled = ?12
                            )
                        AND (
                                (?13 = 0 AND NOT EXISTS (
                                    SELECT 1 FROM tier1_tuning_scopes s
                                     WHERE s.scope_kind = ?14
                                       AND s.scope_id = ?15
                                ))
                             OR (?13 > 0 AND EXISTS (
                                    SELECT 1 FROM tier1_tuning_scopes s
                                     WHERE s.scope_kind = ?14
                                       AND s.scope_id = ?15
                                       AND s.config_revision = ?13
                                ))
                            )
                        AND EXISTS (
                                SELECT 1 FROM v2_archive_sink_inventory i
                                 WHERE i.sink_id = ?16
                                   AND i.status = 'active'
                                   AND i.account_id = ?17
                                   AND i.endpoint_generation = ?18
                                   AND i.tags_json = ?19
                            )
                        AND EXISTS (
                                SELECT 1 FROM credential_health h
                                 WHERE h.grant_id = ?20
                                   AND h.sink_id = ?16
                                   AND h.account_id = ?17
                                   AND h.endpoint_generation = ?18
                                   AND h.grant_revision = ?21
                                   AND h.auth_state = 'healthy'
                                   AND h.last_probe_ok_at_ms IS NOT NULL
                                   AND h.last_probe_ok_at_ms + h.probe_max_age_ms
                                       > MAX(?7, CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER))
                                   AND h.observer_seen_at_ms + h.probe_max_age_ms
                                       > MAX(?7, CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER))
                                   AND (
                                       h.refresh_expires_at_ms IS NULL
                                       OR h.refresh_expires_at_ms
                                           > MAX(?7, CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER))
                                   )
                            )",
                );
                let mut params: Vec<JsValue> = vec![
                    value_string(&lw.attempt_id),
                    value_string(lw.grant_operation),
                    value_u64(grant_schema_version)?,
                    value_string(&attempt_grant_digest_hex),
                    value_opt_string(lw.credential_grant_id.as_deref()),
                    value_opt_u64(lw.credential_grant_revision)?,
                    value_u64(issued_at_ms)?,
                    value_u64(expires_at_ms)?,
                    value_u64(record_expires_at_ms)?,
                    value_u64(lw.snapshot_freeze_epoch)?,
                    value_u64(u64::from(lw.snapshot_d1_crypto_v2))?,
                    value_u64(u64::from(lw.snapshot_d1_byte_mover_v2))?,
                    value_u64(lw.scope_config_revision)?,
                    value_string(lw.scope_kind),
                    value_string(&lw.scope_id),
                    value_string(sink_id),
                    value_string(account_id),
                    value_string(endpoint_generation),
                    value_string(tags_json),
                    value_string(credential_grant_id),
                    value_u64(*credential_grant_revision)?,
                    value_string(dataset_id),
                    value_u64(*generation_seq)?,
                ];
                // ?22 = dataset_id, ?23 = generation_seq
                if let Some((policy_seq, policy_digest)) = dataset_policy_head {
                    let p_seq = params.len() + 1;
                    let p_dig = p_seq + 1;
                    params.push(value_u64(*policy_seq)?);
                    params.push(value_string(policy_digest));
                    let _ = write!(
                        sql,
                        " AND (
                              SELECT act.activation_seq
                                FROM dataset_policy_activations act
                               WHERE act.dataset_id = ?22
                               ORDER BY act.activation_seq DESC
                               LIMIT 1
                          ) = ?{p_seq}
                          AND EXISTS (
                              SELECT 1 FROM dataset_policy_activations act
                               WHERE act.dataset_id = ?22
                                 AND act.activation_seq = ?{p_seq}
                                 AND act.policy_content_digest_hex = ?{p_dig}
                          )"
                    );
                } else {
                    sql.push_str(
                        " AND NOT EXISTS (
                              SELECT 1 FROM dataset_policy_activations act
                               WHERE act.dataset_id = ?22
                          )",
                    );
                }
                if let Some(gen_act_seq) = generation_bound_activation_seq {
                    let p_gen_act = params.len() + 1;
                    params.push(value_u64(*gen_act_seq)?);
                    let _ = write!(
                        sql,
                        " AND EXISTS (
                              SELECT 1 FROM archive_generations_v2 g
                               WHERE g.dataset_id = ?22
                                 AND g.generation_seq = ?23
                                 AND g.activation_seq = ?{p_gen_act}
                          )"
                    );
                } else {
                    sql.push_str(
                        " AND NOT EXISTS (
                              SELECT 1 FROM archive_generations_v2 g
                               WHERE g.dataset_id = ?22
                                 AND g.generation_seq = ?23
                          )",
                    );
                }
                if let Some(src) = repair_source {
                    let p_obj = params.len() + 1;
                    let p_tgt = p_obj + 1;
                    let p_prev_seq = p_obj + 2;
                    let p_src_sink = p_obj + 3;
                    let p_src_acct = p_obj + 4;
                    let p_src_gid = p_obj + 5;
                    let p_src_cred_rev = p_obj + 6;
                    let p_src_eg = p_obj + 7;
                    let p_src_seq = p_obj + 8;
                    let p_src_drv = p_obj + 9;
                    let p_src_file = p_obj + 10;
                    let p_src_remote_rev = p_obj + 11;
                    let p_src_hash = p_obj + 12;
                    let p_sha = p_obj + 13;
                    let p_bytes = p_obj + 14;
                    params.push(value_string(&src.logical_object_id));
                    params.push(value_string(&src.target_sink_id));
                    params.push(value_u64(src.predecessor_repair_seq)?);
                    params.push(value_string(&src.source_sink_id));
                    params.push(value_string(&src.source_account_id));
                    params.push(value_string(&src.source_grant_id));
                    params.push(value_u64(src.source_grant_revision)?);
                    params.push(value_string(&src.source_endpoint_generation));
                    params.push(value_u64(src.source_winner_repair_seq)?);
                    params.push(value_string(&src.source_remote_drive_id));
                    params.push(value_string(&src.source_remote_file_id));
                    params.push(value_string(&src.source_remote_revision_id));
                    params.push(value_string(&src.source_remote_content_hash));
                    params.push(value_string(&src.cipher_sha256_hex));
                    params.push(value_u64(src.encoded_bytes)?);
                    let _ = write!(
                        sql,
                        " AND EXISTS (
                              SELECT 1 FROM v2_archive_sink_inventory si
                               WHERE si.sink_id = ?{p_src_sink}
                                 AND si.status IN ('active', 'draining')
                                 AND si.account_id = ?{p_src_acct}
                                 AND si.endpoint_generation = ?{p_src_eg}
                          )
                          AND EXISTS (
                              SELECT 1 FROM credential_health sch
                               WHERE sch.grant_id = ?{p_src_gid}
                                 AND sch.sink_id = ?{p_src_sink}
                                 AND sch.grant_revision = ?{p_src_cred_rev}
                                 AND sch.account_id = ?{p_src_acct}
                                 AND sch.endpoint_generation = ?{p_src_eg}
                                 AND sch.auth_state = 'healthy'
                                 AND sch.last_probe_ok_at_ms IS NOT NULL
                                 AND sch.last_probe_ok_at_ms + sch.probe_max_age_ms
                                     > MAX(?7, CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER))
                                 AND sch.observer_seen_at_ms + sch.probe_max_age_ms
                                     > MAX(?7, CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER))
                                 AND (
                                     sch.refresh_expires_at_ms IS NULL
                                     OR sch.refresh_expires_at_ms
                                         > MAX(?7, CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER))
                                 )
                          )
                          AND EXISTS (
                              SELECT 1 FROM v2_publication_winners sw
                               WHERE sw.dataset_id = ?22
                                 AND sw.generation_seq = ?23
                                 AND sw.winner_scope_id = ?{p_src_sink}
                                 AND sw.logical_object_id = ?{p_obj}
                                 AND sw.repair_seq = ?{p_src_seq}
                                 AND sw.remote_drive_id = ?{p_src_drv}
                                 AND sw.remote_file_id = ?{p_src_file}
                                 AND sw.remote_revision_id = ?{p_src_remote_rev}
                                 AND sw.remote_content_hash = ?{p_src_hash}
                                 AND sw.cipher_sha256_hex = ?{p_sha}
                                 AND sw.encoded_bytes = ?{p_bytes}
                                 AND NOT EXISTS (
                                     SELECT 1 FROM v2_publication_winners newer
                                      WHERE newer.dataset_id = sw.dataset_id
                                        AND newer.generation_seq = sw.generation_seq
                                        AND newer.winner_scope_id = sw.winner_scope_id
                                        AND newer.logical_object_id = sw.logical_object_id
                                        AND newer.repair_seq > sw.repair_seq
                                 )
                          )
                          AND EXISTS (
                              SELECT 1 FROM v2_publication_winners prev
                               WHERE prev.dataset_id = ?22
                                 AND prev.generation_seq = ?23
                                 AND prev.winner_scope_id = ?{p_tgt}
                                 AND prev.logical_object_id = ?{p_obj}
                                 AND prev.repair_seq = ?{p_prev_seq}
                                 AND prev.cipher_sha256_hex = ?{p_sha}
                                 AND prev.encoded_bytes = ?{p_bytes}
                          )"
                    );
                    if src.require_source_replica_proof {
                        let _ = write!(
                            sql,
                            " AND EXISTS (
                                  SELECT 1 FROM replica_proofs_v2 rp
                                   WHERE rp.dataset_id = ?22
                                     AND rp.generation_seq = ?23
                                     AND rp.sink_id = ?{p_src_sink}
                                     AND rp.account_id = ?{p_src_acct}
                                     AND rp.endpoint_generation = ?{p_src_eg}
                              )"
                        );
                    }
                }
                database.prepare(sql).bind(&params)?
            }
        };
        let written = if let Some(binding) = source_binding {
            let charge = match budget::admit(
                database,
                env,
                CANARY_ID,
                Some(binding.generation_seq),
                &format!("grant:{}", lw.attempt_id),
                &binding.charge,
                issued_at_ms,
            )
            .await?
            {
                Ok(Some(s)) => s,
                Ok(None) => return Err(phase1::invalid("Canary grant charge missing")),
                Err(r) => return Ok(r),
            };
            let source_stmt=database.prepare("INSERT INTO v2_canary_grant_sources(attempt_id,source_attempt_id,attempt_grant_digest_hex,
                expected_plaintext_sha256_hex,expected_frame_manifest_digest_hex,expected_pack_wire_version,source_etag,issued_at_ms)
                VALUES(?1,?2,?3,?4,?5,?6,?7,?8)")
                .bind(&[value_string(&lw.attempt_id),value_string(&binding.attempt_id),value_string(&attempt_grant_digest_hex),
                    value_opt_string(binding.plain.as_deref()),value_opt_string(binding.frames.as_deref()),
                    value_opt_u64(binding.wire_version)?,value_string(&binding.etag),value_u64(issued_at_ms)?])?;
            d1_compat::batch_changes(database, vec![charge, stmt, source_stmt])
                .await
                .map(|v| v[1])
        } else {
            d1_compat::run_changes(&stmt).await
        };
        let changes = match written {
            Ok(c) => c,
            Err(err) => {
                let msg = err.to_string();
                if msg.contains("attempt_grant_already_issued")
                    || msg.contains("UNIQUE")
                    || msg.contains("PRIMARY KEY")
                {
                    return error_response(
                        "attempt_grant_already_issued",
                        "An attempt grant was already issued for this write-once attempt_id; allocate a fresh attempt_id to retry",
                        409,
                    );
                }
                if msg.contains("crypto_attempt_not_eligible") {
                    return error_response(
                        "attempt_not_eligible",
                        "Crypto seal attempt is no longer live_uploading; grant cannot be issued",
                        409,
                    );
                }
                if msg.contains("unexpired grant_expires_at_ms") {
                    return error_response(
                        "attempt_grant_expired_before_insert",
                        "Attempt grant expired before D1 ledger insertion; retry without consuming attempt",
                        409,
                    );
                }
                return Ok(d1_mutation_error(&err));
            }
        };
        if changes == 0 {
            let already_issued = database
                .prepare("SELECT COUNT(*) AS total FROM v2_attempt_grants WHERE attempt_id = ?1")
                .bind(&[value_string(&lw.attempt_id)])?
                .first::<CountRow>(None)
                .await?
                .map_or(0, |r| r.total)
                > 0;
            if already_issued {
                return error_response(
                    "attempt_grant_already_issued",
                    "An attempt grant was already issued for this write-once attempt_id; allocate a fresh attempt_id to retry",
                    409,
                );
            }
            match &lw.eligibility {
                AttemptGrantEligibilityGuard::CryptoSeal {
                    keyring_mode,
                    cutover_epoch,
                    attestation_issuer_pubkey_hex,
                    archive_id,
                    key_id,
                } => {
                    let cutover_still_matches = database
                        .prepare(
                            "SELECT COUNT(*) AS total
                               FROM crypto_keyring_cutover_state c
                              WHERE c.singleton = 1
                                AND c.mode = ?1
                                AND c.cutover_epoch = ?2
                                AND c.attestation_issuer_pubkey_hex = ?3",
                        )
                        .bind(&[
                            value_string(keyring_mode),
                            value_u64(*cutover_epoch)?,
                            value_string(attestation_issuer_pubkey_hex),
                        ])?
                        .first::<CountRow>(None)
                        .await?
                        .map_or(0, |r| r.total)
                        > 0;
                    if !cutover_still_matches {
                        return error_response(
                            "keyring_cutover_state_changed",
                            "Keyring cutover mode, epoch, or pinned attestation issuer changed concurrently during seal grant issuance; retry",
                            409,
                        );
                    }
                    let key_table = if keyring_mode == "crypto_attested_only" {
                        "crypto_attested_archive_keys"
                    } else {
                        "archive_encryption_keys"
                    };
                    let key_still_active = database
                        .prepare(format!(
                            "SELECT COUNT(*) AS total FROM {key_table}
                              WHERE archive_id = ?1 AND key_id = ?2 AND status = 'active'"
                        ))
                        .bind(&[value_string(archive_id), value_string(key_id)])?
                        .first::<CountRow>(None)
                        .await?
                        .map_or(0, |r| r.total)
                        > 0;
                    if !key_still_active {
                        return error_response(
                            "archive_key_not_active",
                            "Archive encryption key was retired concurrently during seal grant issuance; retry with active key",
                            409,
                        );
                    }
                }
                AttemptGrantEligibilityGuard::SinkCopy {
                    sink_id,
                    account_id,
                    endpoint_generation,
                    tags_json,
                    credential_grant_id,
                    credential_grant_revision,
                    dataset_id,
                    generation_seq,
                    dataset_policy_head,
                    generation_bound_activation_seq,
                    repair_source,
                } => {
                    let sink_still_active = database
                        .prepare(
                            "SELECT COUNT(*) AS total
                               FROM v2_archive_sink_inventory i
                              WHERE i.sink_id = ?1
                                AND i.status = 'active'
                                AND i.account_id = ?2
                                AND i.endpoint_generation = ?3
                                AND i.tags_json = ?4",
                        )
                        .bind(&[
                            value_string(sink_id),
                            value_string(account_id),
                            value_string(endpoint_generation),
                            value_string(tags_json),
                        ])?
                        .first::<CountRow>(None)
                        .await?
                        .map_or(0, |r| r.total)
                        > 0;
                    if !sink_still_active {
                        return error_response(
                            "sink_not_active",
                            "Sink was quarantined or rotated concurrently during grant issuance; retry",
                            409,
                        );
                    }
                    let cred_still_healthy = database
                        .prepare(
                            "SELECT COUNT(*) AS total
                               FROM credential_health h
                              WHERE h.grant_id = ?1
                                AND h.sink_id = ?2
                                AND h.account_id = ?3
                                AND h.endpoint_generation = ?4
                                AND h.grant_revision = ?5
                                AND h.auth_state = 'healthy'
                                AND h.last_probe_ok_at_ms + h.probe_max_age_ms
                                    > MAX(?6, CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER))
                                AND h.observer_seen_at_ms + h.probe_max_age_ms
                                    > MAX(?6, CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER))
                                AND (
                                    h.refresh_expires_at_ms IS NULL
                                    OR h.refresh_expires_at_ms
                                        > MAX(?6, CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER))
                                )",
                        )
                        .bind(&[
                            value_string(credential_grant_id),
                            value_string(sink_id),
                            value_string(account_id),
                            value_string(endpoint_generation),
                            value_u64(*credential_grant_revision)?,
                            value_u64(issued_at_ms)?,
                        ])?
                        .first::<CountRow>(None)
                        .await?
                        .map_or(0, |r| r.total)
                        > 0;
                    if !cred_still_healthy {
                        return error_response(
                            "sink_credential_changed",
                            "Enrolled sink upload credential_health revision, health state, or freshness changed concurrently during grant issuance; retry",
                            409,
                        );
                    }
                    let policy_still_matches =
                        if let Some((policy_seq, policy_digest)) = dataset_policy_head {
                            database
                                .prepare(
                                    "SELECT COUNT(*) AS total
                                   FROM dataset_policy_activations act
                                  WHERE act.dataset_id = ?1
                                    AND act.activation_seq = ?2
                                    AND act.policy_content_digest_hex = ?3
                                    AND (
                                        SELECT act2.activation_seq
                                          FROM dataset_policy_activations act2
                                         WHERE act2.dataset_id = ?1
                                         ORDER BY act2.activation_seq DESC
                                         LIMIT 1
                                    ) = ?2",
                                )
                                .bind(&[
                                    value_string(dataset_id),
                                    value_u64(*policy_seq)?,
                                    value_string(policy_digest),
                                ])?
                                .first::<CountRow>(None)
                                .await?
                                .map_or(0, |r| r.total)
                                > 0
                        } else {
                            database
                                .prepare(
                                    "SELECT COUNT(*) AS total
                                   FROM dataset_policy_activations act
                                  WHERE act.dataset_id = ?1",
                                )
                                .bind(&[value_string(dataset_id)])?
                                .first::<CountRow>(None)
                                .await?
                                .map_or(0, |r| r.total)
                                == 0
                        };
                    if !policy_still_matches {
                        return error_response(
                            "dataset_verification_policy_changed",
                            "Dataset policy activation head changed concurrently during grant issuance; retry",
                            409,
                        );
                    }
                    let gen_still_matches =
                        if let Some(gen_act_seq) = generation_bound_activation_seq {
                            database
                                .prepare(
                                    "SELECT COUNT(*) AS total
                                   FROM archive_generations_v2 g
                                  WHERE g.dataset_id = ?1
                                    AND g.generation_seq = ?2
                                    AND g.activation_seq = ?3",
                                )
                                .bind(&[
                                    value_string(dataset_id),
                                    value_u64(*generation_seq)?,
                                    value_u64(*gen_act_seq)?,
                                ])?
                                .first::<CountRow>(None)
                                .await?
                                .map_or(0, |r| r.total)
                                > 0
                        } else {
                            database
                                .prepare(
                                    "SELECT COUNT(*) AS total
                                   FROM archive_generations_v2 g
                                  WHERE g.dataset_id = ?1
                                    AND g.generation_seq = ?2",
                                )
                                .bind(&[value_string(dataset_id), value_u64(*generation_seq)?])?
                                .first::<CountRow>(None)
                                .await?
                                .map_or(0, |r| r.total)
                                == 0
                        };
                    if !gen_still_matches {
                        return error_response(
                            "generation_policy_binding_changed",
                            "Generation archive_generations_v2 birth binding changed concurrently during grant issuance; retry",
                            409,
                        );
                    }
                    if let Some(src) = repair_source {
                        let source_still_valid = database
                            .prepare(
                                "SELECT COUNT(*) AS total
                                   FROM v2_archive_sink_inventory si
                                  WHERE si.sink_id = ?1
                                    AND si.status IN ('active', 'draining')
                                    AND si.account_id = ?2
                                    AND si.endpoint_generation = ?3
                                    AND EXISTS (
                                        SELECT 1 FROM credential_health sch
                                         WHERE sch.grant_id = ?10
                                           AND sch.sink_id = ?1
                                           AND sch.grant_revision = ?11
                                           AND sch.account_id = ?2
                                           AND sch.endpoint_generation = ?3
                                           AND sch.auth_state = 'healthy'
                                           AND sch.last_probe_ok_at_ms IS NOT NULL
                                           AND sch.last_probe_ok_at_ms + sch.probe_max_age_ms
                                               > MAX(?12, CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER))
                                           AND sch.observer_seen_at_ms + sch.probe_max_age_ms
                                               > MAX(?12, CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER))
                                           AND (
                                               sch.refresh_expires_at_ms IS NULL
                                               OR sch.refresh_expires_at_ms
                                                   > MAX(?12, CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER))
                                           )
                                    )
                                    AND EXISTS (
                                        SELECT 1 FROM v2_publication_winners sw
                                         WHERE sw.dataset_id = ?4
                                           AND sw.generation_seq = ?5
                                           AND sw.winner_scope_id = ?1
                                           AND sw.logical_object_id = ?6
                                           AND sw.repair_seq = ?7
                                           AND sw.remote_file_id = ?8
                                           AND sw.remote_revision_id = ?9
                                           AND NOT EXISTS (
                                               SELECT 1 FROM v2_publication_winners newer
                                                WHERE newer.dataset_id = sw.dataset_id
                                                  AND newer.generation_seq = sw.generation_seq
                                                  AND newer.winner_scope_id = sw.winner_scope_id
                                                  AND newer.logical_object_id = sw.logical_object_id
                                                  AND newer.repair_seq > sw.repair_seq
                                           )
                                    )",
                            )
                            .bind(&[
                                value_string(&src.source_sink_id),
                                value_string(&src.source_account_id),
                                value_string(&src.source_endpoint_generation),
                                value_string(dataset_id),
                                value_u64(*generation_seq)?,
                                value_string(&src.logical_object_id),
                                value_u64(src.source_winner_repair_seq)?,
                                value_string(&src.source_remote_file_id),
                                value_string(&src.source_remote_revision_id),
                                value_string(&src.source_grant_id),
                                value_u64(src.source_grant_revision)?,
                                value_u64(issued_at_ms)?,
                            ])?
                            .first::<CountRow>(None)
                            .await?
                            .map_or(0, |r| r.total)
                            > 0;
                        if !source_still_valid {
                            return error_response(
                                "repair_source_state_changed",
                                "Surviving repair source sink or winner changed concurrently during repair grant issuance; retry",
                                409,
                            );
                        }
                    }
                }
            }
            return error_response(
                "tuning_snapshot_changed",
                "Tier-1 scope revision or D1 worker capability epoch changed concurrently during grant issuance; retry",
                409,
            );
        }
    }
    json_response(&json!(signed), 200)
}

#[expect(
    clippy::too_many_lines,
    reason = "verifies P-256 promotion proof and executes atomic base-revision CAS health publication and interlock clearance"
)]
async fn transition_refresh_interlock(
    request: &mut Request,
    env: &Env,
    database: &D1Database,
    refresh_op_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let payload: TransitionRefreshInterlockRequest = match read_json_body(request).await {
        Ok(p) => p,
        Err(resp) => return Ok(resp),
    };
    if !matches!(
        payload.target_phase.as_str(),
        "interlock_armed" | "dispatched" | "staged" | "promoted" | "cleared" | "fenced_aborted"
    ) {
        return error_response(
            "invalid_target_phase",
            "Unrecognized credential refresh interlock target_phase",
            400,
        );
    }
    let Some(existing) = database
        .prepare(
            "SELECT refresh_op_id, grant_id, sink_id, account_id, endpoint_generation,
                    base_grant_revision, promoted_grant_revision, phase,
                    created_at_ms, updated_at_ms, cleared_at_ms
               FROM credential_refresh_interlocks
              WHERE refresh_op_id = ?1",
        )
        .bind(&[value_string(refresh_op_id)])?
        .first::<RefreshInterlockRow>(None)
        .await?
    else {
        return error_response(
            "refresh_interlock_not_found",
            "Credential refresh interlock not found",
            404,
        );
    };

    if payload.target_phase == "fenced_aborted"
        && matches!(
            existing.phase.as_str(),
            "dispatched" | "staged" | "promoted"
        )
        && database
            .prepare(
                "SELECT 1 AS enrolled FROM v2_shadow_policy_activations
            WHERE grant_id=?1 AND sink_id=?2 AND account_id=?3 AND endpoint_generation=?4",
            )
            .bind(&[
                value_string(&existing.grant_id),
                value_string(&existing.sink_id),
                value_string(&existing.account_id),
                value_string(&existing.endpoint_generation),
            ])?
            .first::<u64>(Some("enrolled"))
            .await?
            .is_some()
    {
        return error_response(
            "shadow_refresh_outcome_unknown",
            "Dispatched shadow refresh requires exact audited recovery",
            409,
        );
    }
    let updated_at_ms = now_ms.max(existing.updated_at_ms);
    let cleared_at_ms = matches!(payload.target_phase.as_str(), "cleared" | "fenced_aborted")
        .then_some(updated_at_ms);
    let promoted_rev = payload
        .promoted_grant_revision
        .or(existing.promoted_grant_revision);

    // Require P-256 signed promotion proof from the sink's pinned verifier key on BOTH
    // `promoted` and `cleared` so a bearer token alone can never mark unverified grants healthy (H1).
    let verified_proof = if matches!(payload.target_phase.as_str(), "promoted" | "cleared") {
        let Some(proof) = payload.promotion_proof.as_ref() else {
            return error_response(
                "missing_promotion_proof",
                "promoted and cleared refresh transitions require a P-256 SignedRefreshPromotionProof",
                403,
            );
        };
        let Some(pinned_pk) =
            resolve_sink_pinned_verifier_pubkey(env, database, &existing.sink_id).await?
        else {
            return error_response(
                "sink_verifier_not_pinned",
                "Sink lacks a pinned P-256 verifier key for refresh promotion verification",
                403,
            );
        };
        if let Err(msg) = verify_refresh_promotion_proof(proof, &pinned_pk) {
            return error_response("invalid_promotion_proof", msg, 403);
        }
        let Some(target_rev) = promoted_rev else {
            return error_response(
                "missing_promoted_grant_revision",
                "promoted_grant_revision is required",
                409,
            );
        };
        if proof.refresh_op_id != existing.refresh_op_id
            || proof.grant_id != existing.grant_id
            || proof.sink_id != existing.sink_id
            || proof.account_id != existing.account_id
            || proof.endpoint_generation != existing.endpoint_generation
            || proof.base_grant_revision != existing.base_grant_revision
            || proof.promoted_grant_revision != target_rev
        {
            return error_response(
                "promotion_proof_mismatch",
                "Signed promotion proof disagrees with authoritative D1 refresh interlock tuple",
                409,
            );
        }
        if let Some(health) = payload.atomic_health_update.as_ref()
            && (health.last_probe_ok_at_ms != proof.probe_ok_at_ms
                || health.refresh_expires_at_ms != proof.refresh_expires_at_ms)
        {
            return error_response(
                "promotion_proof_health_mismatch",
                "atomic_health_update timestamps disagree with signed promotion proof",
                409,
            );
        }
        Some(proof)
    } else {
        None
    };

    if payload.target_phase == "cleared" {
        let Some(proof) = verified_proof else {
            return error_response(
                "missing_promotion_proof",
                "Signed promotion proof required",
                403,
            );
        };
        let observer_seen = payload
            .atomic_health_update
            .as_ref()
            .map_or(updated_at_ms, |h| {
                h.observer_seen_at_ms.max(proof.probe_ok_at_ms)
            });
        // Deterministic operation-bound request ID so ONLY the exact refresh op whose
        // base_grant_revision CAS succeeded can clear the interlock (H2).
        let clear_obs_id = hex::encode(Sha256::digest(
            format!("carrack-refresh-clear-v1\0{}", existing.refresh_op_id).as_bytes(),
        ));

        let health_stmt = database
            .prepare(
                "UPDATE credential_health
                    SET grant_revision = ?1,
                        auth_state = 'healthy',
                        last_probe_ok_at_ms = ?2,
                        refresh_expires_at_ms = COALESCE(?3, refresh_expires_at_ms),
                        observer_seen_at_ms = ?4,
                        last_observation_request_id = ?5,
                        updated_at_ms = ?6
                  WHERE grant_id = ?7
                    AND sink_id = ?8
                    AND account_id = ?9
                    AND endpoint_generation = ?10
                    AND grant_revision = ?11",
            )
            .bind(&[
                value_u64(proof.promoted_grant_revision)?,
                value_u64(proof.probe_ok_at_ms)?,
                value_opt_u64(proof.refresh_expires_at_ms)?,
                value_u64(observer_seen)?,
                value_string(&clear_obs_id),
                value_u64(updated_at_ms)?,
                value_string(&existing.grant_id),
                value_string(&existing.sink_id),
                value_string(&existing.account_id),
                value_string(&existing.endpoint_generation),
                value_u64(existing.base_grant_revision)?,
            ])?;
        let interlock_stmt = database
            .prepare(
                "UPDATE credential_refresh_interlocks
                    SET phase = 'cleared',
                        updated_at_ms = ?1,
                        cleared_at_ms = ?2
                  WHERE refresh_op_id = ?3
                    AND phase = 'promoted'
                    AND EXISTS (
                        SELECT 1 FROM credential_health ch
                         WHERE ch.grant_id = ?4
                           AND ch.sink_id = ?5
                           AND ch.account_id = ?6
                           AND ch.endpoint_generation = ?7
                           AND ch.grant_revision = ?8
                           AND ch.auth_state = 'healthy'
                           AND ch.last_observation_request_id = ?9
                    )",
            )
            .bind(&[
                value_u64(updated_at_ms)?,
                value_u64(updated_at_ms)?,
                value_string(refresh_op_id),
                value_string(&existing.grant_id),
                value_string(&existing.sink_id),
                value_string(&existing.account_id),
                value_string(&existing.endpoint_generation),
                value_u64(proof.promoted_grant_revision)?,
                value_string(&clear_obs_id),
            ])?;

        let changes = match d1_compat::batch_changes(
            database,
            vec![
                health_stmt,
                interlock_stmt,
                shared_refresh_hold_release(database, refresh_op_id, updated_at_ms)?,
            ],
        )
        .await
        {
            Ok(c) => c,
            Err(err) => return Ok(d1_mutation_error(&err)),
        };
        if changes.get(1).copied().unwrap_or(0) == 0 {
            return error_response(
                "superseded_by_reauthorization",
                "Refresh clearance CAS failed: grant_revision advanced or reauthorization superseded this refresh_op_id",
                409,
            );
        }
    } else {
        let interlock_stmt = database
            .prepare(
                "UPDATE credential_refresh_interlocks
                    SET phase = ?1,
                        promoted_grant_revision = ?2,
                        updated_at_ms = ?3,
                        cleared_at_ms = ?4
                  WHERE refresh_op_id = ?5 AND phase=?6
                   AND NOT (?1='fenced_aborted' AND phase IN ('dispatched','staged','promoted')
                       AND EXISTS(SELECT 1 FROM v2_shadow_policy_activations p
                         WHERE p.grant_id=credential_refresh_interlocks.grant_id AND p.sink_id=credential_refresh_interlocks.sink_id
                           AND p.account_id=credential_refresh_interlocks.account_id
                           AND p.endpoint_generation=credential_refresh_interlocks.endpoint_generation))",
            )
            .bind(&[
                value_string(&payload.target_phase),
                value_opt_u64(promoted_rev)?,
                value_u64(updated_at_ms)?,
                value_opt_u64(cleared_at_ms)?,
                value_string(refresh_op_id),value_string(&existing.phase),
            ])?;
        let changes = if payload.target_phase == "fenced_aborted" {
            d1_compat::batch_changes(
                database,
                vec![
                    interlock_stmt,
                    shared_refresh_hold_release(database, refresh_op_id, updated_at_ms)?,
                ],
            )
            .await
            .map(|counts| counts.first().copied().unwrap_or(0))
        } else {
            d1_compat::run_changes(&interlock_stmt).await
        };
        match changes {
            // D1's change count includes the hold-epoch trigger. The
            // operation-ID/phase predicate permits at most one direct row.
            Ok(n) if n > 0 => {}
            Ok(_) => {
                return error_response(
                    "refresh_interlock_cas_changed",
                    "Exact refresh operation disposition changed",
                    409,
                );
            }
            Err(err) => return Ok(d1_mutation_error(&err)),
        }
    }

    let updated = database
        .prepare(
            "SELECT refresh_op_id, grant_id, sink_id, account_id, endpoint_generation,
                    base_grant_revision, promoted_grant_revision, phase,
                    created_at_ms, updated_at_ms, cleared_at_ms
               FROM credential_refresh_interlocks
              WHERE refresh_op_id = ?1",
        )
        .bind(&[value_string(refresh_op_id)])?
        .first::<RefreshInterlockRow>(None)
        .await?;

    json_response(&json!({ "interlock": updated }), 200)
}

/// Internal Wave 1 dispatch authority. P2-06/07/08 consume these typed
/// entrypoints; there is no production operator-shaped shadow grant route.
#[allow(
    dead_code,
    reason = "Wave 1 internal dispatch consumers are integrated by P2-06/07/08"
)]
pub(crate) mod shadow {
    use super::*;
    use crate::cf_v2_phase1_common::{Buckets, invalid, shadow::repair_enabled};
    use crate::cf_v2_rollout_budget::shadow::CampaignBudget;
    use carrack_cf_data_plane::attempt_grant::shadow::{Grant, MAX_TTL_MS, Work};

    // All scope/frozen plan/health comparisons take place inside the write
    // CAS, not against a cached preflight snapshot. JSON is a closed typed
    // request, not a caller-supplied SQL expression. ?1 = serialized Grant.
    const SCOPE_CTES:&str="
      scoped_keyring AS MATERIALIZED (SELECT * FROM v2_shadow_fresh_keyring
          WHERE enrollment_id=json_extract(?1,'$.scope.enrollment_id')),
      scoped_sink AS MATERIALIZED (SELECT * FROM v2_shadow_fresh_sink
          WHERE enrollment_id=json_extract(?1,'$.scope.enrollment_id') AND activation_seq=json_extract(?1,'$.scope.activation_seq')),
      scoped_live_attempt AS MATERIALIZED (SELECT attempt_id FROM v2_shadow_live_attempt_authority
          WHERE attempt_id=json_extract(?1,'$.attempt.attempt_id'))";

    const COMMON_JOINS:&str="
      FROM v2_shadow_generations gen
      JOIN v2_shadow_enrollments e USING(enrollment_id)
      JOIN v2_shadow_policy_activations p USING(enrollment_id,activation_seq)
      JOIN v2_shadow_windows win USING(reservation_id)
      JOIN v2_shadow_generation_signing_keys sig USING(reservation_id)
      JOIN v2_shadow_generation_escrow_bindings esc USING(reservation_id)
      JOIN scoped_keyring kr USING(enrollment_id)
      JOIN scoped_sink fs USING(enrollment_id,activation_seq)
      JOIN crypto_keyring_cutover_state c ON c.singleton=1
      JOIN crypto_attested_archive_keys key ON key.archive_id=gen.archive_id
      JOIN v2_archive_sink_inventory inv ON inv.sink_id=p.sink_id
      JOIN v2_shadow_attempts a USING(reservation_id)
      LEFT JOIN v2_shadow_object_plan obj ON obj.reservation_id=gen.reservation_id AND obj.ordinal=a.ordinal
      LEFT JOIN v2_shadow_marker_plans marker USING(reservation_id)
      LEFT JOIN v2_shadow_marker_intents mi USING(reservation_id)
      LEFT JOIN v2_shadow_attempt_sets aset ON aset.reservation_id=a.reservation_id
          AND aset.ordinal=a.ordinal AND aset.revision=a.attempt_set_revision";

    const COMMON_WHERE:&str="
      WHERE (gen.reservation_id=json_extract(?1,'$.scope.reservation_id')
          AND gen.state!='abandoned'
          AND gen.enrollment_id=json_extract(?1,'$.scope.enrollment_id')
          AND gen.archive_id=json_extract(?1,'$.scope.archive_id')
          AND gen.activation_seq=json_extract(?1,'$.scope.activation_seq')
          AND gen.generation_seq=json_extract(?1,'$.scope.generation_seq'))
        AND (e.dataset_id=json_extract(?1,'$.scope.dataset_id')
          AND e.physical_root_slug=json_extract(?1,'$.scope.physical_root_slug')
          AND e.source_dataset_id=json_extract(?1,'$.scope.source_dataset_id')
          AND e.stream_id=json_extract(?1,'$.scope.stream_id')
          AND gen.reserved_checkpoint_sha256=json_extract(?1,'$.scope.checkpoint_sha256_hex')
          AND gen.planned_object_count=json_extract(?1,'$.scope.planned_object_count'))
        AND (gen.planned_stored_bytes=json_extract(?1,'$.scope.planned_stored_bytes')
          AND gen.max_ordinal_bytes=json_extract(?1,'$.scope.max_ordinal_bytes')
          AND gen.planned_object_count<=p.max_generation_objects
          AND gen.planned_stored_bytes<=p.max_generation_stored_bytes
          AND gen.max_ordinal_bytes<=p.max_encoded_object_bytes
          AND p.policy_content_digest_hex=json_extract(?1,'$.scope.policy_content_digest_hex'))
        AND (p.allowed_envelope_digest_hex=json_extract(?1,'$.scope.allowed_envelope_digest_hex')
          AND p.approved_destinations_digest_hex=json_extract(?1,'$.scope.approved_destinations_digest_hex')
          AND win.source_manifest_sha256_hex=json_extract(?1,'$.scope.source_manifest_sha256_hex')
          AND win.source_pin_sha256_hex=json_extract(?1,'$.scope.source_pin_sha256_hex')
          AND sig.frozen_plan_digest_hex=json_extract(?1,'$.scope.frozen_plan_digest_hex')
          AND c.mode='crypto_attested_only' AND c.cutover_epoch=json_extract(?1,'$.key.cutover_epoch'))
        AND (c.attestation_issuer_pubkey_hex=kr.issuer_pubkey_hex
          AND kr.audit_id=json_extract(?1,'$.key.audit_id')
          AND kr.issuer_pubkey_hex=json_extract(?1,'$.key.issuer_pubkey_hex')
          AND kr.key_id_set_digest_hex=json_extract(?1,'$.key.key_id_set_digest_hex')
          AND (gen.state='committed' OR esc.key_id_set_digest_hex=kr.key_id_set_digest_hex)
          AND key.key_id=json_extract(?1,'$.key.key_id'))
        AND (key.key_id IN (SELECT value FROM json_each(kr.key_ids_json))
          AND key.issuer_pubkey_hex=kr.issuer_pubkey_hex
          AND p.sink_id=json_extract(?1,'$.google.sink_id')
          AND p.account_id=json_extract(?1,'$.google.account_id')
          AND p.grant_id=json_extract(?1,'$.google.credential_grant_id')
          AND fs.grant_revision=json_extract(?1,'$.google.credential_revision'))
        AND (p.endpoint_generation=json_extract(?1,'$.google.endpoint_generation')
          AND p.drive_id=json_extract(?1,'$.google.drive_id')
          AND p.root_folder_id=json_extract(?1,'$.google.root_folder_id')
          AND p.object_prefix=json_extract(?1,'$.google.object_prefix')
          AND json_extract(inv.tags_json,'$.cf_verifier_pubkey_hex')=json_extract(?1,'$.google.verifier_pubkey_hex')
          AND a.attempt_id=json_extract(?1,'$.attempt.attempt_id'))
        AND (a.archive_id=gen.archive_id AND a.generation_seq=gen.generation_seq
          AND a.ordinal=json_extract(?1,'$.plan.ordinal')
          AND a.attempt_set_revision=json_extract(?1,'$.attempt.attempt_set_revision')
          AND a.plan_binding_digest_hex=json_extract(?1,'$.plan.plan_binding_digest_hex'))
        AND ((a.ordinal!='marker' AND json_extract(?1,'$.plan.content.kind')='pack'
          AND obj.wire_version=4 AND obj.wire_version=json_extract(?1,'$.plan.content.wire_version')
          AND obj.plaintext_bytes=json_extract(?1,'$.plan.plaintext_bytes')
          AND obj.ciphertext_bytes=json_extract(?1,'$.plan.ciphertext_bytes')
          AND obj.plaintext_sha256_hex=json_extract(?1,'$.plan.plaintext_sha256_hex')
          AND obj.plan_binding_digest_hex=a.plan_binding_digest_hex
          AND aset.plan_binding_digest_hex=a.plan_binding_digest_hex
          AND obj.frozen_manifest_sha256_hex=json_extract(?1,'$.plan.content.frozen_manifest_sha256_hex')
          AND obj.frame_manifest_digest_hex=json_extract(?1,'$.plan.content.frame_manifest_digest_hex')
          AND EXISTS(SELECT 1 FROM v2_shadow_current_attempt_slots slot
            WHERE slot.reservation_id=a.reservation_id AND slot.ordinal=a.ordinal AND slot.revision=a.attempt_set_revision))
         OR (a.ordinal='marker' AND a.attempt_set_revision=1
          AND gen.state='committed' AND json_extract(?1,'$.plan.content.kind')='marker'
          AND marker.schema_id=json_extract(?1,'$.plan.content.schema')
          AND marker.plaintext_bytes=json_extract(?1,'$.plan.plaintext_bytes')
          AND marker.ciphertext_bytes=json_extract(?1,'$.plan.ciphertext_bytes')
          AND marker.marker_sha256_hex=json_extract(?1,'$.plan.plaintext_sha256_hex')
          AND marker.marker_sha256_hex=a.plan_binding_digest_hex
          AND marker.key_id=key.key_id
          AND mi.commit_attestation_sha256_hex=json_extract(?1,'$.plan.content.commit_attestation_sha256_hex')))";

    // Bind the exact live stage task, executor generation, lease and side
    // specification. Materialize the scoped work view separately to keep
    // nested grant/evidence mutations within D1's expression-depth limit.
    const STAGE_LEASE_CTE:&str="scoped_live_lease AS MATERIALIZED (
      SELECT 1 AS allowed FROM v2_shadow_live_work_specs spec
      JOIN v2_shadow_task_lease_bindings l USING(task_id)
      JOIN task_attempts t ON t.task_id=l.task_id AND t.attempt=l.attempt
      JOIN tasks task ON task.task_id=spec.task_id
      JOIN executors x ON x.executor_id=spec.selected_executor_id
      WHERE (spec.task_id=json_extract(?1,'$.work.lease.task_id')
       AND spec.reservation_id=json_extract(?1,'$.scope.reservation_id')
       AND l.reservation_id=spec.reservation_id
       AND spec.enrollment_id=json_extract(?1,'$.scope.enrollment_id')
       AND spec.archive_id=json_extract(?1,'$.scope.archive_id')
       AND spec.generation_seq=json_extract(?1,'$.scope.generation_seq'))
       AND ((spec.kind IN ('stage','repair_stage') AND spec.kind=json_extract(?1,'$.work.kind')
         AND spec.ordinal=json_extract(?1,'$.plan.ordinal')
         AND spec.attempt_set_revision=json_extract(?1,'$.attempt.attempt_set_revision')
         AND l.attempt_set_revision=spec.attempt_set_revision
         AND json_extract(spec.side_spec_json,'$.stage_binding.attempt_id')=json_extract(?1,'$.attempt.attempt_id'))
         OR (spec.kind='marker' AND json_extract(?1,'$.work.kind')='marker_stage'
             AND json_extract(spec.side_spec_json,'$.marker_binding.attempt_id')=json_extract(?1,'$.attempt.attempt_id')))
       AND (spec.plan_binding_digest_hex=json_extract(?1,'$.plan.plan_binding_digest_hex')
        AND spec.selected_executor_id=json_extract(?1,'$.work.lease.executor_id')
        AND spec.selected_executor_generation=json_extract(?1,'$.work.lease.executor_generation')
        AND x.generation=spec.selected_executor_generation
        AND l.attempt=json_extract(?1,'$.work.lease.task_attempt')
        AND l.side_spec_sha256_hex=spec.side_spec_sha256_hex
        AND spec.side_spec_sha256_hex=json_extract(?1,'$.work.lease.side_spec_sha256_hex'))
       AND (t.finished_at_ms IS NULL AND task.attempt_count=l.attempt
        AND task.state IN ('leased','running','output_uploaded')
        AND t.executor_id=spec.selected_executor_id AND t.executor_generation=spec.selected_executor_generation
        AND t.lease_token_hash_hex=l.lease_token_hash_hex AND task.lease_token_hash_hex=t.lease_token_hash_hex
        AND task.lease_expires_at_ms=t.lease_expires_at_ms
        AND t.lease_expires_at_ms>=json_extract(?1,'$.work.lease.lease_expires_at_ms')
        AND t.lease_expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)))";

    // A committed allocation is separate from the current slot and the
    // occupancy of an individual attempt. All three must still authorize
    // new reconstruction work and the receipt CAS.
    const RECONSTRUCTION_SQL:&str="EXISTS(SELECT 1 FROM v2_shadow_replacement_capacity cap
      JOIN v2_shadow_repair_source_pins pin ON pin.pin_id=aset.source_pin_id
      WHERE cap.reservation_id=a.reservation_id AND cap.ordinal=a.ordinal AND cap.revision=a.attempt_set_revision
       AND cap.planned_bytes=obj.plaintext_bytes+obj.ciphertext_bytes
       AND cap.allocated_at_ms<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
       AND pin.pin_id=json_extract(?1,'$.work.repair.source_pin_id')
       AND pin.source_pin_sha256_hex=json_extract(?1,'$.work.repair.source_pin_sha256_hex')
       AND pin.incident_id=aset.incident_id AND pin.affected_reservation_id=a.reservation_id
       AND pin.ordinal=a.ordinal AND pin.plan_binding_digest_hex=a.plan_binding_digest_hex
       AND pin.retained_until_ms>=a.deadline_ms
       AND NOT EXISTS(SELECT 1 FROM v2_shadow_replacement_releases r WHERE r.reservation_id=cap.reservation_id
         AND r.ordinal=cap.ordinal AND r.revision=cap.revision)
       AND NOT EXISTS(SELECT 1 FROM v2_shadow_occupancy o WHERE o.reservation_id=a.reservation_id
         AND o.ordinal=a.ordinal AND o.attempt_set_revision<a.attempt_set_revision AND o.released_at_ms IS NULL))";

    const SUCCESSOR_SQL:&str="EXISTS(SELECT 1 FROM v2_shadow_successor_capacity slot
      JOIN v2_shadow_repair_authorities auth USING(reservation_id)
      JOIN v2_shadow_repair_source_pins pin ON pin.pin_id=auth.source_pin_id
      WHERE slot.reservation_id=a.reservation_id AND auth.incident_id=gen.repair_incident_id
       AND pin.source_pin_sha256_hex=win.source_pin_sha256_hex
       AND pin.retained_until_ms>=a.deadline_ms
       AND (a.attempt_set_revision>1 OR auth.authority_sha256_hex=json_extract(?1,'$.work.repair.authority_sha256_hex'))
       AND NOT EXISTS(SELECT 1 FROM v2_shadow_incident_resolutions r WHERE r.incident_id=auth.incident_id))";

    fn pack_write_sql() -> String {
        format!("fs.grant_revision>=esc.grant_revision
          AND NOT EXISTS(SELECT 1 FROM v2_shadow_open_precommit_losses loss
            WHERE loss.reservation_id=a.reservation_id AND loss.ordinal=a.ordinal
              AND loss.incident_id IS NOT aset.incident_id)
          AND EXISTS(SELECT 1 FROM v2_shadow_capabilities cap WHERE cap.enrollment_id=gen.enrollment_id
            AND cap.activation_seq=gen.activation_seq AND (
              (gen.kind='ordinary' AND aset.kind='initial' AND win.retained_until_ms>=a.deadline_ms
                AND json_extract(?1,'$.work.kind')=CASE a.kind WHEN 'staging' THEN 'stage' ELSE a.kind END)
              OR (cap.wave=2 AND cap.repair_enabled=1
                AND json_extract(?1,'$.work.kind')=CASE a.kind WHEN 'staging' THEN 'repair_stage'
                    WHEN 'seal' THEN 'repair_seal' WHEN 'sink_copy' THEN 'repair_sink_copy' END
                AND (gen.kind='ordinary' OR {SUCCESSOR_SQL})
                AND ((aset.kind='initial' AND gen.kind='successor_repair' AND json_extract(?1,'$.work.repair.kind')='successor')
                  OR (aset.incident_id=json_extract(?1,'$.work.repair.incident_id')
                    AND EXISTS(SELECT 1 FROM v2_shadow_open_precommit_losses loss
                      WHERE loss.reservation_id=a.reservation_id AND loss.ordinal=a.ordinal AND loss.incident_id=aset.incident_id)
                    AND ((aset.kind='reconstruction' AND json_extract(?1,'$.work.repair.kind')='reconstruction' AND {RECONSTRUCTION_SQL})
                      OR (aset.kind='sink_only' AND a.kind='sink_copy' AND json_extract(?1,'$.work.repair.kind')='retained_ciphertext')))))))")
    }

    const SOURCE_SQL:&str="EXISTS(SELECT 1 FROM v2_shadow_attempt_winners w
      JOIN v2_shadow_attempts src ON src.attempt_id=w.attempt_id
      JOIN v2_shadow_r2_evidence r ON r.attempt_id=src.attempt_id
      JOIN v2_shadow_occupancy o ON o.attempt_id=src.attempt_id
      WHERE (src.attempt_id=json_extract(?1,'$.work.source.attempt_id')
       AND w.reservation_id=a.reservation_id AND w.archive_id=a.archive_id
       AND w.generation_seq=a.generation_seq AND w.ordinal=a.ordinal AND w.revision=src.attempt_set_revision)
       AND ((aset.kind IS NOT 'sink_only' AND w.revision=a.attempt_set_revision)
        OR (aset.kind='sink_only' AND a.kind='sink_copy' AND w.revision<a.attempt_set_revision
         AND w.revision=json_extract(?1,'$.work.repair.sealed_attempt_set_revision')
         AND src.attempt_id=aset.retained_cipher_attempt_id
         AND EXISTS(SELECT 1 FROM v2_shadow_copy_references ref
           WHERE ref.reference_id='sink-only:'||a.reservation_id||':'||a.ordinal||':'||a.attempt_set_revision
            AND ref.holder_reservation_id=a.reservation_id AND ref.attempt_id=src.attempt_id
            AND ref.kind='retained_ciphertext' AND ref.released_at_ms IS NULL)))
       AND w.kind=CASE a.kind WHEN 'seal' THEN 'staging' WHEN 'sink_copy' THEN 'seal'
           WHEN 'marker_seal' THEN 'marker_stage' WHEN 'marker_copy' THEN 'marker_seal' END
       AND src.state='verified' AND src.plan_binding_digest_hex=a.plan_binding_digest_hex
       AND o.released_at_ms IS NULL
       AND NOT EXISTS(SELECT 1 FROM v2_shadow_retirement_decisions d WHERE d.attempt_id=src.attempt_id)
       AND (r.bucket=json_extract(?1,'$.work.source.target.bucket')
       AND r.physical_key=json_extract(?1,'$.work.source.target.key')
       AND r.incarnation_id=json_extract(?1,'$.work.source.target.incarnation_id')
       AND r.r2_etag=json_extract(?1,'$.work.source.etag')
       AND r.encoded_bytes=json_extract(?1,'$.work.source.bytes')
       AND r.sha256_hex=json_extract(?1,'$.work.source.sha256_hex')
       AND r.receipt_sha256_hex=json_extract(?1,'$.work.source.receipt_sha256_hex')
       AND w.evidence_sha256_hex=r.receipt_sha256_hex))";

    fn write_ctes() -> String {
        let pack = pack_write_sql();
        format!("{SCOPE_CTES}, {STAGE_LEASE_CTE},
          eligible_write AS MATERIALIZED (
          SELECT a.attempt_id,a.reservation_id,a.attempt_set_revision,
            CASE a.kind WHEN 'staging' THEN 'stage' ELSE a.kind END AS grant_kind
          {COMMON_JOINS}
          JOIN scoped_live_attempt live ON live.attempt_id=a.attempt_id
          LEFT JOIN scoped_live_lease lease ON 1
          {COMMON_WHERE}
          AND (a.state='live' AND a.repair_seq=0
           AND a.deadline_ms=json_extract(?1,'$.attempt.deadline_ms')
           AND a.late_write_ends_at_ms=json_extract(?1,'$.attempt.late_write_ends_at_ms')
           AND a.deadline_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))
          AND NOT EXISTS(SELECT 1 FROM v2_shadow_attempt_winners w WHERE w.reservation_id=a.reservation_id
              AND w.ordinal=a.ordinal AND w.kind=a.kind AND w.revision=a.attempt_set_revision)
          AND ((a.kind IN ('staging','seal','sink_copy') AND gen.state='reserved' AND {pack})
            OR (a.kind IN ('marker_stage','marker_seal','marker_copy') AND gen.state='committed'
                AND a.kind=json_extract(?1,'$.work.kind')))
          AND (a.kind NOT IN ('seal','marker_seal') OR key.status='active')
          AND ((a.kind IN ('staging','seal','marker_stage','marker_seal')
                AND a.bucket=json_extract(?1,'$.work.target.bucket')
                AND a.physical_key=json_extract(?1,'$.work.target.key')
                AND a.incarnation_id=json_extract(?1,'$.work.target.incarnation_id')
                AND a.reserved_bytes=CASE WHEN a.kind IN ('staging','marker_stage') THEN json_extract(?1,'$.plan.plaintext_bytes') ELSE json_extract(?1,'$.plan.ciphertext_bytes') END
                AND EXISTS(SELECT 1 FROM v2_shadow_occupancy o WHERE o.attempt_id=a.attempt_id AND o.released_at_ms IS NULL))
             OR (a.kind IN ('sink_copy','marker_copy') AND a.bucket=p.sink_id AND a.reserved_bytes=0
                AND a.physical_key=json_extract(?1,'$.work.remote_object_name')))
          AND ((a.kind IN ('staging','marker_stage') AND lease.allowed=1)
             OR (a.kind IN ('seal','sink_copy','marker_seal','marker_copy') AND {SOURCE_SQL})))")
    }

    const REMOTE_PIN_SQL:&str="AND ((a.kind='sink_copy' AND EXISTS(SELECT 1 FROM v2_shadow_current_sink_winners r
        WHERE r.attempt_id=a.attempt_id AND r.reservation_id=a.reservation_id AND r.ordinal=a.ordinal AND r.revision=a.attempt_set_revision
         AND r.sink_id=p.sink_id AND r.account_id=p.account_id AND r.endpoint_generation=p.endpoint_generation
         AND r.parent_id=p.root_folder_id AND r.object_name=json_extract(?1,'$.work.pin.object_name')
         AND r.provider_file_id=json_extract(?1,'$.work.pin.provider_file_id')
         AND r.head_revision_id=json_extract(?1,'$.work.pin.head_revision_id')
         AND r.encoded_bytes=json_extract(?1,'$.plan.ciphertext_bytes')
         AND r.cipher_sha256_hex=json_extract(?1,'$.work.pin.cipher_sha256_hex')
         AND r.receipt_sha256_hex=json_extract(?1,'$.work.pin.receipt_sha256_hex')))
      OR (a.kind='marker_copy' AND EXISTS(SELECT 1 FROM v2_shadow_marker_evidence r
        WHERE r.copy_attempt_id=a.attempt_id AND r.reservation_id=a.reservation_id
         AND r.sink_id=p.sink_id AND r.account_id=p.account_id AND r.endpoint_generation=p.endpoint_generation
         AND r.parent_id=p.root_folder_id AND r.object_name=json_extract(?1,'$.work.pin.object_name')
         AND r.provider_file_id=json_extract(?1,'$.work.pin.provider_file_id')
         AND r.head_revision_id=json_extract(?1,'$.work.pin.head_revision_id')
         AND r.encoded_bytes=json_extract(?1,'$.plan.ciphertext_bytes')
         AND r.cipher_sha256_hex=json_extract(?1,'$.work.pin.cipher_sha256_hex')
         AND r.receipt_sha256_hex=json_extract(?1,'$.work.pin.receipt_sha256_hex'))))";

    fn read_sql(precommit: bool) -> String {
        let lane = if precommit {
            "AND gen.state='reserved' AND a.kind='sink_copy'
             AND EXISTS(SELECT 1 FROM v2_shadow_live_attempt_slots l WHERE l.reservation_id=a.reservation_id AND l.ordinal=a.ordinal AND l.revision=a.attempt_set_revision)
             AND EXISTS(SELECT 1 FROM v2_shadow_ordinal_source_pins pin
               WHERE pin.reservation_id=a.reservation_id AND pin.ordinal=a.ordinal
                AND pin.pin_sha256_hex=json_extract(?1,'$.work.source_pin_sha256_hex')
                AND pin.plan_binding_digest_hex=a.plan_binding_digest_hex
                AND pin.retained_until_ms=json_extract(?1,'$.work.source_retained_until_ms'))"
        } else {
            "AND gen.state='committed'
             AND EXISTS(SELECT 1 FROM v2_shadow_scrub_schedule sch
                WHERE sch.reservation_id=a.reservation_id AND sch.ordinal=a.ordinal
                 AND sch.copy_attempt_id=a.attempt_id AND sch.revision=json_extract(?1,'$.work.schedule_revision')
                 AND sch.provider_file_id=json_extract(?1,'$.work.pin.provider_file_id')
                 AND sch.head_revision_id=json_extract(?1,'$.work.pin.head_revision_id')
                 AND sch.encoded_bytes=json_extract(?1,'$.plan.ciphertext_bytes')
                 AND sch.cipher_sha256_hex=json_extract(?1,'$.work.pin.cipher_sha256_hex'))"
        };
        format!(
            "WITH {SCOPE_CTES} SELECT 1 AS allowed {COMMON_JOINS} {COMMON_WHERE}
          AND a.state='verified' {REMOTE_PIN_SQL} {lane}"
        )
    }

    // The ledger is a digest-only capability ledger. Exact replay uses
    // deterministic P-256 signing of the same intent and original clock.
    fn tracked_write_ctes() -> String {
        format!("{}, tracked_write AS MATERIALIZED (
           SELECT 1 AS allowed, ledger.grant_id FROM eligible_write a
           JOIN v2_shadow_attempt_grants ledger ON ledger.attempt_id=a.attempt_id
           WHERE ledger.grant_id=json_extract(?1,'$.attempt.grant_id')
            AND ledger.reservation_id=a.reservation_id AND ledger.attempt_set_revision=a.attempt_set_revision
            AND ledger.grant_kind=a.grant_kind
            AND ledger.grant_revision=json_extract(?1,'$.attempt.grant_revision')
            AND ledger.binding_sha256_hex=?2
            AND ledger.issued_at_ms<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
            AND ledger.expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
            AND NOT EXISTS(SELECT 1 FROM v2_shadow_grant_reconciliations r WHERE r.grant_id=ledger.grant_id))",write_ctes())
    }

    fn live_ledger_sql() -> String {
        format!(
            "WITH {} SELECT allowed FROM tracked_write",
            tracked_write_ctes()
        )
    }

    pub(crate) async fn live_write(db: &D1Database, signed: &SignedAttemptGrant) -> Result<bool> {
        let AttemptGrantPayload::Shadow { grant } = &signed.payload else {
            return Ok(false);
        };
        if grant.work.is_read_only() {
            return Ok(false);
        }
        let digest = signed_attempt_grant_digest_hex(signed).map_err(invalid)?;
        Ok(db
            .prepare(live_ledger_sql())
            .bind(&[
                value_string(&serde_json::to_string(grant)?),
                value_string(&digest),
            ])?
            .first::<u64>(Some("allowed"))
            .await?
            .is_some())
    }

    fn validate_bucket_scope(buckets: &Buckets, grant: &Grant) -> bool {
        use carrack_cf_data_plane::attempt_grant::shadow::R2Target;
        let stage = |t: &R2Target| t.bucket == buckets.staging;
        let seal = |t: &R2Target| t.bucket == buckets.ciphertext;
        match &grant.work {
            Work::Stage { target, .. }
            | Work::RepairStage { target, .. }
            | Work::MarkerStage { target, .. } => stage(target),
            Work::Seal { source, target }
            | Work::RepairSeal { source, target, .. }
            | Work::MarkerSeal { source, target } => stage(&source.target) && seal(target),
            Work::SinkCopy { source, .. }
            | Work::RepairSinkCopy { source, .. }
            | Work::MarkerCopy { source, .. } => seal(&source.target),
            _ => true,
        }
    }

    fn charge(grant: &Grant) -> Result<Charge> {
        use carrack_cf_data_plane::attempt_grant::shadow::{CIPHER_PART_BYTES, GOOGLE_CHUNK_BYTES};
        let bytes = grant.plan.ciphertext_bytes;
        let chunks = bytes.div_ceil(GOOGLE_CHUNK_BYTES);
        let meters = match grant.work {
            Work::Stage { .. } | Work::RepairStage { .. } | Work::MarkerStage { .. } => {
                RolloutMeters {
                    r2_class_a_ops: grant.plan.plaintext_bytes.div_ceil(32 * 1024 * 1024) + 2,
                    r2_class_b_ops: 2,
                    r2_egress_bytes: grant.plan.plaintext_bytes,
                    worker_cpu_ms: grant.plan.plaintext_bytes.div_ceil(1 << 20) * 3 + 300,
                    ..Default::default()
                }
            }
            Work::Seal { .. } | Work::RepairSeal { .. } | Work::MarkerSeal { .. } => {
                RolloutMeters {
                    r2_class_a_ops: bytes.div_ceil(CIPHER_PART_BYTES) + 2,
                    r2_class_b_ops: 4,
                    r2_egress_bytes: grant.plan.plaintext_bytes,
                    worker_cpu_ms: grant.plan.plaintext_bytes.div_ceil(1 << 20) * 5 + 300,
                    do_requests: 2,
                    ..Default::default()
                }
            }
            Work::SinkCopy { .. } | Work::RepairSinkCopy { .. } | Work::MarkerCopy { .. } => {
                RolloutMeters {
                    r2_class_b_ops: chunks + 5,
                    r2_egress_bytes: bytes,
                    worker_cpu_ms: bytes.div_ceil(1 << 20) * 3 + 300,
                    do_requests: chunks + 4,
                    do_duration_gb_ms: bytes.div_ceil(1 << 20) * 200 + 16_000,
                    ..Default::default()
                }
            }
            Work::Scrub { .. } | Work::Precommit { .. } => RolloutMeters {
                do_requests: 3,
                do_duration_gb_ms: bytes.div_ceil(1 << 20) * 200 + 16_000,
                worker_cpu_ms: bytes.div_ceil(1 << 20) * 3 + 300,
                ..Default::default()
            },
        };
        Charge::operation(RolloutMeters {
            worker_requests: meters.worker_requests + 1,
            d1_rows_read: meters.d1_rows_read + 100,
            d1_rows_written: meters.d1_rows_written + 5,
            ..meters
        })
    }

    fn grant_insert_guard(eligible: &str) -> String {
        format!(
            "CASE WHEN EXISTS({eligible})
           AND ?3<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
           AND ?4>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
           THEN json_extract(?1,'$.attempt.grant_id') ELSE NULL END"
        )
    }

    fn write_grant_sql() -> String {
        // The single left-joined row produces a NULL primary key on a
        // failed guard and rolls back the charge in the same D1 batch.
        format!("WITH {} INSERT INTO v2_shadow_attempt_grants
          SELECT CASE WHEN e.attempt_id IS NOT NULL THEN json_extract(?1,'$.attempt.grant_id') END,
          json_extract(?1,'$.attempt.attempt_id'),json_extract(?1,'$.scope.reservation_id'),
          json_extract(?1,'$.attempt.attempt_set_revision'),json_extract(?1,'$.attempt.grant_revision'),?6,?2,?3,?4
          FROM (SELECT 1) LEFT JOIN eligible_write e
            ON (json_type(?1,'$.work.repair') IS NULL OR ?5=1) AND e.grant_kind=?6
            AND ?3<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
            AND ?4>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)",write_ctes())
    }

    /// Issue a finite exact shadow grant only after durable intent and CAS.
    /// Wave 2 pack writes bind explicit repair authority and current capacity.
    /// An exact live ledger replay can return the original capability.
    #[expect(
        clippy::too_many_lines,
        reason = "exact ledger and independent read/write capability CAS"
    )]
    pub(crate) async fn issue(
        db: &D1Database,
        env: &Env,
        grant: Grant,
        issued: u64,
        expires: u64,
    ) -> Result<SignedAttemptGrant> {
        if !validate_bucket_scope(&Buckets::load(env)?, &grant)
            || expires.saturating_sub(issued) > MAX_TTL_MS
            || !(issued..expires).contains(&worker::Date::now().as_millis())
        {
            return Err(invalid("Invalid shadow physical scope or grant deadline"));
        }
        let discretionary = matches!(grant.work.kind(), "stage" | "seal" | "sink_copy");
        // A pause/admission-off stops new reservations, not dispatch of
        // their already-admitted finite plans. D1's live discretionary
        // health/budget predicates still fence every new write grant.
        // Precommit verification is a separate capability, not a Wave 2
        // replacement/retirement authorization. Its consumer controls policy.
        let key = env.secret(ENV_CONTROL_GRANT_SIGNING_KEY_HEX)?;
        let key = decode_p256_signing_key_hex(&key.to_string()).map_err(invalid)?;
        let signed = sign_attempt_grant(
            &key,
            AttemptGrantPayload::Shadow {
                grant: Box::new(grant),
            },
            issued,
            expires,
        )
        .map_err(invalid)?;
        let AttemptGrantPayload::Shadow { grant } = &signed.payload else {
            unreachable!()
        };
        if resolve_sink_pinned_verifier_pubkey(env, db, &grant.google.sink_id)
            .await?
            .as_deref()
            != Some(&grant.google.verifier_pubkey_hex)
        {
            return Err(invalid("Shadow sink verifier is not currently pinned"));
        }
        let json = serde_json::to_string(grant)?;
        let digest = signed_attempt_grant_digest_hex(&signed).map_err(invalid)?;
        let read = grant.work.is_read_only();
        let (table, idcol, digestcol) = match grant.work {
            Work::Scrub { .. } => ("v2_shadow_scrub_executions", "scrub_id", "grant_sha256_hex"),
            Work::Precommit { .. } => (
                "v2_shadow_precommit_executions",
                "verification_id",
                "grant_sha256_hex",
            ),
            _ => ("v2_shadow_attempt_grants", "grant_id", "binding_sha256_hex"),
        };
        let prior = db
            .prepare(format!("SELECT {digestcol} FROM {table} WHERE {idcol}=?1"))
            .bind(&[value_string(&grant.attempt.grant_id)])?
            .first::<String>(Some(digestcol))
            .await?;
        if let Some(prior) = prior {
            let exact_and_live = prior == digest
                && if read {
                    db.prepare(read_sql(matches!(grant.work, Work::Precommit { .. })))
                        .bind(&[value_string(&json)])?
                        .first::<u64>(Some("allowed"))
                        .await?
                        .is_some()
                } else {
                    live_write(db, &signed).await?
                };
            validate_grant_replay(
                exact_and_live,
                grant.work.repair().is_some(),
                repair_enabled(env),
            )?;
            return Ok(signed);
        }
        // Null primary key on any failed CAS aborts the entire D1 batch,
        // including the conservative campaign charge.
        let mut values = vec![
            value_string(&json),
            value_string(&digest),
            value_u64(issued)?,
            value_u64(expires)?,
        ];
        let sql = match &grant.work {
            Work::Scrub { .. } => {
                let guard = grant_insert_guard(&read_sql(false));
                format!("INSERT INTO v2_shadow_scrub_executions VALUES({guard},
               json_extract(?1,'$.scope.reservation_id'),json_extract(?1,'$.plan.ordinal'),
               json_extract(?1,'$.attempt.attempt_id'),json_extract(?1,'$.work.schedule_revision'),
               json_extract(?1,'$.work.pin.provider_file_id'),json_extract(?1,'$.work.pin.head_revision_id'),
               json_extract(?1,'$.google.credential_revision'),json_extract(?1,'$.work.mode'),?2,?3,?4)")
            }
            Work::Precommit { .. } => {
                let guard = grant_insert_guard(&read_sql(true));
                format!("INSERT INTO v2_shadow_precommit_executions VALUES({guard},
               json_extract(?1,'$.scope.reservation_id'),json_extract(?1,'$.plan.ordinal'),json_extract(?1,'$.attempt.attempt_set_revision'),
               json_extract(?1,'$.attempt.attempt_id'),
               json_extract(?1,'$.work.pin.provider_file_id'),json_extract(?1,'$.work.pin.head_revision_id'),
               json_extract(?1,'$.google.credential_revision'),?2,json_extract(?1,'$.work.source_pin_sha256_hex'),?3,?4)")
            }
            _ => {
                values.push(value_u64(u64::from(repair_enabled(env)))?);
                values.push(value_string(grant.work.kind()));
                write_grant_sql()
            }
        };
        let stmt = db.prepare(sql).bind(&values)?;
        let budget = CampaignBudget::load(
            db,
            &grant.scope.enrollment_id,
            Some(&grant.scope.reservation_id),
        )
        .await?;
        let cost = charge(grant)?;
        let op = format!("shadow-grant:{}", grant.attempt.grant_id);
        let charge = if discretionary {
            budget.discretionary_statement(
                db,
                Some(&grant.scope.reservation_id),
                &op,
                &cost,
                issued,
            )?
        } else {
            budget.mandatory_statement(db, Some(&grant.scope.reservation_id), &op, &cost, issued)?
        };
        let changes = d1_compat::batch_changes(db, vec![charge, stmt]).await?;
        if changes.get(1).copied().unwrap_or(0) == 0 {
            return Err(invalid("Shadow grant CAS failed"));
        }
        Ok(signed)
    }

    fn require_repair_enabled(is_repair: bool, enabled: bool) -> Result<()> {
        if is_repair && !enabled {
            return Err(invalid("Shadow repair is disabled"));
        }
        Ok(())
    }

    fn validate_grant_replay(exact_and_live: bool, is_repair: bool, enabled: bool) -> Result<()> {
        if !exact_and_live {
            return Err(invalid("Conflicting or stale shadow grant replay"));
        }
        require_repair_enabled(is_repair, enabled)
    }

    /// Independently authenticate a returned shadow grant and the live
    /// ledger before accepting any corresponding publication evidence.
    pub(crate) async fn validate_returned_write(
        db: &D1Database,
        env: &Env,
        signed: &SignedAttemptGrant,
        now: u64,
    ) -> Result<()> {
        let key = env.secret(ENV_CONTROL_GRANT_SIGNING_KEY_HEX)?;
        let key = decode_p256_signing_key_hex(&key.to_string()).map_err(invalid)?;
        let pk = carrack_cf_data_plane::crypto_keyring_attestation::encode_issuer_pubkey_hex(
            key.verifying_key(),
        );
        carrack_cf_data_plane::attempt_grant::verify_attempt_grant(signed, &pk, now)
            .map_err(invalid)?;
        require_repair_enabled(
            matches!(&signed.payload, AttemptGrantPayload::Shadow { grant } if grant.work.repair().is_some()),
            repair_enabled(env),
        )?;
        if !live_write(db, signed).await? {
            return Err(invalid("Shadow grant no longer live or tracked"));
        }
        Ok(())
    }

    /// Authenticate a typed shadow verification receipt against its own
    /// durable execution and current exact scope. P2-07 owns schedule and
    /// retirement result transitions; this check is never deletion authority.
    pub(crate) async fn validate_read_receipt(
        db: &D1Database,
        env: &Env,
        signed: &SignedAttemptGrant,
        receipt: &carrack_cf_data_plane::sink_scrub_receipt::SignedShadowVerificationReceipt,
        now: u64,
    ) -> Result<()> {
        let AttemptGrantPayload::Shadow { grant } = &signed.payload else {
            return Err(invalid("Shadow read capability required"));
        };
        let key = env.secret(ENV_CONTROL_GRANT_SIGNING_KEY_HEX)?;
        let key = decode_p256_signing_key_hex(&key.to_string()).map_err(invalid)?;
        let pin = carrack_cf_data_plane::crypto_keyring_attestation::encode_issuer_pubkey_hex(
            key.verifying_key(),
        );
        carrack_cf_data_plane::attempt_grant::verify_attempt_grant(signed, &pin, now)
            .map_err(invalid)?;
        receipt.verify(signed).map_err(invalid)?;
        if receipt.verified_at_ms > now {
            return Err(invalid("Future shadow verification timestamp"));
        }
        let (table, idcol, precommit) = match grant.work {
            Work::Scrub { .. } => ("v2_shadow_scrub_executions", "scrub_id", false),
            Work::Precommit { .. } => ("v2_shadow_precommit_executions", "verification_id", true),
            _ => return Err(invalid("Shadow read-only verification required")),
        };
        let sql=format!("{} AND EXISTS(SELECT 1 FROM {table} x WHERE x.{idcol}=json_extract(?1,'$.attempt.grant_id')
            AND x.reservation_id=json_extract(?1,'$.scope.reservation_id') AND x.ordinal=json_extract(?1,'$.plan.ordinal')
            AND x.grant_sha256_hex=?2 AND x.expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))",read_sql(precommit));
        if db
            .prepare(sql)
            .bind(&[
                value_string(&serde_json::to_string(grant)?),
                value_string(&receipt.grant_sha256_hex),
            ])?
            .first::<u64>(Some("allowed"))
            .await?
            .is_none()
        {
            return Err(invalid(
                "Shadow verification no longer tracks exact live scope",
            ));
        }
        Ok(())
    }

    // Reuse the same exact state predicate inside evidence acceptance; the
    // final D1 mutations additionally contend with source/revision changes.
    fn reconciliation_sql() -> String {
        format!(
            "WITH {} INSERT INTO v2_shadow_grant_reconciliations
            SELECT w.grant_id,?4,?3 FROM (SELECT 1) LEFT JOIN tracked_write w ON 1",
            tracked_write_ctes()
        )
    }

    pub(crate) fn reconciliation_statement(
        db: &D1Database,
        signed: &SignedAttemptGrant,
        evidence: &str,
        at: u64,
    ) -> Result<worker::d1::D1PreparedStatement> {
        let AttemptGrantPayload::Shadow { grant } = &signed.payload else {
            return Err(invalid("Shadow capability required"));
        };
        let digest = signed_attempt_grant_digest_hex(signed).map_err(invalid)?;
        db.prepare(reconciliation_sql()).bind(&[
            value_string(&serde_json::to_string(grant)?),
            value_string(&digest),
            value_string(evidence),
            value_u64(at)?,
        ])
    }

    fn stage_intent_sql() -> String {
        // Marker work has no D/R attempt-set FK; the outbox still binds the marker ordinal.
        format!("WITH {} INSERT INTO v2_shadow_dispatch_outbox(enrollment_id,operation_id,kind,request_sha256_hex,reservation_id,ordinal,attempt_set_revision,intent_json,created_at_ms,deadline_ms)
          SELECT CASE WHEN w.grant_id IS NOT NULL THEN json_extract(?1,'$.scope.enrollment_id') END,?3,'stage',?4,
            json_extract(?1,'$.scope.reservation_id'),json_extract(?1,'$.plan.ordinal'),json_extract(?1,'$.attempt.attempt_set_revision'),?5,?6,?7
          FROM (SELECT 1) LEFT JOIN tracked_write w ON 1",tracked_write_ctes())
    }

    /// Exact shadow grant ledger and assigned lease CAS for a staging
    /// presign/session intent. Only a digest and bounded nonsecret request
    /// are durable; a presigned URL is never stored.
    pub(crate) fn stage_intent_statement(
        db: &D1Database,
        signed: &SignedAttemptGrant,
        op: &str,
        request_digest: &str,
        intent: &str,
        now: u64,
        expiry: u64,
    ) -> Result<worker::d1::D1PreparedStatement> {
        let AttemptGrantPayload::Shadow { grant } = &signed.payload else {
            return Err(invalid("Shadow capability required"));
        };
        if grant.work.staging().is_none() || expiry <= now || expiry > signed.expires_at_ms {
            return Err(invalid("Exact shadow stage capability/deadline required"));
        }
        let digest = signed_attempt_grant_digest_hex(signed).map_err(invalid)?;
        db.prepare(stage_intent_sql()).bind(&[
            value_string(&serde_json::to_string(grant)?),
            value_string(&digest),
            value_string(op),
            value_string(request_digest),
            value_string(intent),
            value_u64(now)?,
            value_u64(expiry)?,
        ])
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn exact_repair_grant_replay_requires_the_current_repair_switch() {
            assert!(validate_grant_replay(true, true, true).is_ok());
            assert_eq!(
                validate_grant_replay(true, true, false)
                    .unwrap_err()
                    .to_string(),
                invalid("Shadow repair is disabled").to_string()
            );
            assert!(validate_grant_replay(true, false, false).is_ok());
            assert!(validate_grant_replay(false, true, true).is_err());
        }

        #[test]
        fn shadow_authority_sql_fixture_export() {
            let Ok(path) = std::env::var("CARRACK_SHADOW_LOCAL_SQL_FIXTURE") else {
                return;
            };
            std::fs::write(
                path,
                serde_json::to_vec(&json!({"write":format!("WITH {} SELECT 1 FROM eligible_write",write_ctes()),"live":live_ledger_sql(),"issue_write":write_grant_sql(),
                "scrub":read_sql(false),"precommit":read_sql(true),
                "reconcile":reconciliation_sql(),"stage_intent":stage_intent_sql()}))
                .unwrap(),
            )
            .unwrap();
        }

        #[test]
        fn grant_predicates_are_scoped_to_the_exact_shadow_authority() {
            let write = write_ctes();
            assert!(write.contains("v2_shadow_live_attempt_authority"));
            assert!(write.contains("slot.revision=a.attempt_set_revision"));
            assert!(write.contains("v2_shadow_replacement_capacity"));
            assert!(write.contains("cap.wave=2 AND cap.repair_enabled=1"));
            assert!(write.contains("v2_shadow_task_lease_bindings"));
            assert!(write.contains("v2_shadow_retirement_decisions"));
            assert!(write.contains("crypto_attested_only"));
            assert!(read_sql(true).contains("v2_shadow_ordinal_source_pins"));
            assert!(read_sql(false).contains("v2_shadow_scrub_schedule"));
        }
    }
}

// ============================================================================
// Cost & Performance Rollups & Graded Drift Alerts (B4, B5)
// ============================================================================

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EvaluateCostPerfRollupRequest {
    rollup_id: String,
    cadence: RollupCadence,
    window_start_ms: u64,
    window_end_ms: u64,
    #[serde(default)]
    verified_bytes: Option<u64>,
    abandoned_bytes: u64,
    http_429_count: u64,
    total_sink_requests: u64,
    meters: GraphQlBillingMeters,
    #[serde(default)]
    pricing: CloudflarePricingSchedule,
    #[serde(default)]
    baseline: Option<CostPerfBaseline>,
    #[serde(default)]
    retention_ms: Option<u64>,
}

#[derive(Deserialize, Serialize)]
struct CostPerfRollupRow {
    rollup_id: String,
    cadence: String,
    window_start_ms: u64,
    window_end_ms: u64,
    verified_bytes: u64,
    abandoned_bytes: u64,
    worker_cpu_ms: u64,
    worker_requests: u64,
    do_duration_gb_s: f64,
    do_requests: u64,
    r2_class_a_ops: u64,
    r2_class_b_ops: u64,
    r2_staging_byte_hours: f64,
    r2_standard_daily_peak_byte_days: Option<u64>,
    do_duration_gb_ms: Option<u64>,
    d1_storage_byte_months: Option<u64>,
    do_rows_read: Option<u64>,
    do_rows_written: Option<u64>,
    do_storage_byte_months: Option<u64>,
    log_ingested_bytes: Option<u64>,
    log_retained_byte_days: Option<u64>,
    r2_egress_bytes: Option<u64>,
    r2_standard_storage_gb_month: Option<f64>,
    queues_ops: u64,
    d1_rows_read: u64,
    d1_rows_written: u64,
    http_429_count: u64,
    total_sink_requests: u64,
    cpu_ms_per_mib: f64,
    cpu_ms_per_tib: f64,
    monthly_allowance_tib_headroom: f64,
    derived_usd_per_tib: f64,
    wasted_byte_ratio: f64,
    rate_429_ratio: f64,
    computed_at_ms: u64,
    expires_at_ms: u64,
}

fn drift_alert_identity(dedupe_key: &str) -> String {
    format!(
        "alert_{}",
        &hex::encode(Sha256::digest(dedupe_key.as_bytes()))[..40]
    )
}

fn drift_alert_upsert_statement(
    database: &D1Database,
    cadence: &str,
    rollup_id: &str,
    alert: &CostPerfDriftAlert,
    now_ms: u64,
) -> Result<D1PreparedStatement> {
    let severity = match alert.severity {
        DriftAlertSeverity::Warning => "warning",
        DriftAlertSeverity::Critical => "critical",
    };
    let alert_kind = format!("cf_data_plane.{}", alert.metric);
    let dedupe_key = format!("{COST_PERF_ALERT_RESOURCE_KIND}:{cadence}:1:1:{alert_kind}");
    let alert_id = drift_alert_identity(&dedupe_key);
    let detail_json = json!({
        "rollup_id": rollup_id,
        "cadence": cadence,
        "metric": alert.metric,
        "observed": alert.observed,
        "threshold": alert.threshold,
        "dedupe_key": alert.dedupe_key,
    })
    .to_string();

    database
        .prepare(
            "INSERT INTO control_alerts (
                 alert_id, alert_kind, severity, resource_kind, resource_id,
                 resource_generation, resource_revision, dedupe_key, state,
                 detail_json, first_observed_at_ms, last_observed_at_ms, resolved_at_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, 1, 1, ?6, 'open', ?7, ?8, ?8, NULL)
             ON CONFLICT(dedupe_key) DO UPDATE SET
                 state = CASE WHEN control_alerts.state = 'acknowledged'
                              THEN 'acknowledged' ELSE 'open' END,
                 severity = excluded.severity,
                 detail_json = excluded.detail_json,
                 last_observed_at_ms = excluded.last_observed_at_ms,
                 resolved_at_ms = NULL",
        )
        .bind(&[
            value_string(&alert_id),
            value_string(&alert_kind),
            value_string(severity),
            value_string(COST_PERF_ALERT_RESOURCE_KIND),
            value_string(cadence),
            value_string(&dedupe_key),
            value_string(&detail_json),
            value_u64(now_ms)?,
        ])
}

async fn list_cost_perf_rollups(request: &Request, database: &D1Database) -> Result<Response> {
    let url = request.url()?;
    let cadence_filter = url
        .query_pairs()
        .find(|(k, _)| k == "cadence")
        .map(|(_, v)| v.into_owned());

    let rows = if let Some(cadence) = cadence_filter.as_deref() {
        if !matches!(cadence, "weekly" | "monthly") {
            return error_response(
                "invalid_cadence",
                "cadence query parameter must be weekly or monthly",
                400,
            );
        }
        database
            .prepare(
                "SELECT rollup_id, cadence, window_start_ms, window_end_ms, verified_bytes,
                        abandoned_bytes, worker_cpu_ms, worker_requests, do_duration_gb_s,
                        do_requests, r2_class_a_ops, r2_class_b_ops, r2_staging_byte_hours,
                        r2_standard_daily_peak_byte_days,
                        do_duration_gb_ms, d1_storage_byte_months, do_rows_read, do_rows_written, do_storage_byte_months, log_ingested_bytes, log_retained_byte_days, r2_egress_bytes,
                        r2_standard_daily_peak_byte_days / 30000000000.0 AS r2_standard_storage_gb_month,
                        queues_ops, d1_rows_read, d1_rows_written, http_429_count,
                        total_sink_requests, cpu_ms_per_mib, cpu_ms_per_tib,
                        monthly_allowance_tib_headroom, derived_usd_per_tib,
                        wasted_byte_ratio, rate_429_ratio, computed_at_ms, expires_at_ms
                   FROM v2_cf_cost_perf_rollups
                  WHERE cadence = ?1
                  ORDER BY window_end_ms DESC
                  LIMIT 52",
            )
            .bind(&[value_string(cadence)])?
            .all()
            .await?
            .results::<CostPerfRollupRow>()?
    } else {
        database
            .prepare(
                "SELECT rollup_id, cadence, window_start_ms, window_end_ms, verified_bytes,
                        abandoned_bytes, worker_cpu_ms, worker_requests, do_duration_gb_s,
                        do_requests, r2_class_a_ops, r2_class_b_ops, r2_staging_byte_hours,
                        r2_standard_daily_peak_byte_days,
                        do_duration_gb_ms, d1_storage_byte_months, do_rows_read, do_rows_written, do_storage_byte_months, log_ingested_bytes, log_retained_byte_days, r2_egress_bytes,
                        r2_standard_daily_peak_byte_days / 30000000000.0 AS r2_standard_storage_gb_month,
                        queues_ops, d1_rows_read, d1_rows_written, http_429_count,
                        total_sink_requests, cpu_ms_per_mib, cpu_ms_per_tib,
                        monthly_allowance_tib_headroom, derived_usd_per_tib,
                        wasted_byte_ratio, rate_429_ratio, computed_at_ms, expires_at_ms
                   FROM v2_cf_cost_perf_rollups
                  ORDER BY window_end_ms DESC
                  LIMIT 52",
            )
            .all()
            .await?
            .results::<CostPerfRollupRow>()?
    };

    json_response(&json!({ "rollups": rows }), 200)
}

#[expect(
    clippy::too_many_lines,
    reason = "cost/perf rollup evaluation joins D1 verified bytes, computes rollup + drift alerts, and commits rollup and alert outbox atomically"
)]
async fn evaluate_cost_perf_rollup(
    request: &mut Request,
    env: &Env,
    database: &D1Database,
    now_ms: u64,
) -> Result<Response> {
    let payload: EvaluateCostPerfRollupRequest = match read_json_body(request).await {
        Ok(p) => p,
        Err(resp) => return Ok(resp),
    };
    if !valid_colon_control_id(&payload.rollup_id)
        || payload.window_start_ms == 0
        || payload.window_end_ms <= payload.window_start_ms
    {
        return error_response(
            "invalid_rollup_window",
            "rollup_id must be valid and window_end_ms must exceed window_start_ms",
            400,
        );
    }

    // The legacy optional counter stays wire compatible; the default is
    // committed final-copy volume, not staging/seal/marker or retry traffic.
    let verified_bytes = match payload.verified_bytes {
        Some(explicit) => explicit,
        None => {
            crate::cf_cost_perf_observability::authoritative_final_copy_bytes(
                database,
                payload.window_start_ms,
                payload.window_end_ms,
            )
            .await?
        }
    };

    let rollup = compute_cost_perf_rollup(
        payload.cadence,
        payload.window_start_ms,
        payload.window_end_ms,
        verified_bytes,
        payload.abandoned_bytes,
        payload.http_429_count,
        payload.total_sink_requests,
        payload.meters,
        payload.pricing,
    );
    let alerts = payload.baseline.as_ref().map_or_else(Vec::new, |baseline| {
        evaluate_cost_perf_drift_alerts(&rollup, baseline)
    });

    let retention_ms = payload
        .retention_ms
        .filter(|&ms| ms > 0)
        .unwrap_or(DEFAULT_ROLLUP_RETENTION_MS);
    let expires_at_ms = now_ms.saturating_add(retention_ms);

    let insert_rollup = database
        .prepare(
            "INSERT INTO v2_cf_cost_perf_rollups (
                 rollup_id, cadence, window_start_ms, window_end_ms,
                 verified_bytes, abandoned_bytes, worker_cpu_ms, worker_requests,
                 do_duration_gb_s, do_requests, r2_class_a_ops, r2_class_b_ops,
                 r2_staging_byte_hours, queues_ops, d1_rows_read, d1_rows_written,
                 http_429_count, total_sink_requests, cpu_ms_per_mib, cpu_ms_per_tib,
                 monthly_allowance_tib_headroom, derived_usd_per_tib,
                 wasted_byte_ratio, rate_429_ratio, computed_at_ms, expires_at_ms,
                 r2_standard_daily_peak_byte_days,
                 do_duration_gb_ms, d1_storage_byte_months, do_rows_read, do_rows_written, do_storage_byte_months, log_ingested_bytes, log_retained_byte_days, r2_egress_bytes
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13,
                       ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26,
                       ?27, ?28, ?29, ?30, ?31, ?32, ?33, ?34, ?35)",
        )
        .bind(&[
            value_string(&payload.rollup_id),
            value_string(rollup.cadence.as_str()),
            value_u64(rollup.window_start_ms)?,
            value_u64(rollup.window_end_ms)?,
            value_u64(rollup.verified_bytes)?,
            value_u64(rollup.abandoned_bytes)?,
            value_u64(rollup.meters.worker_cpu_ms)?,
            value_u64(rollup.meters.worker_requests)?,
            value_f64(rollup.meters.do_duration_gb_s)?,
            value_u64(rollup.meters.do_requests)?,
            value_u64(rollup.meters.r2_class_a_ops)?,
            value_u64(rollup.meters.r2_class_b_ops)?,
            value_f64(rollup.meters.r2_staging_byte_hours)?,
            value_u64(rollup.meters.queues_ops)?,
            value_u64(rollup.meters.d1_rows_read)?,
            value_u64(rollup.meters.d1_rows_written)?,
            value_u64(payload.http_429_count)?,
            value_u64(payload.total_sink_requests)?,
            value_f64(rollup.cpu_ms_per_mib)?,
            value_f64(rollup.cpu_ms_per_tib)?,
            value_f64(rollup.monthly_allowance_tib_headroom)?,
            value_f64(rollup.derived_usd_per_tib)?,
            value_f64(rollup.wasted_byte_ratio)?,
            value_f64(rollup.rate_429_ratio)?,
            value_u64(now_ms)?,
            value_u64(expires_at_ms)?,
            value_opt_u64(rollup.meters.r2_standard_daily_peak_byte_days)?,
            value_opt_u64(rollup.meters.do_duration_gb_ms)?,
            value_opt_u64(rollup.meters.d1_storage_byte_months)?,
            value_opt_u64(rollup.meters.do_rows_read)?,
            value_opt_u64(rollup.meters.do_rows_written)?,
            value_opt_u64(rollup.meters.do_storage_byte_months)?,
            value_opt_u64(rollup.meters.log_ingested_bytes)?,
            value_opt_u64(rollup.meters.log_retained_byte_days)?,
            value_opt_u64(rollup.meters.r2_egress_bytes)?,

        ])?;

    let mut statements = vec![insert_rollup];
    if payload.baseline.is_some() {
        for alert in &alerts {
            statements.push(drift_alert_upsert_statement(
                database,
                rollup.cadence.as_str(),
                &payload.rollup_id,
                alert,
                now_ms,
            )?);
        }
        // Resolve previously open drift alerts for this cadence that are no longer breached.
        let resolve_cleared = database
            .prepare(
                "UPDATE control_alerts
                    SET state = 'resolved',
                        resolved_at_ms = ?1,
                        acknowledged_at_ms = NULL,
                        acknowledged_by = NULL,
                        acknowledgement_reason = NULL
                  WHERE resource_kind = ?2
                    AND resource_id = ?3
                    AND state IN ('open', 'acknowledged')
                    AND last_observed_at_ms < ?1",
            )
            .bind(&[
                value_u64(now_ms)?,
                value_string(COST_PERF_ALERT_RESOURCE_KIND),
                value_string(rollup.cadence.as_str()),
            ])?;
        statements.push(resolve_cleared);
    }

    if let Err(err) = d1_compat::batch_changes(database, statements).await {
        return Ok(d1_mutation_error(&err));
    }

    let mut fields = BTreeMap::new();
    fields.insert("verified_bytes", rollup.verified_bytes);
    fields.insert("abandoned_bytes", rollup.abandoned_bytes);
    fields.insert("drift_alerts", u64::try_from(alerts.len()).unwrap_or(0));
    observability::emit(
        env,
        if alerts.is_empty() {
            observability::Severity::Info
        } else {
            observability::Severity::Error
        },
        "cf_data_plane.cost_perf_rollup",
        if alerts.is_empty() {
            "ok"
        } else {
            "drift_alert"
        },
        fields,
        None,
    );

    json_response(
        &json!({
            "rollup_id": payload.rollup_id,
            "rollup": rollup,
            "drift_alerts": alerts,
            "computed_at_ms": now_ms,
            "expires_at_ms": expires_at_ms,
        }),
        201,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::{Connection, params};

    #[test]
    fn b4_rollup_counts_only_first_committed_final_copy_in_exact_window() {
        use crate::cf_cost_perf_observability::final_copy::{Lane, Receipt, useful_bytes};
        let r = Receipt {
            enrollment_id: "e",
            activation_seq: 1,
            reservation_id: "r",
            ordinal: "D0",
            revision: 1,
            lane: Lane::GoogleFinal,
            committed_at_ms: Some(100),
            encoded_bytes: 4096,
        };
        let records = [
            r,
            r,
            Receipt { revision: 2, ..r },
            Receipt {
                lane: Lane::Stage,
                ..r
            },
            Receipt {
                lane: Lane::Seal,
                ..r
            },
            Receipt {
                lane: Lane::Marker,
                ..r
            },
            Receipt {
                lane: Lane::SuccessorRepair,
                ..r
            },
            Receipt {
                ordinal: "R0",
                encoded_bytes: 1024,
                ..r
            },
            Receipt {
                reservation_id: "outside",
                committed_at_ms: Some(200),
                ..r
            },
            Receipt {
                reservation_id: "uncommitted",
                committed_at_ms: None,
                ..r
            },
        ];
        let total = useful_bytes(&records, "e", 1, 100, 200).unwrap();
        let rollup = compute_cost_perf_rollup(
            RollupCadence::Weekly,
            100,
            200,
            total,
            0,
            0,
            1,
            GraphQlBillingMeters::default(),
            CloudflarePricingSchedule::default(),
        );
        assert_eq!(rollup.verified_bytes, 5120);
    }

    use std::fs;
    use std::path::Path;

    fn migrated_db() -> Connection {
        let conn = Connection::open_in_memory().expect("in-memory sqlite");
        conn.execute_batch("PRAGMA foreign_keys = ON;")
            .expect("foreign_keys");
        let migrations_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
        let mut files: Vec<_> = fs::read_dir(&migrations_dir)
            .expect("migrations dir")
            .filter_map(|e| e.ok().map(|entry| entry.path()))
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("sql"))
            .collect();
        files.sort();
        for file in files {
            let sql = fs::read_to_string(&file).expect("read migration");
            conn.execute_batch(&sql)
                .unwrap_or_else(|e| panic!("migration {} failed: {e}", file.display()));
        }
        conn
    }

    #[test]
    fn drift_alert_insert_populates_control_alerts_and_delivery_outbox() {
        let conn = migrated_db();
        let rollup = compute_cost_perf_rollup(
            RollupCadence::Weekly,
            1_000,
            605_800_000,
            1_099_511_627_776, // 1 TiB
            500_000_000_000,   // high abandoned bytes -> triggers drift
            100,
            500,
            GraphQlBillingMeters {
                worker_cpu_ms: 20_000_000,
                worker_requests: 50_000,
                do_duration_gb_s: 1_000.0,
                do_requests: 1_000,
                r2_class_a_ops: 20_000,
                r2_class_b_ops: 40_000,
                r2_staging_byte_hours: 1e14,
                r2_standard_daily_peak_byte_days: None,
                queues_ops: 5_000,
                d1_rows_read: 500_000,
                d1_rows_written: 100_000,
                ..Default::default()
            },
            CloudflarePricingSchedule::default(),
        );
        let baseline = CostPerfBaseline {
            baseline_cpu_ms_per_mib: 5.5,
            baseline_usd_per_tib: 0.15,
            cpu_warn_multiplier: 1.25,
            cpu_critical_multiplier: 1.75,
            usd_warn_multiplier: 1.25,
            usd_critical_multiplier: 1.75,
            allowance_burn_warn_ratio: 0.75,
            allowance_burn_critical_ratio: 0.90,
            rate_429_warn_ratio: 0.02,
            rate_429_critical_ratio: 0.05,
            wasted_byte_warn_ratio: 0.05,
            wasted_byte_critical_ratio: 0.15,
        };
        let alerts = evaluate_cost_perf_drift_alerts(&rollup, &baseline);
        assert!(!alerts.is_empty());

        let now_ms = 605_800_500_i64;
        for alert in &alerts {
            let severity = match alert.severity {
                DriftAlertSeverity::Warning => "warning",
                DriftAlertSeverity::Critical => "critical",
            };
            let alert_kind = format!("cf_data_plane.{}", alert.metric);
            let dedupe_key = format!("{COST_PERF_ALERT_RESOURCE_KIND}:weekly:1:1:{alert_kind}");
            let alert_id = drift_alert_identity(&dedupe_key);
            let detail = json!({
                "rollup_id": "rollup:weekly:1",
                "metric": alert.metric,
                "observed": alert.observed,
                "threshold": alert.threshold,
            })
            .to_string();
            conn.execute(
                "INSERT INTO control_alerts (
                     alert_id, alert_kind, severity, resource_kind, resource_id,
                     resource_generation, resource_revision, dedupe_key, state,
                     detail_json, first_observed_at_ms, last_observed_at_ms, resolved_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, 'weekly', 1, 1, ?5, 'open', ?6, ?7, ?7, NULL)",
                params![
                    alert_id,
                    alert_kind,
                    severity,
                    COST_PERF_ALERT_RESOURCE_KIND,
                    dedupe_key,
                    detail,
                    now_ms
                ],
            )
            .expect("insert drift alert into control_alerts");
        }

        let outbox_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM alert_delivery_outbox", [], |r| {
                r.get(0)
            })
            .expect("outbox count");
        assert_eq!(
            usize::try_from(outbox_count).expect("non-negative"),
            alerts.len(),
            "every persisted B5 drift alert must enqueue an alert_delivery_outbox row"
        );
    }

    #[test]
    fn crypto_and_sink_grant_v2_resolution_preserves_v1_rollout_safety_and_signs_all_defaults() {
        use carrack_backup_contract::ai_tuning::{
            DataPlaneTier1Tunables, SinkTier1Tunables, TIER1_DEFAULT_ALIYUN_PART_BYTES,
            TIER1_DEFAULT_ALIYUN_STALL_TIMEOUT_MS, TIER1_DEFAULT_CRYPTO_PART_BYTES,
            TIER1_DEFAULT_GDRIVE_CHUNK_BYTES, TIER1_DEFAULT_RETRY_BACKOFF_BASE_MS,
            TIER1_DEFAULT_RETRY_BACKOFF_MAX_MS,
        };

        // R4-H4: Unenrolled data_plane ALWAYS stays on v1 (None) regardless of flag.
        assert_eq!(resolve_crypto_seal_frozen_part_bytes(None, false), Ok(None));
        assert_eq!(resolve_crypto_seal_frozen_part_bytes(None, true), Ok(None));

        // Enrolled data_plane with v2 enabled signs override or explicit 8 MiB default.
        let empty_dp = DataPlaneTier1Tunables::default();
        assert_eq!(
            resolve_crypto_seal_frozen_part_bytes(Some(&empty_dp), true),
            Ok(Some(TIER1_DEFAULT_CRYPTO_PART_BYTES))
        );
        // Rolling back Crypto Worker (`v2_enabled=false`) works when scope is cleared to `{}`
        // and fails closed if an override is still active!
        assert_eq!(
            resolve_crypto_seal_frozen_part_bytes(Some(&empty_dp), false),
            Ok(None)
        );
        let tuned_dp = DataPlaneTier1Tunables {
            crypto_ciphertext_part_bytes: Some(16 * 1024 * 1024),
        };
        assert_eq!(
            resolve_crypto_seal_frozen_part_bytes(Some(&tuned_dp), true),
            Ok(Some(16 * 1024 * 1024))
        );
        assert!(resolve_crypto_seal_frozen_part_bytes(Some(&tuned_dp), false).is_err());

        // R4-H4 + R4-M11: Unenrolled sinks stay on v1; enrolled sinks with v2 enabled ALWAYS
        // resolve and sign ALL effective provider + retry defaults, even when reset to `{}`!
        assert_eq!(
            resolve_sink_copy_frozen_tunables(SinkProviderKind::GoogleDrive, None, true),
            Ok(ResolvedSinkGrantTunables::default())
        );
        let empty_sink = SinkTier1Tunables::default();
        assert_eq!(
            resolve_sink_copy_frozen_tunables(
                SinkProviderKind::AliyunDrive,
                Some(&empty_sink),
                true
            ),
            Ok(ResolvedSinkGrantTunables {
                aliyun_part_bytes: Some(TIER1_DEFAULT_ALIYUN_PART_BYTES),
                aliyun_part_stall_timeout_ms: Some(TIER1_DEFAULT_ALIYUN_STALL_TIMEOUT_MS),
                gdrive_resumable_chunk_bytes: None,
                retry_backoff_base_ms: Some(TIER1_DEFAULT_RETRY_BACKOFF_BASE_MS),
                retry_backoff_max_ms: Some(TIER1_DEFAULT_RETRY_BACKOFF_MAX_MS),
            })
        );
        assert_eq!(
            resolve_sink_copy_frozen_tunables(
                SinkProviderKind::GoogleDrive,
                Some(&empty_sink),
                true
            ),
            Ok(ResolvedSinkGrantTunables {
                aliyun_part_bytes: None,
                aliyun_part_stall_timeout_ms: None,
                gdrive_resumable_chunk_bytes: Some(TIER1_DEFAULT_GDRIVE_CHUNK_BYTES),
                retry_backoff_base_ms: Some(TIER1_DEFAULT_RETRY_BACKOFF_BASE_MS),
                retry_backoff_max_ms: Some(TIER1_DEFAULT_RETRY_BACKOFF_MAX_MS),
            })
        );
        // Rollback safety when Byte Mover v2 flag is disabled.
        assert_eq!(
            resolve_sink_copy_frozen_tunables(
                SinkProviderKind::GoogleDrive,
                Some(&empty_sink),
                false
            ),
            Ok(ResolvedSinkGrantTunables::default())
        );
        let tuned_sink = SinkTier1Tunables {
            gdrive_resumable_chunk_bytes: Some(32 * 1024 * 1024),
            ..Default::default()
        };
        assert!(
            resolve_sink_copy_frozen_tunables(
                SinkProviderKind::GoogleDrive,
                Some(&tuned_sink),
                false
            )
            .is_err()
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises R11-M2, R11-H2, R11-M5, and R11-M4 invariants in one self-contained unit test"
    )]
    fn r11_sink_verifier_health_cutover_issuer_and_grant_schema_version_invariants() {
        use p256::ecdsa::SigningKey;

        let valid_sk = SigningKey::from_slice(&[0x11_u8; 32]).expect("p256 sk");
        let valid_pk_hex = hex::encode(valid_sk.verifying_key().to_sec1_point(true).as_bytes());
        let other_sk = SigningKey::from_slice(&[0x22_u8; 32]).expect("other p256 sk");
        let other_pk_hex = hex::encode(other_sk.verifying_key().to_sec1_point(true).as_bytes());
        // 66 lowercase hex chars starting with 02, x = 2^256 - 1 >= P-256 prime -> invalid curve point!
        let off_curve_hex = format!("02{}", "f".repeat(64));

        // R11-M5 + R12-M6: Inherited malformed persisted issuer pin MUST fail BEFORE advancing cutover
        // unless explicit `repair_malformed_legacy_issuer: true` + valid replacement P-256 key is supplied;
        // a valid persisted P-256 pin can NEVER be replaced via `repair_malformed_legacy_issuer`.
        assert_eq!(
            resolve_effective_cutover_issuer(None, Some(&off_curve_hex), false)
                .unwrap_err()
                .0,
            "invalid_persisted_issuer_pubkey"
        );
        assert_eq!(
            resolve_effective_cutover_issuer(Some(&valid_pk_hex), Some(&off_curve_hex), false)
                .unwrap_err()
                .0,
            "invalid_persisted_issuer_pubkey"
        );
        assert_eq!(
            resolve_effective_cutover_issuer(Some(&off_curve_hex), None, false)
                .unwrap_err()
                .0,
            "invalid_issuer_pubkey"
        );
        assert_eq!(
            resolve_effective_cutover_issuer(Some(&valid_pk_hex), Some(&off_curve_hex), true),
            Ok((Some(valid_pk_hex.as_str()), Some(off_curve_hex.as_str())))
        );
        assert_eq!(
            resolve_effective_cutover_issuer(Some(&other_pk_hex), Some(&valid_pk_hex), true)
                .unwrap_err()
                .0,
            "issuer_pubkey_already_valid"
        );
        // R13-H3: Even with `repair_malformed_legacy_issuer == false`, supplying a differing
        // key over a valid persisted P-256 pin MUST fail closed in Rust with `cutover_issuer_immutable`!
        assert_eq!(
            resolve_effective_cutover_issuer(Some(&other_pk_hex), Some(&valid_pk_hex), false)
                .unwrap_err()
                .0,
            "cutover_issuer_immutable"
        );
        assert_eq!(
            resolve_effective_cutover_issuer(Some(&valid_pk_hex), Some(&valid_pk_hex), false),
            Ok((Some(valid_pk_hex.as_str()), None))
        );
        assert_eq!(
            resolve_effective_cutover_issuer(None, Some(&valid_pk_hex), false),
            Ok((Some(valid_pk_hex.as_str()), None))
        );

        // R11-M2 + R12-M7: Sink receipt verifier pin MUST be explicitly present in `tags_json`
        // AND match Worker pinned verifier key BEFORE consuming a write-once attempt.
        let mut tags = BTreeMap::new();
        assert_eq!(
            validate_sink_verifier_pin_for_tags(None, &tags)
                .unwrap_err()
                .0,
            "sink_verifier_pubkey_unavailable"
        );
        assert_eq!(
            validate_sink_verifier_pin_for_tags(Some(&off_curve_hex), &tags)
                .unwrap_err()
                .0,
            "invalid_sink_verifier_pubkey_config"
        );
        // R12-M7: Missing `cf_verifier_pubkey_hex` tag fails closed even when global env key is valid!
        assert_eq!(
            validate_sink_verifier_pin_for_tags(Some(&valid_pk_hex), &tags)
                .unwrap_err()
                .0,
            "sink_verifier_pubkey_not_pinned"
        );
        tags.insert("cf_verifier_pubkey_hex".to_owned(), off_curve_hex);
        assert_eq!(
            validate_sink_verifier_pin_for_tags(Some(&valid_pk_hex), &tags)
                .unwrap_err()
                .0,
            "invalid_sink_verifier_pubkey"
        );
        tags.insert("cf_verifier_pubkey_hex".to_owned(), other_pk_hex);
        assert_eq!(
            validate_sink_verifier_pin_for_tags(Some(&valid_pk_hex), &tags)
                .unwrap_err()
                .0,
            "sink_verifier_pubkey_mismatch"
        );
        tags.insert("cf_verifier_pubkey_hex".to_owned(), valid_pk_hex.clone());
        assert_eq!(
            validate_sink_verifier_pin_for_tags(Some(&valid_pk_hex), &tags),
            Ok(valid_pk_hex)
        );

        // R12-M8: Authoritative R2 HEAD ETag normalizes quoted/whitespace input to bare representation.
        assert_eq!(
            normalize_and_verify_r2_head_etag(
                "\"0123456789abcdef0123456789abcdef\"",
                "  \"0123456789abcdef0123456789abcdef\"  ",
                "etag_mismatch",
                "mismatch",
            ),
            Ok("0123456789abcdef0123456789abcdef".to_owned())
        );
        assert_eq!(
            normalize_and_verify_r2_head_etag("abc", "\"def\"", "etag_mismatch", "mismatch")
                .unwrap_err()
                .0,
            "etag_mismatch"
        );

        assert_eq!(
            normalize_and_verify_r2_head_etag("abc", "\"abc\"", "etag_mismatch", "mismatch"),
            Ok("abc".to_owned())
        );
        for malformed in ["\"abc", "abc\"", "\"\"abc\"\"", "W/\"abc\"", "\" abc\""] {
            assert!(
                normalize_and_verify_r2_head_etag("abc", malformed, "etag_mismatch", "mismatch")
                    .is_err()
            );
        }

        // R11-H2 + R12-M9 + R13-L1: Real `probe_pending` row (`last_probe_ok_at_ms: null`)
        // MUST return `sink_credential_unprobed` (not masked by `auth_state != "healthy"`),
        // while a probed-but-degraded row returns `sink_credential_not_healthy`!
        let unprobed_row: GrantCredentialHealthRow = serde_json::from_value(json!({
            "grant_id": "grant-upload-1",
            "grant_revision": 1,
            "auth_state": "probe_pending",
            "last_probe_ok_at_ms": null,
            "observer_seen_at_ms": 100_000,
            "probe_max_age_ms": 300_000,
            "refresh_expires_at_ms": null
        }))
        .expect("R12-M9: NULL last_probe_ok_at_ms must deserialize cleanly");
        assert_eq!(
            validate_sink_credential_health_row(&unprobed_row, 200_000)
                .unwrap_err()
                .0,
            "sink_credential_unprobed"
        );
        let degraded_probed_row = GrantCredentialHealthRow {
            auth_state: "degraded".to_owned(),
            last_probe_ok_at_ms: Some(150_000),
            ..unprobed_row
        };
        assert_eq!(
            validate_sink_credential_health_row(&degraded_probed_row, 200_000)
                .unwrap_err()
                .0,
            "sink_credential_not_healthy"
        );

        // R13-H5: Duplicate JSON keys along `/policy/backup/drive_checksum_plus_envelope_verify`
        // MUST fail closed to `false`, while valid JSON (including float fields) returns `true`!
        assert!(extract_lookup_verify_opt_in(
            r#"{"ratio":1.25,"policy":{"backup":{"drive_checksum_plus_envelope_verify":true}}}"#
        ));
        assert!(!extract_lookup_verify_opt_in(
            r#"{"policy":{"backup":{"drive_checksum_plus_envelope_verify":false,"drive_checksum_plus_envelope_verify":true}}}"#
        ));
        assert!(!extract_lookup_verify_opt_in(
            r#"{"policy":{"backup":{"drive_checksum_plus_envelope_verify":false},"backup":{"drive_checksum_plus_envelope_verify":true}}}"#
        ));
        assert!(!extract_lookup_verify_opt_in(
            r#"{"policy":{"backup":{"drive_checksum_plus_envelope_verify":false}},"policy":{"backup":{"drive_checksum_plus_envelope_verify":true}}}"#
        ));

        let healthy = GrantCredentialHealthRow {
            grant_id: "grant-upload-1".to_owned(),
            grant_revision: 3,
            auth_state: "healthy".to_owned(),
            last_probe_ok_at_ms: Some(100_000),
            observer_seen_at_ms: 100_000,
            probe_max_age_ms: 300_000,
            refresh_expires_at_ms: Some(500_000),
        };
        assert!(validate_sink_credential_health_row(&healthy, 200_000).is_ok());

        let reauth = GrantCredentialHealthRow {
            auth_state: "reauthorization_required".to_owned(),
            ..healthy
        };
        assert_eq!(
            validate_sink_credential_health_row(&reauth, 200_000)
                .unwrap_err()
                .0,
            "sink_credential_not_healthy"
        );
        let stale_probe = GrantCredentialHealthRow {
            grant_id: "grant-upload-1".to_owned(),
            grant_revision: 3,
            auth_state: "healthy".to_owned(),
            last_probe_ok_at_ms: Some(100_000),
            observer_seen_at_ms: 100_000,
            probe_max_age_ms: 50_000,
            refresh_expires_at_ms: Some(500_000),
        };
        assert_eq!(
            validate_sink_credential_health_row(&stale_probe, 200_000)
                .unwrap_err()
                .0,
            "sink_credential_stale_or_expired"
        );
        let expired_refresh = GrantCredentialHealthRow {
            grant_id: "grant-upload-1".to_owned(),
            grant_revision: 3,
            auth_state: "healthy".to_owned(),
            last_probe_ok_at_ms: Some(100_000),
            observer_seen_at_ms: 100_000,
            probe_max_age_ms: 300_000,
            refresh_expires_at_ms: Some(200_000),
        };
        assert_eq!(
            validate_sink_credential_health_row(&expired_refresh, 200_000)
                .unwrap_err()
                .0,
            "sink_credential_stale_or_expired"
        );

        // R11-M4: Untuned tracked grants carry `require_grant_digest_in_receipt: Some(true)` and
        // sign under v2 envelope framing -> MUST record `grant_schema_version = 2`!
        let untuned_tracked_seal = AttemptGrantPayload::CryptoSealEncrypt {
            attempt_id: "att-1".to_owned(),
            dataset_id: "ds-1".to_owned(),
            generation_seq: 1,
            logical_object_id: "pack-1".to_owned(),
            archive_id: "arch-1".to_owned(),
            key_id: "0123456789abcdef".to_owned(),
            cutover_epoch: 1,
            staging_bucket: "stg".to_owned(),
            staging_key: "v2/datasets/ds-1/ingest/h/1/attempts/att-1/pack.carrpk".to_owned(),
            staging_etag: "etag-1".to_owned(),
            ciphertext_bucket: "ct".to_owned(),
            ciphertext_key: "v2/datasets/ds-1/ciphertext/g00000001/attempts/att-1/pack.enc"
                .to_owned(),
            plan_binding_digest_hex: "a".repeat(64),
            expected_plaintext_sha256_hex: "a".repeat(64),
            expected_plaintext_bytes: 1024,
            expected_frame_manifest_digest_hex: "b".repeat(64),
            require_grant_digest_in_receipt: Some(true),
            expected_pack_wire_version: None,
            frozen_ciphertext_part_bytes: None,
        };
        assert_eq!(grant_schema_version_for_payload(&untuned_tracked_seal), 2);

        let untuned_tracked_sink = AttemptGrantPayload::SinkCopyVerify {
            attempt_id: "att-2".to_owned(),
            dataset_id: "ds-1".to_owned(),
            generation_seq: 1,
            logical_object_id: "pack-1".to_owned(),
            repair_seq: 0,
            sink_id: "aliyun-1".to_owned(),
            provider_kind: SinkProviderKind::AliyunDrive,
            account_id: "acct-1".to_owned(),
            grant_id: "grant-1".to_owned(),
            endpoint_generation: "eg-1".to_owned(),
            drive_id: "d-1".to_owned(),
            root_folder_id: "r-1".to_owned(),
            object_prefix: "carrack-v2-".to_owned(),
            remote_object_name: "carrack-v2-pack-1.enc".to_owned(),
            ciphertext_bucket: "ct".to_owned(),
            ciphertext_key: "v2/datasets/ds-1/ciphertext/g00000001/attempts/att-1/pack.enc"
                .to_owned(),
            ciphertext_etag: "etag-1".to_owned(),
            cipher_sha256_hex: "c".repeat(64),
            encoded_bytes: 2048,
            policy_allows_lookup_verify: false,
            require_grant_digest_in_receipt: Some(true),
            grant_revision: Some(3),
            frozen_aliyun_part_bytes: None,
            frozen_aliyun_part_stall_timeout_ms: None,
            frozen_gdrive_resumable_chunk_bytes: None,
            frozen_retry_backoff_base_ms: None,
            frozen_retry_backoff_max_ms: None,
        };
        assert_eq!(grant_schema_version_for_payload(&untuned_tracked_sink), 2);

        let mut legacy_untracked_seal = untuned_tracked_seal;
        if let AttemptGrantPayload::CryptoSealEncrypt {
            ref mut require_grant_digest_in_receipt,
            ..
        } = legacy_untracked_seal
        {
            *require_grant_digest_in_receipt = None;
        }
        assert_eq!(grant_schema_version_for_payload(&legacy_untracked_seal), 1);

        // R14-H1: Post-R2-retirement BackupRepairCopy grants always record grant_schema_version = 2.
        let repair_payload = AttemptGrantPayload::BackupRepairCopy {
            attempt_id: "att-rep-1".to_owned(),
            dataset_id: "ds-1".to_owned(),
            generation_seq: 1,
            logical_object_id: "pack-1".to_owned(),
            repair_seq: 1,
            sink_id: "aliyun-target".to_owned(),
            provider_kind: SinkProviderKind::AliyunDrive,
            account_id: "acct-target".to_owned(),
            grant_id: "grant-target".to_owned(),
            endpoint_generation: "eg-target".to_owned(),
            drive_id: "d-target".to_owned(),
            root_folder_id: "r-target".to_owned(),
            object_prefix: "carrack-v2-".to_owned(),
            remote_object_name: "carrack-v2-pack-1-r1.enc".to_owned(),
            source_sink_id: "gdrive-src".to_owned(),
            source_provider_kind: SinkProviderKind::GoogleDrive,
            source_account_id: "acct-src".to_owned(),
            source_grant_id: "grant-src-1".to_owned(),
            source_grant_revision: 2,
            source_endpoint_generation: "eg-src".to_owned(),
            source_remote_drive_id: "my_drive".to_owned(),
            source_remote_file_id: "gfile-src-1".to_owned(),
            source_remote_revision_id: "grev-src-1".to_owned(),
            source_remote_content_hash: "b".repeat(64),
            cipher_sha256_hex: "c".repeat(64),
            encoded_bytes: 2048,
            policy_allows_lookup_verify: false,
            require_grant_digest_in_receipt: Some(true),
            grant_revision: Some(2),
            frozen_aliyun_part_bytes: None,
            frozen_aliyun_part_stall_timeout_ms: None,
            frozen_gdrive_resumable_chunk_bytes: None,
            frozen_retry_backoff_base_ms: None,
            frozen_retry_backoff_max_ms: None,
        };
        assert_eq!(grant_schema_version_for_payload(&repair_payload), 2);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "covers all generation-bound lookup-verify policy scenarios including mixed-class revocation, copy-time retrospective bounds, and generation_unbound diagnostics"
    )]
    fn generation_bound_lookup_verify_blocks_forward_only_relaxation_and_honors_retrospective_and_tightening()
     {
        let mut sink_tags = BTreeMap::new();
        sink_tags.insert(
            "cf_policy_allows_lookup_verify".to_owned(),
            "true".to_owned(),
        );
        sink_tags.insert("cf_lookup_verify_datasets".into(), "ds-1".into());
        let policy_off = r#"{"policy":{"backup":{"drive_checksum_plus_envelope_verify":false}}}"#;
        let policy_on = r#"{"policy":{"backup":{"drive_checksum_plus_envelope_verify":true}}}"#;
        let policy_dup = r#"{"policy":{"backup":{"drive_checksum_plus_envelope_verify":false,"drive_checksum_plus_envelope_verify":true}}}"#;
        let gen1 = GenerationBirthBinding {
            generation_id: "gen-0001".to_owned(),
            activation_seq: 1,
        };
        let act1_off = LookupVerifyActivationRecord {
            activation_seq: 1,
            policy_content_digest_hex: "1".repeat(64),
            retrospective_scope: None,
            approval_verified: false,
            payload_json: policy_off.to_owned(),
        };
        let act2_forward_on = LookupVerifyActivationRecord {
            activation_seq: 2,
            policy_content_digest_hex: "2".repeat(64),
            retrospective_scope: None,
            approval_verified: true,
            payload_json: policy_on.to_owned(),
        };
        // 1. Forward-only relaxation MUST NOT weaken gen1 (born at act1_off)!
        let res_fwd = evaluate_generation_lookup_verify_permission(
            "ds-1",
            1,
            12_000,
            Some(&gen1),
            &[act1_off.clone(), act2_forward_on.clone()],
            &sink_tags,
        );
        assert!(!res_fwd.allowed);
        assert_eq!(res_fwd.active_activation_seq, Some(2));
        assert_eq!(res_fwd.generation_bound_activation_seq, Some(1));
        assert_eq!(res_fwd.denial_reason, None);

        // 2. Generation born at act2_forward_on IS allowed!
        let gen2 = GenerationBirthBinding {
            generation_id: "gen-0002".to_owned(),
            activation_seq: 2,
        };
        let res_gen2 = evaluate_generation_lookup_verify_permission(
            "ds-1",
            2,
            22_000,
            Some(&gen2),
            &[act1_off.clone(), act2_forward_on.clone()],
            &sink_tags,
        );
        assert!(res_gen2.allowed);
        assert_eq!(res_gen2.generation_bound_activation_seq, Some(2));

        // 3. Approved retrospective override matching gen1 + copy_created_at_ms <= 15_000 DOES allow gen1,
        //    but a copy attempt created AFTER max_copy_created_at_ms (20_000 > 15_000) MUST fail closed (R15-L3)!
        let matching_scope = RetrospectiveScope {
            schema: carrack_backup_contract::dataset_policy::RETROSPECTIVE_SCOPE_SCHEMA.to_owned(),
            min_generation_number: Some(1),
            max_generation_number: Some(1),
            explicit_generation_ids: vec!["gen-0001".to_owned()],
            max_copy_created_at_ms: Some(15_000),
        };
        let act2_retro_approved = LookupVerifyActivationRecord {
            activation_seq: 2,
            policy_content_digest_hex: "2".repeat(64),
            retrospective_scope: Some(matching_scope.clone()),
            approval_verified: true,
            payload_json: policy_on.to_owned(),
        };
        assert!(
            evaluate_generation_lookup_verify_permission(
                "ds-1",
                1,
                12_000,
                Some(&gen1),
                &[act1_off.clone(), act2_retro_approved.clone()],
                &sink_tags,
            )
            .allowed
        );
        assert!(
            !evaluate_generation_lookup_verify_permission(
                "ds-1",
                1,
                20_000,
                Some(&gen1),
                &[act1_off.clone(), act2_retro_approved.clone()],
                &sink_tags,
            )
            .allowed
        );

        // 4. Unverified approval or non-matching retrospective scope MUST fail closed!
        let act2_retro_unverified = LookupVerifyActivationRecord {
            approval_verified: false,
            ..act2_retro_approved.clone()
        };
        assert!(
            !evaluate_generation_lookup_verify_permission(
                "ds-1",
                1,
                12_000,
                Some(&gen1),
                &[act1_off.clone(), act2_retro_unverified],
                &sink_tags,
            )
            .allowed
        );
        let non_matching_scope = RetrospectiveScope {
            schema: carrack_backup_contract::dataset_policy::RETROSPECTIVE_SCOPE_SCHEMA.to_owned(),
            min_generation_number: Some(2),
            max_generation_number: Some(5),
            explicit_generation_ids: Vec::new(),
            max_copy_created_at_ms: None,
        };
        let act2_retro_other = LookupVerifyActivationRecord {
            retrospective_scope: Some(non_matching_scope),
            ..act2_retro_approved.clone()
        };
        assert!(
            !evaluate_generation_lookup_verify_permission(
                "ds-1",
                1,
                12_000,
                Some(&gen1),
                &[act1_off.clone(), act2_retro_other],
                &sink_tags,
            )
            .allowed
        );

        // 5. ANY subsequent activation turning lookup-verify OFF (including mixed-class structural
        //    or privileged changes, R15-M2!) immediately revokes lookup-verify for older generations,
        //    and a later forward-only relaxation still cannot re-enable it for gen1!
        let act3_mixed_off = LookupVerifyActivationRecord {
            activation_seq: 3,
            policy_content_digest_hex: "3".repeat(64),
            retrospective_scope: None,
            approval_verified: false,
            payload_json: policy_off.to_owned(),
        };
        let act4_forward_on = LookupVerifyActivationRecord {
            activation_seq: 4,
            ..act2_forward_on
        };
        assert!(
            !evaluate_generation_lookup_verify_permission(
                "ds-1",
                1,
                12_000,
                Some(&gen1),
                &[
                    act1_off.clone(),
                    act2_retro_approved.clone(),
                    act3_mixed_off.clone(),
                ],
                &sink_tags,
            )
            .allowed
        );
        assert!(
            !evaluate_generation_lookup_verify_permission(
                "ds-1",
                1,
                12_000,
                Some(&gen1),
                &[
                    act1_off.clone(),
                    act2_retro_approved.clone(),
                    act3_mixed_off,
                    act4_forward_on,
                ],
                &sink_tags,
            )
            .allowed
        );

        // 6. Missing archive_generations_v2 row fails closed with explicit `generation_unbound`
        //    when head policy + sink opt in (R15-M1), and duplicate policy keys MUST fail closed!
        let res_no_gen = evaluate_generation_lookup_verify_permission(
            "ds-1",
            1,
            12_000,
            None,
            &[act1_off.clone(), act2_retro_approved],
            &sink_tags,
        );
        assert!(!res_no_gen.allowed);
        assert_eq!(res_no_gen.active_activation_seq, Some(2));
        assert_eq!(res_no_gen.generation_bound_activation_seq, None);
        assert_eq!(res_no_gen.denial_reason, Some("generation_unbound"));

        let act1_dup = LookupVerifyActivationRecord {
            payload_json: policy_dup.to_owned(),
            ..act1_off
        };
        assert!(
            !evaluate_generation_lookup_verify_permission(
                "ds-1",
                1,
                12_000,
                Some(&gen1),
                &[act1_dup],
                &sink_tags,
            )
            .allowed
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "full-schema SQLite test verifying native OAuth NULL refresh_expires_at_ms and probe freshness parity on repair source credential fence"
    )]
    fn r16_h1_repair_source_credential_health_fence_allows_null_refresh_and_enforces_probe_freshness()
     {
        let conn = migrated_db();
        let now_ms: i64 = conn
            .query_row(
                "SELECT CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)",
                [],
                |r| r.get(0),
            )
            .expect("sqlite now");
        let plan_hex = "a".repeat(64);
        conn.execute(
            "INSERT INTO executors (
                 executor_id, name, kind, provider, source_region, failure_domain,
                 generation, status, capabilities_digest_hex, last_observed_at_ms,
                 created_at_ms, updated_at_ms
             ) VALUES ('exec-r16', 'exec-r16', 'hawk', 'local', 'local', 'fd1', 1, 'ready', ?1, ?2, ?2, ?2)",
            rusqlite::params![plan_hex, now_ms],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO v2_archive_sink_inventory (
                 sink_id, observed_by_executor_id, observed_by_executor_generation,
                 account_id, physical_destination_key, endpoint_generation, capability_revision,
                 authority_class, transport_class, failure_domain,
                 is_non_deletable_or_local, uses_managed_third_party_issuer, carrenc1_supported,
                 max_encoded_pack_bytes, status, tags_json,
                 observed_at_ms, observation_ttl_ms, updated_at_ms
             ) VALUES (
                 'gdrive-r16', 'exec-r16', 1, 'acct-gd-r16', 'gdrive://my_drive/root', 'eg-1', ?1,
                 'authoritative_backup', 'cloud_api', 'cloud:google_drive', 0, 0, 1,
                 268435456, 'observed', '{}', ?2, 300000, ?2
             )",
            rusqlite::params![plan_hex, now_ms],
        )
        .unwrap();
        conn.execute(
            "UPDATE v2_archive_sink_inventory SET status = 'active', activated_by = 'op', activated_at_ms = ?1 WHERE sink_id = 'gdrive-r16'",
            rusqlite::params![now_ms],
        )
        .unwrap();
        let insert_cred = |gid: &str, probe_ms: i64, refresh_exp_ms: Option<i64>, seen_ms: i64| {
            conn.execute(
                "INSERT INTO credential_health (
                     grant_id, sink_id, observed_by_executor_id, observed_by_executor_generation,
                     grant_revision, account_id, endpoint_generation, auth_state,
                     last_probe_ok_at_ms, refresh_expires_at_ms, observer_seen_at_ms,
                     probe_max_age_ms, grant_count_on_client, volume_uuid_matched,
                     last_error_code, last_observation_request_id, updated_at_ms
                 ) VALUES (
                     ?1, 'gdrive-r16', 'exec-r16', 1, 3, 'acct-gd-r16', 'eg-1', 'healthy',
                     ?2, ?3, ?4, 300000, 1, 0, NULL, ?5, ?4
                 )",
                rusqlite::params![gid, probe_ms, refresh_exp_ms, seen_ms, plan_hex],
            )
            .unwrap();
        };
        insert_cred("grant-gd-r16-null", now_ms, None, now_ms);
        insert_cred("grant-gd-r16-stale-probe", now_ms - 600_000, None, now_ms);
        insert_cred(
            "grant-gd-r16-expired-refresh",
            now_ms,
            Some(now_ms - 1_000),
            now_ms,
        );
        insert_cred(
            "grant-gd-r16-future-refresh",
            now_ms,
            Some(now_ms + 60_000),
            now_ms,
        );

        let check_source_fence = |gid: &str, issued_at_ms: i64| -> i64 {
            conn.query_row(
                "SELECT COUNT(*) FROM credential_health sch
                  WHERE sch.grant_id = ?1
                    AND sch.sink_id = 'gdrive-r16'
                    AND sch.grant_revision = 3
                    AND sch.account_id = 'acct-gd-r16'
                    AND sch.endpoint_generation = 'eg-1'
                    AND sch.auth_state = 'healthy'
                    AND sch.last_probe_ok_at_ms IS NOT NULL
                    AND sch.last_probe_ok_at_ms + sch.probe_max_age_ms
                        > MAX(?2, CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER))
                    AND sch.observer_seen_at_ms + sch.probe_max_age_ms
                        > MAX(?2, CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER))
                    AND (
                        sch.refresh_expires_at_ms IS NULL
                        OR sch.refresh_expires_at_ms
                            > MAX(?2, CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER))
                    )",
                rusqlite::params![gid, issued_at_ms],
                |r| r.get(0),
            )
            .unwrap()
        };

        // 1. Native OAuth healthy source with `refresh_expires_at_ms IS NULL` MUST pass!
        assert_eq!(check_source_fence("grant-gd-r16-null", now_ms), 1);
        // 2. Stale `last_probe_ok_at_ms` even with fresh `observer_seen_at_ms` MUST fail closed!
        assert_eq!(check_source_fence("grant-gd-r16-stale-probe", now_ms), 0);
        // 3. Expired non-NULL `refresh_expires_at_ms` MUST fail closed!
        assert_eq!(
            check_source_fence("grant-gd-r16-expired-refresh", now_ms),
            0
        );
        // 4. Future `refresh_expires_at_ms` passes, unless `issued_at_ms` reaches/exceeds it!
        assert_eq!(check_source_fence("grant-gd-r16-future-refresh", now_ms), 1);
        assert_eq!(
            check_source_fence("grant-gd-r16-future-refresh", now_ms + 60_000),
            0
        );
    }
}
