//! Executor-signed and operator-authenticated HTTP handlers for Cloudflare
//! backup data-plane write attempts, bounded create-only presigned staging,
//! atomic single-winner publication, durable attempt pins, and GC authority /
//! sweep decisions (`R1`, `R2`, `V1`–`V6`, `D4.6`, `G1`–`G4`, `H2`, `B3`).

use std::collections::BTreeMap;

use carrack_backup_pack::{
    canonical_physical_root_slug, v2_dataset_ciphertext_attempt_key, v2_dataset_staging_attempt_key,
};
use carrack_cf_data_plane::auth::decode_p256_verifying_key_hex;
use carrack_cf_data_plane::crypto_seal_receipt::{
    SignedCryptoSealReceipt, verify_crypto_seal_receipt,
};
use carrack_cf_data_plane::sink_receipt::verify_sink_verification_receipt_signature;
pub use carrack_cf_data_plane::sink_receipt::{
    ENV_SINK_VERIFIER_PUBKEY_HEX, SignedSinkVerificationReceipt, SinkProviderEvidence,
    SinkVerificationMode, sign_sink_verification_receipt,
};
use futures_util::StreamExt as _;
use serde::{Deserialize, Serialize};
use serde_json::json;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Env, Method, Request, Response, Result};

use crate::cf_cost_perf_observability::{
    AnalyticsEngineStagePoint, AttemptTransitionLog, PipelineStage, StageOutcome,
};
use crate::cf_data_plane_gc::{
    AttemptDeadlines, GcSweepExecutionAction, GcSweepQueueJob, LiveD1SweepSnapshot,
    WriteAttemptKind, evaluate_gc_sweep_pre_delete,
};
use crate::cf_data_plane_gc_reconciler::load_external_gc_authority_fence;
use crate::cf_v2_phase1_common::{self as phase1, CANARY_ID};
use crate::cf_v2_rollout_budget::{self as budget, Charge, RolloutMeters};
use crate::d1_compat;
use crate::dataset_policy_support::{
    MAX_PRESET_REQUEST_BYTES, json_response, value_opt_string, value_string, value_u64,
};
use crate::executor_auth::{ExecutorAuthResult, verify_executor_request};
use crate::http::{
    CfDataPlaneOperatorRoute, ExecutorCfStagingRoute, error_response, valid_attempt_id,
    valid_colon_control_id,
};
use crate::observability;
use crate::r2_presigned_staging::{V2StagingTarget, load_live_uploading_attempt_presign_bounds};
use crate::r2_temporary_credentials::V2StagingCredentialIssuer;
use crate::sink_byte_movers::{
    DriveVerificationDecision, PinnedSinkRootScope, SinkProviderKind,
    evaluate_google_drive_verification,
};

/// Server-owned maximum in-flight upload duration used to clamp presigned URLs
/// strictly inside the `G4` late-write window (never caller-supplied).
const SERVER_MAX_IN_FLIGHT_REQUEST_MS: u64 = 120_000;
/// Default presigned URL TTL (24 hours / 1 day), clamped strictly inside the attempt's
/// `upload_deadline_ms` and `G4` late-write window so clients survive temporary disconnects.
const DEFAULT_PRESIGN_TTL_MS: u64 = 86_400_000;
const MIN_STAGING_UPLOAD_WINDOW_MS: u64 = 10_000;
/// Default staging upload window (24 hours / 1 day), bounded by `task.deadline_ms`.
const DEFAULT_STAGING_UPLOAD_WINDOW_MS: u64 = 86_400_000;
const MAX_STAGING_UPLOAD_WINDOW_MS: u64 = 86_400_000;
const SERVER_PUBLICATION_GRACE_MS: u64 = 900_000;
/// Guaranteed `> SERVER_MAX_IN_FLIGHT_REQUEST_MS` so create-only writes started
/// before `upload_deadline_ms` always fall inside the G4 rescan tail.
const SERVER_LATE_WRITE_TAIL_MS: u64 = 300_000;
const MAX_STAGING_ATTEMPTS_PER_TASK: u64 = 32;
const SINK_RECEIPT_CLOCK_SKEW_MS: u64 = 60_000;

/// Default byte ceiling for Worker streaming SHA-256 fallback when R2 HEAD lacks
/// whole-object `checksum().sha256` (64 MiB). Prevents unbounded CPU/Class B reads.
const DEFAULT_MAX_R2_STREAM_VERIFY_BYTES: u64 = 64 * 1024 * 1024;
/// Built-in upper bound for explicitly enabled staging read-back.
const HARD_MAX_R2_STREAM_VERIFY_BYTES: u64 = carrack_backup_pack::MAX_CLOUDFLARE_SEAL_PACK_BYTES;
/// Standard regional V2 staging pool env suffixes resolved to `V2_STAGING_R2_<POOL>`.
const DEFAULT_V2_STAGING_POOL_SUFFIXES: &[&str] = &["APAC", "ENAM", "WEUR", "EEUR", "WNAM"];

/// Dedicated V2 staging R2 bucket env var name (maps to Worker binding `V2_STAGING_R2`).
pub const ENV_V2_STAGING_R2_BUCKET_NAME: &str = "CARRACK_V2_STAGING_R2_BUCKET_NAME";
/// Default V2 staging R2 bucket env var matching `V2StagingCredentialIssuer`.
pub(crate) const ENV_V2_STAGING_R2_BUCKET: &str = "CARRACK_V2_STAGING_R2_BUCKET";
/// Optional comma-separated list of regional staging pool suffixes (`CARRACK_V2_STAGING_R2_<POOL>_BUCKET` -> `V2_STAGING_R2_<POOL>`).
const ENV_V2_STAGING_R2_BOUND_POOLS: &str = "CARRACK_V2_STAGING_R2_BOUND_POOLS";
/// Dedicated V2 ciphertext R2 bucket env var name (maps to Worker binding `V2_CIPHERTEXT_R2`).
pub const ENV_V2_CIPHERTEXT_R2_BUCKET_NAME: &str = "CARRACK_V2_CIPHERTEXT_R2_BUCKET_NAME";
/// Optional pool prefix enforced for V2 ciphertext R2 keys.
pub const ENV_V2_CIPHERTEXT_R2_POOL_PREFIX: &str = "CARRACK_V2_CIPHERTEXT_R2_POOL_PREFIX";
/// Optional override for the streaming R2 SHA-256 verification byte ceiling (<= 256 MiB).
const ENV_V2_MAX_R2_STREAM_VERIFY_BYTES: &str = "CARRACK_V2_MAX_R2_STREAM_VERIFY_BYTES";

fn valid_hex_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn valid_non_empty_text(value: &str, max_bytes: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max_bytes && !value.as_bytes().contains(&0)
}

fn validate_explicit_deadlines(
    created_at_ms: u64,
    upload_deadline_ms: u64,
    publication_deadline_ms: u64,
    late_write_window_ends_at_ms: u64,
) -> std::result::Result<AttemptDeadlines, &'static str> {
    if upload_deadline_ms <= created_at_ms {
        return Err("upload_deadline_ms must be strictly greater than created_at_ms");
    }
    if publication_deadline_ms <= upload_deadline_ms {
        return Err("publication_deadline_ms must be strictly greater than upload_deadline_ms");
    }
    if late_write_window_ends_at_ms < publication_deadline_ms {
        return Err("late_write_window_ends_at_ms must be >= publication_deadline_ms");
    }
    AttemptDeadlines::compute(
        created_at_ms,
        upload_deadline_ms - created_at_ms,
        publication_deadline_ms - upload_deadline_ms,
        late_write_window_ends_at_ms - publication_deadline_ms,
    )
}

fn derive_server_staging_deadlines(
    now_ms: u64,
    lease_expires_at_ms: u64,
    task_deadline_ms: u64,
    requested_upload_window_ms: Option<u64>,
) -> std::result::Result<AttemptDeadlines, &'static str> {
    if lease_expires_at_ms <= now_ms {
        return Err("task lease has expired");
    }
    // Bound upload_window to the task's wall-clock deadline and the 1-day cap
    // (not the short 10-minute heartbeat lease) so direct R2 uploads survive
    // temporary disconnects while still requiring an active lease at creation.
    let remaining_task = task_deadline_ms.saturating_sub(now_ms);
    let max_window = remaining_task.min(MAX_STAGING_UPLOAD_WINDOW_MS);
    if max_window < MIN_STAGING_UPLOAD_WINDOW_MS {
        return Err("leased task deadline window is too short to open a new staging attempt");
    }
    let upload_window = requested_upload_window_ms
        .unwrap_or(DEFAULT_STAGING_UPLOAD_WINDOW_MS)
        .clamp(MIN_STAGING_UPLOAD_WINDOW_MS, max_window);
    AttemptDeadlines::compute(
        now_ms,
        upload_window,
        SERVER_PUBLICATION_GRACE_MS,
        SERVER_LATE_WRITE_TAIL_MS,
    )
}

fn valid_compressed_p256_pubkey_hex(value: &str) -> bool {
    decode_p256_verifying_key_hex(value).is_ok()
}

fn load_pinned_sink_verifier_pubkey_hex(env: &Env) -> Option<String> {
    let raw = env
        .var(ENV_SINK_VERIFIER_PUBKEY_HEX)
        .or_else(|_| env.secret(ENV_SINK_VERIFIER_PUBKEY_HEX))
        .ok()?
        .to_string();
    let trimmed = raw.trim();
    valid_compressed_p256_pubkey_hex(trimmed).then(|| trimmed.to_owned())
}

fn resolve_configured_ciphertext_bucket_and_prefix(
    env: &Env,
) -> std::result::Result<(String, Option<String>), (&'static str, &'static str, u16)> {
    let bucket = env
        .var(ENV_V2_CIPHERTEXT_R2_BUCKET_NAME)
        .ok()
        .map(|v| v.to_string())
        .map(|s| s.trim().to_owned())
        .filter(|s| valid_non_empty_text(s, 128))
        .ok_or((
            "v2_ciphertext_bucket_unconfigured",
            "CARRACK_V2_CIPHERTEXT_R2_BUCKET_NAME is not configured on this Worker",
            503,
        ))?;
    let pool_prefix = env
        .var(ENV_V2_CIPHERTEXT_R2_POOL_PREFIX)
        .ok()
        .map(|v| v.to_string())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    Ok((bucket, pool_prefix))
}

fn configured_max_r2_stream_verify_bytes(env: &Env) -> u64 {
    env.var(ENV_V2_MAX_R2_STREAM_VERIFY_BYTES)
        .ok()
        .and_then(|v| v.to_string().trim().parse::<u64>().ok())
        .filter(|&bytes| bytes > 0)
        .map_or(DEFAULT_MAX_R2_STREAM_VERIFY_BYTES, |bytes| {
            bytes.min(HARD_MAX_R2_STREAM_VERIFY_BYTES)
        })
}

fn valid_pool_suffix(suffix: &str) -> bool {
    !suffix.is_empty()
        && suffix.len() <= 32
        && suffix
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// Resolve a dedicated V2 R2 bucket binding strictly from Worker `Env` for `bucket_name`.
///
/// Supports:
/// - Default staging bucket (`CARRACK_V2_STAGING_R2_BUCKET` / `CARRACK_V2_STAGING_R2_BUCKET_NAME` -> `V2_STAGING_R2`)
/// - Regional staging pools (`CARRACK_V2_STAGING_R2_<POOL>_BUCKET` -> `V2_STAGING_R2_<POOL>`)
/// - Dedicated ciphertext bucket (`CARRACK_V2_CIPHERTEXT_R2_BUCKET_NAME` -> `V2_CIPHERTEXT_R2`)
///
/// Never falls back to production raw catalog R2 buckets (`CATALOG_R2_APAC` /
/// `CATALOG_R2_ENAM`). Fails closed (`None`) for any unknown or unbound bucket name.
fn resolve_bound_r2_bucket(env: &Env, bucket_name: &str) -> Option<worker::Bucket> {
    if env
        .var(ENV_V2_STAGING_R2_BUCKET)
        .ok()
        .is_some_and(|v| v.to_string().trim() == bucket_name)
        || env
            .var(ENV_V2_STAGING_R2_BUCKET_NAME)
            .ok()
            .is_some_and(|v| v.to_string().trim() == bucket_name)
    {
        return env.bucket("V2_STAGING_R2").ok();
    }
    if env
        .var(ENV_V2_CIPHERTEXT_R2_BUCKET_NAME)
        .ok()
        .is_some_and(|v| v.to_string().trim() == bucket_name)
    {
        return env.bucket("V2_CIPHERTEXT_R2").ok();
    }
    let mut suffixes: Vec<String> = DEFAULT_V2_STAGING_POOL_SUFFIXES
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    if let Ok(extra) = env.var(ENV_V2_STAGING_R2_BOUND_POOLS) {
        for raw in extra.to_string().split(',') {
            let candidate = raw.trim().to_ascii_uppercase();
            if valid_pool_suffix(&candidate) && !suffixes.contains(&candidate) {
                suffixes.push(candidate);
            }
        }
    }
    for suffix in suffixes {
        let var_name = format!("CARRACK_V2_STAGING_R2_{suffix}_BUCKET");
        if env
            .var(&var_name)
            .ok()
            .is_some_and(|v| v.to_string().trim() == bucket_name)
        {
            let binding_name = format!("V2_STAGING_R2_{suffix}");
            return env.bucket(&binding_name).ok();
        }
    }
    None
}

fn value_opt_u64(value: Option<u64>) -> Result<JsValue> {
    match value {
        Some(n) => value_u64(n),
        None => Ok(JsValue::NULL),
    }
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

/// Maps D1 `SQLite` constraint / trigger errors onto exact HTTP status + error code (`R10-M7`).
fn classify_d1_mutation_error_message(message: &str) -> (u16, &'static str) {
    if message.contains("at most 32 attempts per task") {
        return (429, "task_attempt_quota_exceeded");
    }
    if message.contains("UNIQUE constraint")
        || message.contains("PRIMARY KEY")
        || message.contains("violates")
        || message.contains("forbidden")
        || message.contains("requires")
        || message.contains("fenced")
        || message.contains("must start")
        || message.contains("immutable")
        || message.contains("attempt_already_exists_cannot_replace")
        || message.contains("publication_winner_already_exists")
        || message.contains("V2 ")
    {
        (409, "state_constraint_conflict")
    } else {
        (500, "d1_mutation_failed")
    }
}

fn d1_mutation_error(error: &worker::Error) -> Response {
    let message = error.to_string();
    let (status, code) = classify_d1_mutation_error_message(&message);
    if status == 429 {
        return error_response(code, "Maximum staging attempts per task reached", 429)
            .expect("error response");
    }
    error_response(code, &message, status).expect("error response")
}

// ============================================================================
// Authoritative D1 Sink Scope Resolution (D4.6, V1, V2)
// ============================================================================

#[derive(Deserialize)]
struct SinkInventoryScopeRow {
    sink_id: String,
    account_id: String,
    endpoint_generation: String,
    status: String,
    tags_json: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct AuthoritativeSinkScope {
    scope: PinnedSinkRootScope,
    account_id: String,
    endpoint_generation: String,
    tags_json: String,
    policy_allows_lookup_verify: bool,
    pinned_verifier_pubkey_hex: Option<String>,
    tags: BTreeMap<String, String>,
}

struct SinkPublishPrecondition {
    sink_id: String,
    account_id: String,
    endpoint_generation: String,
    tags_json: String,
    required_lookup_policy: Option<(u64, String, u64)>,
}

fn parse_authoritative_sink_scope_from_tags(
    sink_id: &str,
    account_id: &str,
    endpoint_generation: &str,
    status: &str,
    tags_json: &str,
) -> std::result::Result<AuthoritativeSinkScope, (&'static str, &'static str, u16)> {
    if status != "active" {
        return Err((
            "sink_not_active",
            "Authoritative archive sink is not in active status",
            409,
        ));
    }
    let tags = serde_json::from_str::<BTreeMap<String, String>>(tags_json).map_err(|_| {
        (
            "invalid_sink_inventory_tags",
            "Archive sink inventory tags_json is malformed",
            500,
        )
    })?;
    let provider_kind = match tags.get("cf_provider_kind").map(String::as_str) {
        Some("google_drive") => SinkProviderKind::GoogleDrive,
        Some("aliyun_drive") => SinkProviderKind::AliyunDrive,
        _ => {
            return Err((
                "sink_scope_not_pinned",
                "Archive sink inventory lacks pinned cf_provider_kind (D4.6)",
                409,
            ));
        }
    };
    let drive_id = tags.get("cf_drive_id").map(String::as_str).ok_or((
        "sink_scope_not_pinned",
        "Archive sink inventory lacks pinned cf_drive_id (D4.6)",
        409,
    ))?;
    let root_folder_id = tags.get("cf_root_folder_id").map(String::as_str).ok_or((
        "sink_scope_not_pinned",
        "Archive sink inventory lacks pinned cf_root_folder_id (D4.6)",
        409,
    ))?;
    let object_prefix = tags.get("cf_object_prefix").map(String::as_str).ok_or((
        "sink_scope_not_pinned",
        "Archive sink inventory lacks pinned cf_object_prefix (D4.6)",
        409,
    ))?;
    let scope = PinnedSinkRootScope::new(
        sink_id,
        provider_kind,
        drive_id,
        root_folder_id,
        object_prefix,
    )
    .map_err(|msg| ("invalid_pinned_sink_scope", msg, 409))?;
    let policy_allows_lookup_verify = tags
        .get("cf_policy_allows_lookup_verify")
        .is_some_and(|v| v == "true");
    let pinned_verifier_pubkey_hex = match tags
        .get("cf_verifier_pubkey_hex")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(key) if decode_p256_verifying_key_hex(key).is_ok() => Some(key.to_owned()),
        Some(_) => {
            return Err((
                "invalid_sink_verifier_pubkey",
                "Archive sink inventory cf_verifier_pubkey_hex is malformed",
                409,
            ));
        }
        None => None,
    };
    Ok(AuthoritativeSinkScope {
        scope,
        account_id: account_id.to_owned(),
        endpoint_generation: endpoint_generation.to_owned(),
        tags_json: tags_json.to_owned(),
        policy_allows_lookup_verify,
        pinned_verifier_pubkey_hex,
        tags,
    })
}

async fn load_authoritative_sink_scope(
    database: &D1Database,
    sink_id: &str,
) -> Result<std::result::Result<AuthoritativeSinkScope, (&'static str, &'static str, u16)>> {
    let Some(row) = database
        .prepare(
            "SELECT sink_id, account_id, endpoint_generation, status, tags_json
               FROM v2_archive_sink_inventory
              WHERE sink_id = ?1",
        )
        .bind(&[value_string(sink_id)])?
        .first::<SinkInventoryScopeRow>(None)
        .await?
    else {
        return Ok(Err((
            "sink_not_registered",
            "Archive sink is not registered in authoritative v2_archive_sink_inventory",
            409,
        )));
    };
    Ok(parse_authoritative_sink_scope_from_tags(
        &row.sink_id,
        &row.account_id,
        &row.endpoint_generation,
        &row.status,
        &row.tags_json,
    ))
}

// ============================================================================
// Executor-signed V2 Staging Attempt & Bounded Presign Handlers (R1, R2)
// ============================================================================

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateExecutorStagingAttemptRequest {
    attempt_id: String,
    staging_pool_id: String,
    task_id: String,
    generation_seq: u64,
    winner_scope_id: String,
    logical_object_id: String,
    plan_binding_digest_hex: String,
    #[serde(default)]
    expected_dataset_id: Option<String>,
    #[serde(default)]
    dataset_policy_digest_hex: Option<String>,
    object_name: String,
    incarnation_id: String,
    #[serde(default)]
    requested_upload_window_ms: Option<u64>,
}

#[derive(Deserialize)]
struct ActiveLeasedTaskRow {
    #[expect(dead_code, reason = "selected for explicit schema alignment")]
    task_id: String,
    dataset: String,
    deadline_ms: u64,
    lease_expires_at_ms: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum PresignStagingOperation {
    SinglePut {
        content_length: u64,
        sha256_hex: String,
    },
    CreateMultipart,
    UploadPart {
        upload_id: String,
        part_number: u16,
        content_length: u64,
        sha256_hex: String,
    },
    UploadParts {
        upload_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        start_part: Option<u16>,
        parts: Vec<StagingUploadPart>,
    },
    CompleteMultipart {
        upload_id: String,
    },
}

const MIN_BATCH_PART_BYTES: u64 = 128 * 1024 * 1024;
const MAX_BATCH_PARTS: usize = 8;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StagingUploadPart {
    part_number: u16,
    content_length: u64,
    sha256_hex: String,
    content_md5: String,
}

fn valid_staging_part_batch(parts: &[StagingUploadPart]) -> bool {
    if parts.is_empty() || parts.len() > MAX_BATCH_PARTS {
        return false;
    }
    let max_bytes = carrack_backup_pack::MAX_CLOUDFLARE_SEAL_PACK_BYTES;
    parts.iter().enumerate().all(|(index, part)| {
        usize::from(part.part_number) == index + 1
            && (1..=max_bytes).contains(&part.content_length)
            && (index + 1 == parts.len() || part.content_length >= MIN_BATCH_PART_BYTES)
            && part.content_length <= parts[0].content_length
            && (index + 1 == parts.len() || part.content_length == parts[0].content_length)
            && valid_hex_sha256(&part.sha256_hex)
            && part.content_md5.len() == 24
    }) && parts.iter().map(|part| part.content_length).sum::<u64>() <= max_bytes
}

/// Request body for bounded executor staging presign (`R1`, `R2`, `G4`).
///
/// Notice `max_in_flight_request_ms` is intentionally NOT accepted from the
/// executor: [`SERVER_MAX_IN_FLIGHT_REQUEST_MS`] is always enforced server-side.
/// `operation` is nested (never `#[serde(flatten)]`) so `deny_unknown_fields`
/// works cleanly with serde's internally tagged enum deserialization.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PresignExecutorStagingRequest {
    staging_pool_id: String,
    object_name: String,
    #[serde(default)]
    requested_ttl_ms: Option<u64>,
    operation: PresignStagingOperation,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CompleteExecutorStagingUploadRequest {
    #[serde(default)]
    bytes_in: u64,
    #[serde(default)]
    bytes_out: u64,
    #[serde(default)]
    wall_ms: u64,
    #[serde(default)]
    part_count: u64,
    #[serde(default)]
    retry_count: u64,
    #[serde(default)]
    r2_class_a_ops: Option<u64>,
    #[serde(default)]
    pack_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AbandonExecutorStagingRequest {
    #[serde(default)]
    abandoned_bytes: u64,
    #[serde(default)]
    wall_ms: u64,
    #[serde(default)]
    part_count: u64,
    #[serde(default)]
    retry_count: u64,
    #[serde(default)]
    r2_class_a_ops: Option<u64>,
    #[serde(default)]
    pack_id: Option<String>,
}

#[derive(Clone, Deserialize, Serialize)]
struct WriteAttemptRow {
    attempt_id: String,
    attempt_kind: String,
    dataset_id: String,
    task_id: Option<String>,
    artifact_id: Option<String>,
    artifact_copy_id: Option<String>,
    generation_seq: u64,
    winner_scope_id: String,
    logical_object_id: String,
    repair_seq: u64,
    plan_binding_digest_hex: String,
    bucket: String,
    physical_key: String,
    incarnation_id: String,
    state: String,
    created_at_ms: u64,
    upload_deadline_ms: u64,
    publication_deadline_ms: u64,
    late_write_window_ends_at_ms: u64,
    uploaded_at_ms: Option<u64>,
    published_at_ms: Option<u64>,
    dead_at_ms: Option<u64>,
    dead_reason: Option<String>,
    #[serde(default)]
    grant_ledger_epoch: u64,
}

/// Dispatch authenticated executor-signed V2 staging attempt routes.
///
/// # Errors
///
/// Returns a Worker runtime error only on unrecoverable I/O or D1 binding failures.
#[expect(
    clippy::too_many_lines,
    reason = "dispatches independently authenticated shadow and legacy staging routes"
)]
pub async fn handle_executor_staging_route(
    request: &mut Request,
    env: &Env,
    database: &D1Database,
    route: ExecutorCfStagingRoute<'_>,
    now_ms: u64,
) -> Result<Response> {
    if request.method() != Method::Post {
        return error_response("method_not_allowed", "Method is not allowed for route", 405);
    }
    let executor_id = match route {
        ExecutorCfStagingRoute::CreateAttempt { executor_id }
        | ExecutorCfStagingRoute::PresignAttempt { executor_id, .. }
        | ExecutorCfStagingRoute::RegisterUploadSession { executor_id, .. }
        | ExecutorCfStagingRoute::CompleteUpload { executor_id, .. }
        | ExecutorCfStagingRoute::AbandonAttempt { executor_id, .. } => executor_id,
    };
    let ExecutorAuthResult::Authenticated(auth) =
        verify_executor_request(request, database, now_ms).await?
    else {
        return error_response(
            "executor_unauthorized",
            "Executor authentication failed",
            401,
        );
    };
    if auth.executor_id != executor_id {
        return error_response(
            "executor_identity_mismatch",
            "Signed executor does not match staging attempt route",
            403,
        );
    }
    if let Some(response) = shadow::handle(
        database,
        env,
        route.clone(),
        &auth.body,
        &auth.executor_id,
        auth.executor_generation,
        now_ms,
    )
    .await?
    {
        return Ok(response);
    }
    match route {
        ExecutorCfStagingRoute::CreateAttempt { .. } => {
            create_executor_staging_attempt(
                env,
                database,
                &auth.executor_id,
                auth.executor_generation,
                &auth.body,
                now_ms,
            )
            .await
        }
        ExecutorCfStagingRoute::PresignAttempt { attempt_id, .. } => {
            presign_executor_staging_attempt(
                env,
                database,
                &auth.executor_id,
                auth.executor_generation,
                attempt_id,
                &auth.body,
                now_ms,
            )
            .await
        }
        ExecutorCfStagingRoute::RegisterUploadSession { attempt_id, .. } => {
            register_upload_session(
                env,
                database,
                &auth.executor_id,
                auth.executor_generation,
                attempt_id,
                &auth.body,
                now_ms,
            )
            .await
        }
        ExecutorCfStagingRoute::CompleteUpload { attempt_id, .. } => {
            complete_executor_staging_upload(
                env,
                database,
                &auth.executor_id,
                auth.executor_generation,
                attempt_id,
                &auth.body,
                now_ms,
            )
            .await
        }
        ExecutorCfStagingRoute::AbandonAttempt { attempt_id, .. } => {
            abandon_executor_staging_attempt(
                env,
                database,
                &auth.executor_id,
                auth.executor_generation,
                attempt_id,
                &auth.body,
                now_ms,
            )
            .await
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "binds staging attempt to active leased task, enforces per-task quota, computes server deadlines, derives isolated key, and persists D1 row"
)]
async fn create_executor_staging_attempt(
    env: &Env,
    database: &D1Database,
    executor_id: &str,
    executor_generation: u64,
    raw_body: &str,
    now_ms: u64,
) -> Result<Response> {
    let Ok(payload) = serde_json::from_str::<CreateExecutorStagingAttemptRequest>(raw_body) else {
        return error_response("invalid_json", "Request body is not valid JSON", 400);
    };
    if !valid_attempt_id(&payload.attempt_id)
        || !valid_attempt_id(&payload.incarnation_id)
        || !valid_non_empty_text(&payload.task_id, 128)
        || !valid_non_empty_text(&payload.winner_scope_id, 128)
        || !valid_non_empty_text(&payload.logical_object_id, 128)
        || !valid_hex_sha256(&payload.plan_binding_digest_hex)
        || payload.expected_dataset_id.is_some() != payload.dataset_policy_digest_hex.is_some()
        || payload
            .dataset_policy_digest_hex
            .as_ref()
            .is_some_and(|digest| !valid_hex_sha256(digest))
        || payload.generation_seq == 0
    {
        return error_response(
            "invalid_attempt_request",
            "Staging attempt identifiers, task_id, generation, or plan digest are invalid",
            400,
        );
    }

    let Some(leased_task) = database
        .prepare(
            "SELECT task_id, dataset, deadline_ms, lease_expires_at_ms
               FROM tasks
              WHERE task_id = ?1
                AND selected_executor_id = ?2
                AND selected_executor_generation = ?3
                AND state IN ('leased', 'running')
                AND lease_expires_at_ms IS NOT NULL
                AND lease_expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
                AND deadline_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)",
        )
        .bind(&[
            value_string(&payload.task_id),
            value_string(executor_id),
            value_u64(executor_generation)?,
        ])?
        .first::<ActiveLeasedTaskRow>(None)
        .await?
    else {
        return error_response(
            "task_lease_required",
            "Staging attempt requires an active leased task owned by this executor generation",
            403,
        );
    };

    if payload
        .expected_dataset_id
        .as_ref()
        .is_some_and(|dataset| dataset != &leased_task.dataset)
    {
        return error_response(
            "task_dataset_mismatch",
            "Staging inventory dataset disagrees with the active leased task",
            409,
        );
    }
    let Ok(physical_root_slug) = canonical_physical_root_slug(&leased_task.dataset) else {
        return error_response(
            "invalid_task_dataset",
            "Leased task dataset cannot map to a valid physical_root_slug",
            409,
        );
    };
    let canary = leased_task.dataset == CANARY_ID;
    if canary {
        if payload.staging_pool_id != "apac-tokyo"
            || payload.winner_scope_id != "staging"
            || payload.expected_dataset_id.as_deref() != Some(CANARY_ID)
            || payload.dataset_policy_digest_hex.is_none()
            || !payload
                .requested_upload_window_ms
                .is_some_and(|ms| (900_000..=7_200_000).contains(&ms))
            || executor_id != "hawk"
        {
            return error_response(
                "invalid_canary_staging_scope",
                "Exact leased Phase 1 plan, policy and upload window required",
                409,
            );
        }
        let plan = phase1::object_plan(
            database,
            CANARY_ID,
            payload.generation_seq,
            &payload.logical_object_id,
        )
        .await?;
        if plan.is_none_or(|p| p.plan_binding_digest_hex != payload.plan_binding_digest_hex) {
            return error_response(
                "invalid_canary_staging_plan",
                "Staging attempt is not in the frozen plan",
                409,
            );
        }
    }
    let deadlines = match derive_server_staging_deadlines(
        now_ms,
        leased_task.lease_expires_at_ms,
        leased_task.deadline_ms,
        payload.requested_upload_window_ms,
    ) {
        Ok(d) => d,
        Err(msg) => return error_response("invalid_attempt_deadlines", msg, 409),
    };
    let Some(issuer) = V2StagingCredentialIssuer::from_env(env, &payload.staging_pool_id) else {
        return error_response(
            "staging_pool_unavailable",
            "Dedicated V2 staging pool credentials are not configured",
            503,
        );
    };
    if resolve_bound_r2_bucket(env, issuer.bucket()).is_none() {
        return error_response(
            "r2_bucket_binding_unavailable",
            "Staging pool R2 bucket is not bound on this Worker; refusing attempt creation that cannot be published or GC-swept",
            503,
        );
    }
    let Ok(physical_key) = v2_dataset_staging_attempt_key(
        issuer.pool_prefix(),
        &physical_root_slug,
        executor_id,
        executor_generation,
        &payload.attempt_id,
        &payload.object_name,
    ) else {
        return error_response(
            "invalid_staging_key",
            "Staging attempt object key components are invalid",
            400,
        );
    };

    // Atomic lease re-verification + per-task 32-attempt cap enforcement inside
    // one D1 write statement (backed also by Migration 0120 BEFORE INSERT trigger).
    // artifact_id is unconditionally NULL (never executor-supplied) so conservative
    // 0117 artifact/artifact_copy retention hold semantics always protect dead staging objects.
    let stmt = database
        .prepare(
            "INSERT INTO v2_write_attempts (
                 attempt_id, attempt_kind, dataset_id, task_id, artifact_id, artifact_copy_id,
                 generation_seq, winner_scope_id, logical_object_id, repair_seq,
                 plan_binding_digest_hex, bucket, physical_key, incarnation_id, state,
                 created_at_ms, upload_deadline_ms, publication_deadline_ms,
                 late_write_window_ends_at_ms, grant_ledger_epoch
             )
             SELECT ?1, 'client_staging_upload', ?2, ?3, NULL, NULL, ?4, ?5, ?6, 0,
                    ?7, ?8, ?9, ?10, 'live_uploading', ?11, ?12, ?13, ?14, 1
              WHERE EXISTS (
                        SELECT 1 FROM tasks t
                         WHERE t.task_id = ?3
                           AND t.dataset = ?2
                           AND t.selected_executor_id = ?15
                           AND t.selected_executor_generation = ?16
                           AND t.state IN ('leased', 'running')
                           AND t.lease_expires_at_ms IS NOT NULL
                           AND t.lease_expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
                           AND t.deadline_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
                    )
                AND (?18 IS NULL OR EXISTS (
                        SELECT 1 FROM dataset_active_policies a
                          JOIN policy_and_topology_revisions r
                            ON r.record_kind = 'effective_dataset_policy'
                           AND r.content_digest_hex = a.active_policy_content_digest_hex
                         WHERE a.dataset_id = ?2
                           AND a.active_policy_content_digest_hex = ?18
                           AND (json_extract(r.payload_json, '$.policy.packing.pack_format') = 'carrpkv2_member_codecs'
                             OR (?2='canary-v2-google-001' AND json_extract(r.payload_json, '$.policy.packing.pack_format') = 'carrpkv2_member_codecs_v4'))
                    ))
                AND (
                        SELECT COUNT(*)
                          FROM v2_write_attempts existing
                         WHERE existing.task_id = ?3
                           AND existing.attempt_kind = 'client_staging_upload'
                    ) < ?17",
        )
        .bind(&[
            value_string(&payload.attempt_id),
            value_string(&leased_task.dataset),
            value_string(&payload.task_id),
            value_u64(payload.generation_seq)?,
            value_string(&payload.winner_scope_id),
            value_string(&payload.logical_object_id),
            value_string(&payload.plan_binding_digest_hex),
            value_string(issuer.bucket()),
            value_string(&physical_key),
            value_string(&payload.incarnation_id),
            value_u64(deadlines.created_at_ms)?,
            value_u64(deadlines.upload_deadline_ms)?,
            value_u64(deadlines.publication_deadline_ms)?,
            value_u64(deadlines.late_write_window_ends_at_ms)?,
            value_string(executor_id),
            value_u64(executor_generation)?,
            value_u64(MAX_STAGING_ATTEMPTS_PER_TASK)?,
            value_opt_string(payload.dataset_policy_digest_hex.as_deref()),
        ])?;
    let charge = match budget::admit(
        database,
        env,
        &leased_task.dataset,
        Some(payload.generation_seq),
        &format!("stage-create:{}", payload.attempt_id),
        &Charge::coordination()?,
        now_ms,
    )
    .await?
    {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    let charge_count = usize::from(charge.is_some());
    let mut writes: Vec<_> = charge.into_iter().collect();
    writes.push(stmt);
    let changes = match d1_compat::batch_changes(database, writes)
        .await
        .map(|v| v[charge_count])
    {
        Ok(changes) => changes,
        Err(err) => return Ok(d1_mutation_error(&err)),
    };
    if changes == 0 {
        let existing_for_task = database
            .prepare(
                "SELECT COUNT(*) AS total
                   FROM v2_write_attempts
                  WHERE task_id = ?1
                    AND attempt_kind = 'client_staging_upload'",
            )
            .bind(&[value_string(&payload.task_id)])?
            .first::<CountRow>(None)
            .await?
            .map_or(0, |r| r.total);
        if existing_for_task >= MAX_STAGING_ATTEMPTS_PER_TASK {
            return error_response(
                "task_attempt_quota_exceeded",
                "Maximum staging attempts per task reached",
                429,
            );
        }
        if payload.dataset_policy_digest_hex.is_some() {
            return error_response(
                "staging_policy_or_lease_changed",
                "The frozen member-codec policy and task lease must remain active",
                409,
            );
        }
        return error_response(
            "task_lease_required",
            "Staging attempt requires an active leased task owned by this executor generation",
            403,
        );
    }

    if let Ok(log) = AttemptTransitionLog::new(
        &payload.attempt_id,
        payload.generation_seq,
        None,
        &payload.logical_object_id,
        PipelineStage::SealEncrypt,
        StageOutcome::Succeeded,
        None,
        now_ms,
    ) {
        let _ = observability::emit_cf_attempt_transition(env, &log);
    }

    json_response(
        &json!({
            "attempt_id": payload.attempt_id,
            "attempt_kind": "client_staging_upload",
            "dataset_id": leased_task.dataset,
            "physical_root_slug": physical_root_slug,
            "task_id": payload.task_id,
            "state": "live_uploading",
            "bucket": issuer.bucket(),
            "physical_key": physical_key,
            "incarnation_id": payload.incarnation_id,
            "upload_deadline_ms": deadlines.upload_deadline_ms,
            "lease_expires_at_ms": leased_task.lease_expires_at_ms,
            "publication_deadline_ms": deadlines.publication_deadline_ms,
            "late_write_window_ends_at_ms": deadlines.late_write_window_ends_at_ms,
        }),
        201,
    )
}

#[derive(Clone, Deserialize, Serialize)]
struct UploadSession {
    upload_id: String,
    part_size_bytes: u64,
    part_count: u16,
    expected_plaintext_bytes: u64,
    expected_plaintext_sha256_hex: String,
}

impl UploadSession {
    fn part_length(&self, part: u16) -> Option<u64> {
        if part == 0 || part > self.part_count {
            return None;
        }
        let before = u64::from(part - 1).checked_mul(self.part_size_bytes)?;
        Some(
            self.expected_plaintext_bytes
                .checked_sub(before)?
                .min(self.part_size_bytes),
        )
    }
}

async fn upload_session(db: &D1Database, attempt_id: &str) -> Result<Option<UploadSession>> {
    db.prepare("SELECT upload_id,part_size_bytes,part_count,expected_plaintext_bytes,expected_plaintext_sha256_hex
        FROM v2_staging_upload_sessions WHERE attempt_id=?1")
        .bind(&[value_string(attempt_id)])?.first(None).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterUploadSession {
    upload_id: String,
    part_size_bytes: u64,
    part_count: u16,
}

fn valid_part_geometry(size: u64, count: u16, whole: u64) -> bool {
    matches!(size / 1_048_576, 32 | 48 | 64 | 96 | 128 | 192 | 256)
        && size.is_multiple_of(1_048_576)
        && (1..=64).contains(&count)
        && whole > 0
        && whole.div_ceil(size) == u64::from(count)
}

async fn register_upload_session(
    env: &Env,
    db: &D1Database,
    executor_id: &str,
    executor_generation: u64,
    attempt_id: &str,
    body: &str,
    now: u64,
) -> Result<Response> {
    let Ok(input) = serde_json::from_str::<RegisterUploadSession>(body) else {
        return error_response("invalid_json", "Invalid upload session", 400);
    };
    let (row, _, _) =
        match load_owned_active_staging_attempt(db, attempt_id, executor_id, executor_generation)
            .await?
        {
            Ok(v) => v,
            Err(r) => return Ok(r),
        };
    let Some(plan) = phase1::object_plan(
        db,
        &row.dataset_id,
        row.generation_seq,
        &row.logical_object_id,
    )
    .await?
    else {
        return error_response("invalid_canary_session", "Exact frozen plan required", 409);
    };
    if !phase1::enabled(env, &row.dataset_id)
        || row.state != "live_uploading"
        || row.upload_deadline_ms <= now
        || input.upload_id.is_empty()
        || input.upload_id.len() > 1024
        || input.upload_id.bytes().any(|b| b <= 0x20 || b == 0x7f)
        || !valid_part_geometry(
            input.part_size_bytes,
            input.part_count,
            plan.plaintext_bytes,
        )
    {
        return error_response(
            "invalid_canary_session",
            "Upload session does not match live attempt and frozen geometry",
            409,
        );
    }
    if let Some(existing) = upload_session(db, attempt_id).await? {
        if existing.upload_id != input.upload_id
            || existing.part_size_bytes != input.part_size_bytes
            || existing.part_count != input.part_count
        {
            return error_response(
                "upload_session_conflict",
                "Attempt already has a different registered session",
                409,
            );
        }
    } else {
        let session=db.prepare("INSERT INTO v2_staging_upload_sessions(attempt_id,bucket,physical_key,incarnation_id,upload_id,
            part_size_bytes,part_count,expected_plaintext_bytes,expected_plaintext_sha256_hex,registered_at_ms)
            SELECT a.attempt_id,a.bucket,a.physical_key,a.incarnation_id,?2,?3,?4,?5,?6,?7
            FROM v2_write_attempts a JOIN tasks t ON t.task_id=a.task_id
            WHERE a.attempt_id=?1 AND a.state='live_uploading'
              AND a.upload_deadline_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
              AND t.selected_executor_id=?8 AND t.selected_executor_generation=?9
              AND t.state IN ('leased','running') AND t.lease_expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
              AND EXISTS (SELECT 1 FROM v2_spend_ledger WHERE operation_id='stage-multipart:'||a.attempt_id)
              AND NOT EXISTS (SELECT 1 FROM v2_spend_ledger WHERE operation_id='stage-single:'||a.attempt_id)")
            .bind(&[value_string(attempt_id),value_string(&input.upload_id),value_u64(input.part_size_bytes)?,
                value_u64(u64::from(input.part_count))?,value_u64(plan.plaintext_bytes)?,value_string(&plan.plaintext_sha256_hex),
                value_u64(now)?,value_string(executor_id),value_u64(executor_generation)?])?;
        let charge = budget::operation_statement(
            db,
            row.generation_seq,
            &format!("stage-register:{attempt_id}"),
            &Charge::coordination()?,
            now,
        )?;
        match d1_compat::batch_changes(db, vec![session, charge]).await {
            Ok(v) if v.first() == Some(&1) => {}
            _ => {
                return error_response(
                    "upload_session_conflict",
                    "No exact live multipart authorization",
                    409,
                );
            }
        }
    }
    json_response(
        &json!({"attempt_id":attempt_id,"upload_id":input.upload_id,"part_size_bytes":input.part_size_bytes,
        "part_count":input.part_count,"expected_plaintext_bytes":plan.plaintext_bytes}),
        200,
    )
}

fn wave_matches_session(
    session: &UploadSession,
    upload_id: &str,
    start: Option<u16>,
    parts: &[StagingUploadPart],
) -> bool {
    let Some(start) = start else {
        return false;
    };
    upload_id == session.upload_id
        && !parts.is_empty()
        && parts.len() <= 8
        && parts.iter().enumerate().all(|(i, part)| {
            u16::try_from(i).ok().and_then(|i| start.checked_add(i)) == Some(part.part_number)
                && session.part_length(part.part_number) == Some(part.content_length)
                && valid_hex_sha256(&part.sha256_hex)
                && part.content_md5.len() == 24
        })
}

// Keep legacy development fixtures usable, but never allow a non-canary
// production attempt to reach the presign issuer.
fn staging_presign_scope_allowed(dataset: &str, development: bool) -> bool {
    dataset == CANARY_ID || development
}

#[expect(
    clippy::too_many_lines,
    reason = "the signed request and live task/attempt identity and all multipart cases are checked together"
)]
async fn admit_staging_presign(
    env: &Env,
    db: &D1Database,
    row: &WriteAttemptRow,
    executor_id: &str,
    executor_generation: u64,
    payload: &PresignExecutorStagingRequest,
    now: u64,
) -> Result<Option<Response>> {
    if !staging_presign_scope_allowed(&row.dataset_id, phase1::development(env)) {
        return error_response(
            "v2_rollout_admission_closed",
            "Legacy production staging remains closed",
            409,
        )
        .map(Some);
    }
    if row.dataset_id != CANARY_ID {
        return Ok(None);
    }
    let Some(plan) = phase1::object_plan(
        db,
        &row.dataset_id,
        row.generation_seq,
        &row.logical_object_id,
    )
    .await?
    else {
        return error_response("invalid_canary_plan", "Missing frozen object plan", 409).map(Some);
    };
    let session = upload_session(db, &row.attempt_id).await?;
    let previous=db.prepare("SELECT operation_id FROM v2_spend_ledger WHERE operation_id IN ('stage-multipart:'||?1,'stage-single:'||?1)")
        .bind(&[value_string(&row.attempt_id)])?.first::<String>(Some("operation_id")).await?;
    let (valid, operation, parts) = match &payload.operation {
        PresignStagingOperation::SinglePut {
            content_length,
            sha256_hex,
        } => (
            previous.is_none()
                && session.is_none()
                && *content_length == plan.plaintext_bytes
                && sha256_hex == &plan.plaintext_sha256_hex,
            format!("stage-single:{}", row.attempt_id),
            1,
        ),
        PresignStagingOperation::CreateMultipart => (
            previous.is_none() && session.is_none(),
            format!("stage-multipart:{}", row.attempt_id),
            1,
        ),
        PresignStagingOperation::UploadPart {
            upload_id,
            part_number,
            content_length,
            sha256_hex,
        } => (
            session.as_ref().is_some_and(|s| {
                s.upload_id == *upload_id && s.part_length(*part_number) == Some(*content_length)
            }) && valid_hex_sha256(sha256_hex),
            phase1::random_operation_id("stage-part")?,
            1,
        ),
        PresignStagingOperation::UploadParts {
            upload_id,
            start_part,
            parts,
        } => (
            session
                .as_ref()
                .is_some_and(|s| wave_matches_session(s, upload_id, *start_part, parts)),
            phase1::random_operation_id("stage-wave")?,
            u64::try_from(parts.len()).unwrap_or(u64::MAX),
        ),
        PresignStagingOperation::CompleteMultipart { upload_id } => (
            session.as_ref().is_some_and(|s| s.upload_id == *upload_id),
            phase1::random_operation_id("stage-complete")?,
            1,
        ),
    };
    if !valid
        || row.state != "live_uploading"
        || row.upload_deadline_ms <= now
        || payload.staging_pool_id != "apac-tokyo"
        || row.bucket != phase1::Buckets::load(env)?.staging
    {
        return error_response(
            "invalid_canary_presign",
            "Presign must bind one live registered upload and exact frozen part geometry",
            409,
        )
        .map(Some);
    }
    let charge = Charge::operation(RolloutMeters {
        r2_class_a_ops: parts,
        ..Default::default()
    })?;
    let statement = match budget::admit(
        db,
        env,
        &row.dataset_id,
        Some(row.generation_seq),
        &operation,
        &charge,
        now,
    )
    .await?
    {
        Ok(Some(s)) => s,
        Ok(None) => {
            return Err(phase1::invalid(
                "Canary admission omitted its durable charge",
            ));
        }
        Err(r) => return Ok(Some(r)),
    };
    // Atomic ledger insertion also checks the task/attempt state via the
    // following guard trigger. We do not expose any URL from a stale lease.
    let guard=db.prepare("INSERT INTO v2_staging_presign_checks(operation_id,attempt_id,executor_id,executor_generation)
        VALUES(?1,?2,?3,?4)")
        .bind(&[value_string(&operation),value_string(&row.attempt_id),value_string(executor_id),value_u64(executor_generation)?])?;
    match d1_compat::batch_changes(db, vec![statement, guard]).await {
        Ok(_) => Ok(None),
        Err(e) => Ok(Some(d1_mutation_error(&e))),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "authenticates one staging attempt before dispatching bounded single or batched S3 presigns"
)]
async fn presign_executor_staging_attempt(
    env: &Env,
    database: &D1Database,
    executor_id: &str,
    executor_generation: u64,
    attempt_id: &str,
    raw_body: &str,
    now_ms: u64,
) -> Result<Response> {
    let Ok(payload) = serde_json::from_str::<PresignExecutorStagingRequest>(raw_body) else {
        return error_response("invalid_json", "Request body is not valid JSON", 400);
    };
    let Some(issuer) = V2StagingCredentialIssuer::from_env(env, &payload.staging_pool_id) else {
        return error_response(
            "staging_pool_unavailable",
            "Dedicated V2 staging pool credentials are not configured",
            503,
        );
    };
    let (row, _, lease_expires_at_ms) = match load_owned_active_staging_attempt(
        database,
        attempt_id,
        executor_id,
        executor_generation,
    )
    .await?
    {
        Ok(found) => found,
        Err(resp) => return Ok(resp),
    };
    let Ok(physical_root_slug) = canonical_physical_root_slug(&row.dataset_id) else {
        return error_response(
            "invalid_attempt_dataset",
            "Attempt dataset cannot map to a valid physical_root_slug",
            409,
        );
    };
    let bounds = match load_live_uploading_attempt_presign_bounds(
        database,
        attempt_id,
        SERVER_MAX_IN_FLIGHT_REQUEST_MS,
    )
    .await
    {
        Ok(bounds) => bounds,
        Err(msg) => return error_response("attempt_presign_rejected", msg, 409),
    };
    let requested_ttl_ms = payload.requested_ttl_ms.unwrap_or(DEFAULT_PRESIGN_TTL_MS);
    let requested_exp_ms = if row.dataset_id == CANARY_ID {
        now_ms
            .saturating_add(requested_ttl_ms.min(600_000))
            .min(lease_expires_at_ms)
    } else {
        now_ms.saturating_add(requested_ttl_ms)
    };
    if row.dataset_id == CANARY_ID
        && v2_dataset_staging_attempt_key(
            issuer.pool_prefix(),
            &physical_root_slug,
            executor_id,
            executor_generation,
            attempt_id,
            &payload.object_name,
        )
        .ok()
        .as_deref()
            != Some(row.physical_key.as_str())
    {
        return error_response(
            "canary_presign_key_mismatch",
            "Presign object name must equal exact attempt key",
            409,
        );
    }
    if let Some(response) = admit_staging_presign(
        env,
        database,
        &row,
        executor_id,
        executor_generation,
        &payload,
        now_ms,
    )
    .await?
    {
        return Ok(response);
    }
    let target = V2StagingTarget::AttemptObject {
        physical_root_slug: &physical_root_slug,
        executor_id,
        executor_generation,
        attempt_id,
        object_name: &payload.object_name,
    };

    let signed = match payload.operation {
        PresignStagingOperation::SinglePut {
            content_length,
            sha256_hex,
        } => {
            if !valid_hex_sha256(&sha256_hex) {
                return error_response(
                    "invalid_sha256_hex",
                    "Single-PUT presign requires a 64-char lowercase hex sha256_hex checksum",
                    400,
                );
            }
            issuer.presign_create_only_put_bounded(
                target,
                content_length,
                Some(sha256_hex.as_str()),
                now_ms,
                requested_exp_ms,
                &bounds,
            )
        }
        PresignStagingOperation::CreateMultipart => issuer.presign_create_multipart_upload_bounded(
            target,
            now_ms,
            requested_exp_ms,
            &bounds,
        ),
        PresignStagingOperation::UploadPart {
            upload_id,
            part_number,
            content_length,
            sha256_hex,
        } => {
            if !valid_hex_sha256(&sha256_hex) {
                return error_response(
                    "invalid_sha256_hex",
                    "UploadPart presign requires a 64-char lowercase hex sha256_hex checksum",
                    400,
                );
            }
            issuer.presign_upload_part_bounded(
                target,
                &upload_id,
                part_number,
                content_length,
                Some(sha256_hex.as_str()),
                None,
                now_ms,
                requested_exp_ms,
                &bounds,
            )
        }
        PresignStagingOperation::UploadParts {
            upload_id,
            start_part,
            parts,
        } => {
            if row.dataset_id != CANARY_ID
                && (start_part.is_some_and(|n| n != 1) || !valid_staging_part_batch(&parts))
            {
                return error_response(
                    "invalid_part_batch",
                    "Use 1–8 contiguous checksum-bound parts, equal-sized except the tail, within 1 GiB",
                    400,
                );
            }
            let mut presigned_parts = Vec::with_capacity(parts.len());
            for part in parts {
                // R2 `UploadPart` documents only `Content-MD5` as a
                // per-part integrity header. The part SHA-256 stays a
                // validated request binding (wave_matches_session), while the
                // whole object is SHA-256 verified at publication. Never sign
                // `x-amz-checksum-sha256` on an R2 part.
                let signed = issuer.presign_upload_part_bounded(
                    target,
                    &upload_id,
                    part.part_number,
                    part.content_length,
                    None,
                    Some(&part.content_md5),
                    now_ms,
                    requested_exp_ms
                        .min(now_ms.saturating_add(600_000))
                        .min(lease_expires_at_ms),
                    &bounds,
                );
                let presigned = match signed {
                    Ok(presigned) => presigned,
                    Err(msg) => return error_response("presign_rejected", msg, 409),
                };
                presigned_parts.push(json!({
                    "part_number": part.part_number,
                    "presigned": presigned,
                }));
            }
            return json_response(
                &json!({ "attempt_id": attempt_id, "presigned_parts": presigned_parts }),
                200,
            );
        }
        PresignStagingOperation::CompleteMultipart { upload_id } => issuer
            .presign_complete_multipart_upload_bounded(
                target,
                &upload_id,
                now_ms,
                requested_exp_ms,
                &bounds,
            ),
    };
    match signed {
        Ok(presigned) => json_response(
            &json!({
                "attempt_id": attempt_id,
                "presigned": presigned,
            }),
            200,
        ),
        Err(msg) => error_response("presign_rejected", msg, 409),
    }
}

fn executor_owns_staging_attempt(
    row: &WriteAttemptRow,
    executor_id: &str,
    executor_generation: u64,
) -> bool {
    if row.attempt_kind != "client_staging_upload" {
        return false;
    }
    let expected_segment = format!(
        "/ingest/{executor_id}/{executor_generation}/attempts/{}/",
        row.attempt_id
    );
    row.physical_key.contains(&expected_segment)
}

async fn active_executor_task_lease_expiry(
    database: &D1Database,
    task_id: &str,
    executor_id: &str,
    executor_generation: u64,
) -> Result<Option<u64>> {
    #[derive(Deserialize)]
    struct LeaseExpiry {
        lease_expires_at_ms: u64,
    }
    let lease = database
        .prepare(
            "SELECT lease_expires_at_ms
               FROM tasks
              WHERE task_id = ?1
                AND selected_executor_id = ?2
                AND selected_executor_generation = ?3
                AND state IN ('leased', 'running')
                AND lease_expires_at_ms IS NOT NULL
                AND lease_expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
                AND deadline_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)",
        )
        .bind(&[
            value_string(task_id),
            value_string(executor_id),
            value_u64(executor_generation)?,
        ])?
        .first::<LeaseExpiry>(None)
        .await?;
    Ok(lease.map(|row| row.lease_expires_at_ms))
}

async fn load_owned_active_staging_attempt(
    database: &D1Database,
    attempt_id: &str,
    executor_id: &str,
    executor_generation: u64,
) -> Result<std::result::Result<(WriteAttemptRow, String, u64), Response>> {
    let Some(row) = load_attempt_row(database, attempt_id).await? else {
        return Ok(Err(error_response(
            "attempt_not_found",
            "Write attempt does not exist",
            404,
        )?));
    };
    if !executor_owns_staging_attempt(&row, executor_id, executor_generation) {
        return Ok(Err(error_response(
            "attempt_ownership_mismatch",
            "Authenticated executor generation does not own this staging attempt",
            403,
        )?));
    }
    let Some(task_id) = row.task_id.clone() else {
        return Ok(Err(error_response(
            "task_lease_required",
            "Staging attempt is not bound to an active leased task",
            403,
        )?));
    };
    let Some(lease_expires_at_ms) =
        active_executor_task_lease_expiry(database, &task_id, executor_id, executor_generation)
            .await?
    else {
        return Ok(Err(error_response(
            "task_lease_required",
            "Task lease is no longer active for this executor generation",
            403,
        )?));
    };
    Ok(Ok((row, task_id, lease_expires_at_ms)))
}

async fn complete_executor_staging_upload(
    env: &Env,
    database: &D1Database,
    executor_id: &str,
    executor_generation: u64,
    attempt_id: &str,
    raw_body: &str,
    now_ms: u64,
) -> Result<Response> {
    let Ok(payload) = serde_json::from_str::<CompleteExecutorStagingUploadRequest>(raw_body) else {
        return error_response("invalid_json", "Request body is not valid JSON", 400);
    };
    let (row, task_id_owned, _) = match load_owned_active_staging_attempt(
        database,
        attempt_id,
        executor_id,
        executor_generation,
    )
    .await?
    {
        Ok(found) => found,
        Err(resp) => return Ok(resp),
    };
    let task_id = task_id_owned.as_str();
    let stmt = database
        .prepare(
            "UPDATE v2_write_attempts
                SET state = 'live_uploaded',
                    uploaded_at_ms = ?1
              WHERE attempt_id = ?2
                AND state = 'live_uploading'
                AND task_id = ?3
                AND EXISTS (
                    SELECT 1 FROM tasks t
                     WHERE t.task_id = ?3
                       AND t.selected_executor_id = ?4
                       AND t.selected_executor_generation = ?5
                       AND t.state IN ('leased', 'running')
                       AND t.lease_expires_at_ms IS NOT NULL
                       AND t.lease_expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
                       AND t.deadline_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
                )",
        )
        .bind(&[
            value_u64(now_ms)?,
            value_string(attempt_id),
            value_string(task_id),
            value_string(executor_id),
            value_u64(executor_generation)?,
        ])?;
    let changes = match d1_compat::run_changes(&stmt).await {
        Ok(changes) => changes,
        Err(err) => return Ok(d1_mutation_error(&err)),
    };
    if changes == 0 {
        if active_executor_task_lease_expiry(database, task_id, executor_id, executor_generation)
            .await?
            .is_none()
        {
            return error_response(
                "task_lease_required",
                "Task lease is no longer active for this executor generation",
                403,
            );
        }
        return error_response(
            "invalid_attempt_transition",
            "Staging attempt is not in live_uploading state",
            409,
        );
    }

    let pack_label = payload.pack_id.as_deref().unwrap_or(&row.logical_object_id);
    if let Ok(log) = AttemptTransitionLog::new(
        attempt_id,
        row.generation_seq,
        None,
        pack_label,
        PipelineStage::SealEncrypt,
        StageOutcome::Succeeded,
        None,
        now_ms,
    ) {
        let _ = observability::emit_cf_attempt_transition(env, &log);
    }
    let point = AnalyticsEngineStagePoint {
        stage: PipelineStage::SealEncrypt,
        sink: "r2_staging".to_owned(),
        outcome: StageOutcome::Succeeded,
        bytes_in: payload.bytes_in,
        bytes_out: payload.bytes_out,
        wall_ms: payload.wall_ms,
        part_count: payload.part_count,
        retry_count: payload.retry_count,
        http_429_count: 0,
        abandoned_bytes: 0,
    };
    let _ = observability::record_cf_staging_point(env, &point, payload.r2_class_a_ops);

    json_response(
        &json!({
            "attempt_id": attempt_id,
            "state": "live_uploaded",
            "uploaded_at_ms": now_ms,
        }),
        200,
    )
}

async fn abandon_executor_staging_attempt(
    env: &Env,
    database: &D1Database,
    executor_id: &str,
    executor_generation: u64,
    attempt_id: &str,
    raw_body: &str,
    now_ms: u64,
) -> Result<Response> {
    let Ok(payload) = serde_json::from_str::<AbandonExecutorStagingRequest>(raw_body) else {
        return error_response("invalid_json", "Request body is not valid JSON", 400);
    };
    let (row, task_id_owned, _) = match load_owned_active_staging_attempt(
        database,
        attempt_id,
        executor_id,
        executor_generation,
    )
    .await?
    {
        Ok(found) => found,
        Err(resp) => return Ok(resp),
    };
    let task_id = task_id_owned.as_str();
    let stmt = database
        .prepare(
            "UPDATE v2_write_attempts
                SET state = 'dead',
                    dead_at_ms = ?1,
                    dead_reason = 'abandoned_on_ambiguity'
              WHERE attempt_id = ?2
                AND state IN ('live_uploading', 'live_uploaded')
                AND task_id = ?3
                AND EXISTS (
                    SELECT 1 FROM tasks t
                     WHERE t.task_id = ?3
                       AND t.selected_executor_id = ?4
                       AND t.selected_executor_generation = ?5
                       AND t.state IN ('leased', 'running')
                       AND t.lease_expires_at_ms IS NOT NULL
                       AND t.lease_expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
                       AND t.deadline_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
                )",
        )
        .bind(&[
            value_u64(now_ms)?,
            value_string(attempt_id),
            value_string(task_id),
            value_string(executor_id),
            value_u64(executor_generation)?,
        ])?;
    let changes = match d1_compat::run_changes(&stmt).await {
        Ok(changes) => changes,
        Err(err) => return Ok(d1_mutation_error(&err)),
    };
    if changes == 0 {
        if active_executor_task_lease_expiry(database, task_id, executor_id, executor_generation)
            .await?
            .is_none()
        {
            return error_response(
                "task_lease_required",
                "Task lease is no longer active for this executor generation",
                403,
            );
        }
        return error_response(
            "invalid_attempt_transition",
            "Staging attempt is already terminal",
            409,
        );
    }

    let pack_label = payload.pack_id.as_deref().unwrap_or(&row.logical_object_id);
    if let Ok(log) = AttemptTransitionLog::new(
        attempt_id,
        row.generation_seq,
        None,
        pack_label,
        PipelineStage::SealEncrypt,
        StageOutcome::Abandoned,
        Some("abandoned_on_ambiguity"),
        now_ms,
    ) {
        let _ = observability::emit_cf_attempt_transition(env, &log);
    }
    let point = AnalyticsEngineStagePoint {
        stage: PipelineStage::SealEncrypt,
        sink: "r2_staging".to_owned(),
        outcome: StageOutcome::Abandoned,
        bytes_in: payload.abandoned_bytes,
        bytes_out: 0,
        wall_ms: payload.wall_ms,
        part_count: payload.part_count,
        retry_count: payload.retry_count,
        http_429_count: 0,
        abandoned_bytes: payload.abandoned_bytes,
    };
    let _ = observability::record_cf_staging_point(env, &point, payload.r2_class_a_ops);

    json_response(
        &json!({
            "attempt_id": attempt_id,
            "state": "dead",
            "dead_reason": "abandoned_on_ambiguity",
            "dead_at_ms": now_ms,
        }),
        200,
    )
}

// ============================================================================
// Operator-Only Attempt, Publication, Pin, and GC Authority Handlers
// ============================================================================

/// Create an operator-controlled `crypto_seal_encrypt`, `sink_copy_verify`, or
/// `backup_repair_copy` attempt. Sink root scopes are ALWAYS resolved from
/// authoritative D1 `v2_archive_sink_inventory` (never caller-supplied).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateOperatorAttemptRequest {
    attempt_id: String,
    attempt_kind: WriteAttemptKind,
    dataset_id: String,
    #[serde(default)]
    physical_root_slug: Option<String>,
    #[serde(default)]
    pool_prefix: Option<String>,
    #[serde(default)]
    physical_upload_id: Option<String>,
    #[serde(default)]
    task_id: Option<String>,
    #[serde(default)]
    artifact_id: Option<String>,
    #[serde(default)]
    artifact_copy_id: Option<String>,
    generation_seq: u64,
    winner_scope_id: String,
    logical_object_id: String,
    #[serde(default)]
    repair_seq: u64,
    plan_binding_digest_hex: String,
    bucket: String,
    #[serde(default)]
    physical_key: Option<String>,
    incarnation_id: String,
    upload_deadline_ms: u64,
    publication_deadline_ms: u64,
    late_write_window_ends_at_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MarkUploadedRequest {
    #[serde(default)]
    sink: Option<String>,
    #[serde(default)]
    bytes_in: u64,
    #[serde(default)]
    bytes_out: u64,
    #[serde(default)]
    wall_ms: u64,
    #[serde(default)]
    part_count: u64,
    #[serde(default)]
    retry_count: u64,
    #[serde(default)]
    http_429_count: u64,
}

/// Authoritative publication request (`D4.2`, `V1`–`V6`).
///
/// Raw `remote_*` override fields are forbidden; sink attempts MUST supply a
/// cryptographically signed Byte-Mover `sink_verification` receipt, and R2
/// attempts are verified server-side via Worker R2 `HEAD` (with full streaming
/// SHA-256 fallback whenever whole-object R2 `checksum().sha256` is absent).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublishAttemptRequest {
    cipher_sha256_hex: String,
    encoded_bytes: u64,
    #[serde(default)]
    sink_verification: Option<SignedSinkVerificationReceipt>,
    #[serde(default)]
    crypto_seal_receipt: Option<SignedCryptoSealReceipt>,
    #[serde(default)]
    wall_ms: u64,
}

/// Bounded maximum retry/429 counters accepted on a single abandoned attempt report (R4-M6).
const MAX_MARK_DEAD_TELEMETRY_COUNTER: u32 = 1_024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MarkDeadRequest {
    dead_reason: String,
    #[serde(default)]
    abandoned_bytes: u64,
    #[serde(default)]
    retry_count: u32,
    #[serde(default)]
    http_429_count: u32,
    #[serde(default)]
    sink: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateAttemptPinRequest {
    pin_id: String,
    pin_kind: String,
    holder_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateGcAuthorityRequest {
    gc_enabled: bool,
    authority_epoch: u64,
    #[serde(default)]
    reconciled_head_anchor_digest_hex: Option<String>,
    #[serde(default)]
    reconciled_at_ms: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorizeGcSweepRequest {
    decision_id: String,
    attempt_id: String,
    rescan_until_ms: u64,
}

/// Request body for `:confirm-absent` (`G2`, `G3`, `G4`, `H2`).
///
/// Out-of-D1 fence parameters (`gc_enabled`, `authority_epoch`, `authority_nonce`)
/// are loaded strictly server-side from Worker `Env` and NEVER accepted from the
/// HTTP request body (`deny_unknown_fields` rejects any attempt to inject them).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfirmGcSweepAbsentRequest {
    #[serde(default)]
    delete_if_present: bool,
    #[serde(default)]
    wall_ms: u64,
}

#[derive(Deserialize, Serialize)]
struct GcAuthorityRow {
    gc_enabled: u64,
    authority_epoch: u64,
    reconciled_head_anchor_digest_hex: Option<String>,
    reconciled_at_ms: Option<u64>,
    updated_at_ms: u64,
}

#[derive(Deserialize)]
struct HoldEpochRow {
    hold_epoch: u64,
}

#[derive(Deserialize)]
struct CountRow {
    total: u64,
}

#[derive(Deserialize, Serialize)]
struct WinnerRow {
    winning_attempt_id: String,
    bucket: String,
    physical_key: String,
    incarnation_id: String,
    remote_drive_id: Option<String>,
    remote_file_id: Option<String>,
    remote_revision_id: Option<String>,
    remote_content_hash: Option<String>,
    cipher_sha256_hex: String,
    encoded_bytes: u64,
    published_at_ms: u64,
}

#[derive(Deserialize, Serialize)]
struct PinRow {
    pin_id: String,
    pin_kind: String,
    holder_id: String,
    created_at_ms: u64,
    released_at_ms: Option<u64>,
}

#[derive(Deserialize, Serialize)]
struct SweepDecisionRow {
    decision_id: String,
    attempt_id: String,
    authority_epoch: u64,
    hold_epoch: u64,
    bucket: String,
    physical_key: String,
    incarnation_id: String,
    state: String,
    authorized_at_ms: u64,
    rescan_until_ms: u64,
    last_rescan_at_ms: Option<u64>,
    confirmed_at_ms: Option<u64>,
    external_authority_nonce: Option<String>,
}

#[derive(Deserialize)]
struct LiveClockRow {
    now_ms: u64,
}

async fn load_attempt_row(
    database: &D1Database,
    attempt_id: &str,
) -> Result<Option<WriteAttemptRow>> {
    database
        .prepare(
            "SELECT attempt_id, attempt_kind, dataset_id, task_id, artifact_id, artifact_copy_id,
                    generation_seq, winner_scope_id, logical_object_id, repair_seq,
                    plan_binding_digest_hex, bucket, physical_key, incarnation_id, state,
                    created_at_ms, upload_deadline_ms, publication_deadline_ms,
                    late_write_window_ends_at_ms, uploaded_at_ms, published_at_ms,
                    dead_at_ms, dead_reason, grant_ledger_epoch
               FROM v2_write_attempts
              WHERE attempt_id = ?1",
        )
        .bind(&[value_string(attempt_id)])?
        .first::<WriteAttemptRow>(None)
        .await
}

/// Dispatch operator-only attempt, publication, pin, and GC control routes.
///
/// # Errors
///
/// Returns a Worker runtime error only on unrecoverable I/O or D1 binding failures.
pub async fn handle_operator_attempts_and_gc_route(
    request: &mut Request,
    env: &Env,
    database: &D1Database,
    route: CfDataPlaneOperatorRoute<'_>,
    now_ms: u64,
) -> Result<Response> {
    match (request.method(), route) {
        (Method::Post, CfDataPlaneOperatorRoute::AttemptsCollection) => {
            create_operator_attempt(request, env, database, now_ms).await
        }
        (Method::Get, CfDataPlaneOperatorRoute::AttemptResource { attempt_id }) => {
            get_attempt(database, attempt_id).await
        }
        (Method::Post, CfDataPlaneOperatorRoute::MarkAttemptUploaded { attempt_id }) => {
            mark_attempt_uploaded(request, env, database, attempt_id, now_ms).await
        }
        (Method::Post, CfDataPlaneOperatorRoute::PublishAttempt { attempt_id }) => {
            publish_attempt(request, env, database, attempt_id, now_ms).await
        }
        (Method::Post, CfDataPlaneOperatorRoute::MarkAttemptDead { attempt_id }) => {
            mark_attempt_dead(request, env, database, attempt_id, now_ms).await
        }
        (Method::Post, CfDataPlaneOperatorRoute::CreateAttemptPin { attempt_id }) => {
            create_attempt_pin(request, database, attempt_id, now_ms).await
        }
        (Method::Post, CfDataPlaneOperatorRoute::ReleaseAttemptPin { pin_id }) => {
            release_attempt_pin(database, pin_id, now_ms).await
        }
        (Method::Get, CfDataPlaneOperatorRoute::GcAuthority) => get_gc_authority(database).await,
        (Method::Post, CfDataPlaneOperatorRoute::UpdateGcAuthority) => {
            update_gc_authority(request, database, now_ms).await
        }
        (Method::Post, CfDataPlaneOperatorRoute::AuthorizeGcSweep) => {
            authorize_gc_sweep(request, env, database, now_ms).await
        }
        (Method::Post, CfDataPlaneOperatorRoute::ConfirmGcSweepAbsent { decision_id }) => {
            confirm_gc_sweep_absent(request, env, database, decision_id, now_ms).await
        }
        (Method::Post, CfDataPlaneOperatorRoute::SupersedeGcSweep { decision_id }) => {
            supersede_gc_sweep(database, decision_id).await
        }
        _ => error_response("method_not_allowed", "Method is not allowed for route", 405),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "validates kind-specific key layout and authoritative D1 sink scope, inserts D1 attempt row, and emits structured transition log"
)]
async fn create_operator_attempt(
    request: &mut Request,
    env: &Env,
    database: &D1Database,
    now_ms: u64,
) -> Result<Response> {
    let payload: CreateOperatorAttemptRequest = match read_json_body(request).await {
        Ok(p) => p,
        Err(resp) => return Ok(resp),
    };
    if !valid_attempt_id(&payload.attempt_id)
        || !valid_attempt_id(&payload.incarnation_id)
        || !valid_non_empty_text(&payload.dataset_id, 128)
        || !valid_non_empty_text(&payload.winner_scope_id, 128)
        || !valid_non_empty_text(&payload.logical_object_id, 128)
        || !valid_non_empty_text(&payload.bucket, 128)
        || !valid_hex_sha256(&payload.plan_binding_digest_hex)
        || payload.generation_seq == 0
    {
        return error_response(
            "invalid_attempt_request",
            "Attempt identifiers, bucket, generation, or plan digest are invalid",
            400,
        );
    }
    if payload.attempt_kind == WriteAttemptKind::ClientStagingUpload {
        return error_response(
            "staging_attempt_requires_executor_auth",
            "client_staging_upload attempts must be created via the executor-signed staging route",
            400,
        );
    }
    let canary = payload.dataset_id == CANARY_ID;
    if canary {
        let plan = phase1::object_plan(
            database,
            CANARY_ID,
            payload.generation_seq,
            &payload.logical_object_id,
        )
        .await?;
        if plan.is_none_or(|p| p.plan_binding_digest_hex != payload.plan_binding_digest_hex)
            || payload.task_id.is_some()
            || payload.artifact_id.is_some()
            || payload.artifact_copy_id.is_some()
            || payload.repair_seq != 0
            || !match payload.attempt_kind {
                WriteAttemptKind::CryptoSealEncrypt => {
                    payload.bucket == phase1::Buckets::load(env)?.ciphertext
                        && payload.winner_scope_id == "ciphertext"
                        && payload.physical_root_slug.as_deref() == Some(CANARY_ID)
                        && payload.physical_key.is_none()
                }
                WriteAttemptKind::SinkCopyVerify => {
                    payload.bucket == phase1::SINK_ID
                        && payload.winner_scope_id == phase1::SINK_ID
                        && payload.physical_key.as_deref().is_some_and(|s| {
                            s.starts_with(phase1::OBJECT_PREFIX)
                                && s.contains(&payload.attempt_id)
                                && !s.contains('/')
                        })
                }
                _ => false,
            }
        {
            return error_response(
                "invalid_canary_attempt",
                "Exact plan ordinal and Phase 1 attempt scope required",
                409,
            );
        }
    }
    let deadlines = match if canary {
        AttemptDeadlines::compute(
            now_ms,
            1_800_000,
            SERVER_PUBLICATION_GRACE_MS,
            SERVER_LATE_WRITE_TAIL_MS,
        )
    } else {
        validate_explicit_deadlines(
            now_ms,
            payload.upload_deadline_ms,
            payload.publication_deadline_ms,
            payload.late_write_window_ends_at_ms,
        )
    } {
        Ok(d) => d,
        Err(msg) => return error_response("invalid_attempt_deadlines", msg, 400),
    };

    let physical_key = match payload.attempt_kind {
        WriteAttemptKind::CryptoSealEncrypt => {
            let (configured_bucket, configured_pool_prefix) =
                match resolve_configured_ciphertext_bucket_and_prefix(env) {
                    Ok(cfg) => cfg,
                    Err((code, msg, status)) => return error_response(code, msg, status),
                };
            if payload.bucket != configured_bucket {
                return error_response(
                    "invalid_ciphertext_bucket",
                    "crypto_seal_encrypt bucket must match configured CARRACK_V2_CIPHERTEXT_R2_BUCKET_NAME",
                    409,
                );
            }
            if let Some(requested_prefix) = payload.pool_prefix.as_deref()
                && configured_pool_prefix.as_deref() != Some(requested_prefix)
            {
                return error_response(
                    "invalid_ciphertext_pool_prefix",
                    "crypto_seal_encrypt pool_prefix disagrees with configured CARRACK_V2_CIPHERTEXT_R2_POOL_PREFIX",
                    409,
                );
            }
            let Some(slug) = payload.physical_root_slug.as_deref() else {
                return error_response(
                    "missing_physical_root_slug",
                    "crypto_seal_encrypt requires physical_root_slug",
                    400,
                );
            };
            let Some(upload_id) = payload.physical_upload_id.as_deref() else {
                return error_response(
                    "missing_physical_upload_id",
                    "crypto_seal_encrypt requires physical_upload_id",
                    400,
                );
            };
            match v2_dataset_ciphertext_attempt_key(
                configured_pool_prefix.as_deref(),
                slug,
                &payload.attempt_id,
                upload_id,
            ) {
                Ok(key) => key,
                Err(_) => {
                    return error_response(
                        "invalid_ciphertext_key",
                        "Ciphertext attempt key components are invalid",
                        400,
                    );
                }
            }
        }
        WriteAttemptKind::SinkCopyVerify | WriteAttemptKind::BackupRepairCopy => {
            let Some(key) = payload.physical_key.as_deref() else {
                return error_response(
                    "missing_physical_key",
                    "Sink copy attempt requires physical_key",
                    400,
                );
            };
            if !valid_non_empty_text(key, 512) {
                return error_response("invalid_physical_key", "physical_key is invalid", 400);
            }
            if payload.bucket != payload.winner_scope_id {
                return error_response(
                    "sink_bucket_scope_mismatch",
                    "Sink copy attempt bucket must bind the exact authoritative sink_id in winner_scope_id",
                    400,
                );
            }
            let auth_scope =
                match load_authoritative_sink_scope(database, &payload.winner_scope_id).await? {
                    Ok(scope) => scope,
                    Err((code, msg, status)) => return error_response(code, msg, status),
                };
            if !auth_scope.scope.is_within_scope(
                &auth_scope.scope.drive_id,
                &auth_scope.scope.root_folder_id,
                key,
            ) {
                return error_response(
                    "sink_scope_prefix_violation",
                    "Sink object name escapes authoritative D1-pinned dedicated root prefix (D4.6)",
                    409,
                );
            }
            key.to_owned()
        }
        WriteAttemptKind::ClientStagingUpload => unreachable!(),
    };

    let stmt = database
        .prepare(
            "INSERT INTO v2_write_attempts (
                 attempt_id, attempt_kind, dataset_id, task_id, artifact_id, artifact_copy_id,
                 generation_seq, winner_scope_id, logical_object_id, repair_seq,
                 plan_binding_digest_hex, bucket, physical_key, incarnation_id, state,
                 created_at_ms, upload_deadline_ms, publication_deadline_ms,
                 late_write_window_ends_at_ms, grant_ledger_epoch
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14,
                       'live_uploading', ?15, ?16, ?17, ?18, 1)",
        )
        .bind(&[
            value_string(&payload.attempt_id),
            value_string(payload.attempt_kind.as_str()),
            value_string(&payload.dataset_id),
            value_opt_string(payload.task_id.as_deref()),
            value_opt_string(payload.artifact_id.as_deref()),
            value_opt_string(payload.artifact_copy_id.as_deref()),
            value_u64(payload.generation_seq)?,
            value_string(&payload.winner_scope_id),
            value_string(&payload.logical_object_id),
            value_u64(payload.repair_seq)?,
            value_string(&payload.plan_binding_digest_hex),
            value_string(&payload.bucket),
            value_string(&physical_key),
            value_string(&payload.incarnation_id),
            value_u64(deadlines.created_at_ms)?,
            value_u64(deadlines.upload_deadline_ms)?,
            value_u64(deadlines.publication_deadline_ms)?,
            value_u64(deadlines.late_write_window_ends_at_ms)?,
        ])?;
    let charge = match budget::admit(
        database,
        env,
        &payload.dataset_id,
        Some(payload.generation_seq),
        &format!("attempt-create:{}", payload.attempt_id),
        &Charge::coordination()?,
        now_ms,
    )
    .await?
    {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    let mut writes: Vec<_> = charge.into_iter().collect();
    writes.push(stmt);
    if let Err(err) = d1_compat::batch_changes(database, writes).await {
        return Ok(d1_mutation_error(&err));
    }

    let stage = match payload.attempt_kind {
        WriteAttemptKind::CryptoSealEncrypt | WriteAttemptKind::ClientStagingUpload => {
            PipelineStage::SealEncrypt
        }
        WriteAttemptKind::SinkCopyVerify | WriteAttemptKind::BackupRepairCopy => {
            PipelineStage::SinkCopy
        }
    };
    if let Ok(log) = AttemptTransitionLog::new(
        &payload.attempt_id,
        payload.generation_seq,
        None,
        &payload.logical_object_id,
        stage,
        StageOutcome::Succeeded,
        None,
        now_ms,
    ) {
        let _ = observability::emit_cf_attempt_transition(env, &log);
    }

    json_response(
        &json!({
            "attempt_id": payload.attempt_id,
            "attempt_kind": payload.attempt_kind.as_str(),
            "state": "live_uploading",
            "bucket": payload.bucket,
            "physical_key": physical_key,
            "incarnation_id": payload.incarnation_id,
            "upload_deadline_ms": deadlines.upload_deadline_ms,
            "publication_deadline_ms": deadlines.publication_deadline_ms,
            "late_write_window_ends_at_ms": deadlines.late_write_window_ends_at_ms,
        }),
        201,
    )
}

async fn get_attempt(database: &D1Database, attempt_id: &str) -> Result<Response> {
    let Some(attempt) = load_attempt_row(database, attempt_id).await? else {
        return error_response("attempt_not_found", "Write attempt does not exist", 404);
    };
    let winner = database
        .prepare(
            "SELECT winning_attempt_id, bucket, physical_key, incarnation_id,
                    remote_drive_id, remote_file_id, remote_revision_id, remote_content_hash,
                    cipher_sha256_hex, encoded_bytes, published_at_ms
               FROM v2_publication_winners
              WHERE winning_attempt_id = ?1",
        )
        .bind(&[value_string(attempt_id)])?
        .first::<WinnerRow>(None)
        .await?;
    let pins = database
        .prepare(
            "SELECT pin_id, pin_kind, holder_id, created_at_ms, released_at_ms
               FROM v2_attempt_pins
              WHERE attempt_id = ?1
              ORDER BY created_at_ms ASC",
        )
        .bind(&[value_string(attempt_id)])?
        .all()
        .await?
        .results::<PinRow>()?;
    let sweeps = database
        .prepare(
            "SELECT decision_id, attempt_id, authority_epoch, hold_epoch, bucket, physical_key,
                    incarnation_id, state, authorized_at_ms, rescan_until_ms,
                    last_rescan_at_ms, confirmed_at_ms, external_authority_nonce
               FROM v2_gc_sweep_decisions
              WHERE attempt_id = ?1
              ORDER BY authorized_at_ms ASC",
        )
        .bind(&[value_string(attempt_id)])?
        .all()
        .await?
        .results::<SweepDecisionRow>()?;

    json_response(
        &json!({
            "attempt": attempt,
            "winner": winner,
            "pins": pins,
            "gc_sweeps": sweeps,
        }),
        200,
    )
}

async fn mark_attempt_uploaded(
    request: &mut Request,
    env: &Env,
    database: &D1Database,
    attempt_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let payload: MarkUploadedRequest = match read_json_body(request).await {
        Ok(p) => p,
        Err(resp) => return Ok(resp),
    };
    let Some(row) = load_attempt_row(database, attempt_id).await? else {
        return error_response("attempt_not_found", "Write attempt does not exist", 404);
    };
    let stmt = database
        .prepare(
            "UPDATE v2_write_attempts
                SET state = 'live_uploaded',
                    uploaded_at_ms = ?1
              WHERE attempt_id = ?2
                AND state = 'live_uploading'",
        )
        .bind(&[value_u64(now_ms)?, value_string(attempt_id)])?;
    let changes = match d1_compat::run_changes(&stmt).await {
        Ok(changes) => changes,
        Err(err) => return Ok(d1_mutation_error(&err)),
    };
    if changes == 0 {
        return error_response(
            "invalid_attempt_transition",
            "Attempt is not in live_uploading state",
            409,
        );
    }

    let stage = match row.attempt_kind.as_str() {
        "sink_copy_verify" | "backup_repair_copy" => PipelineStage::SinkCopy,
        _ => PipelineStage::SealEncrypt,
    };
    let point = AnalyticsEngineStagePoint {
        stage,
        sink: payload.sink.unwrap_or_else(|| "r2_ciphertext".to_owned()),
        outcome: StageOutcome::Succeeded,
        bytes_in: payload.bytes_in,
        bytes_out: payload.bytes_out,
        wall_ms: payload.wall_ms,
        part_count: payload.part_count,
        retry_count: payload.retry_count,
        http_429_count: payload.http_429_count,
        abandoned_bytes: 0,
    };
    let _ = observability::record_cf_stage_point(env, &point);

    json_response(
        &json!({
            "attempt_id": attempt_id,
            "state": "live_uploaded",
            "uploaded_at_ms": now_ms,
        }),
        200,
    )
}

#[derive(Debug, PartialEq, Eq)]
struct VerifiedRemoteIdentity {
    drive_id: Option<String>,
    file_id: Option<String>,
    revision_id: Option<String>,
    content_hash: Option<String>,
}

/// Authoritative Control-issued attempt grant record loaded from `v2_attempt_grants`
/// (`R7-H5`, `R8-H2`, `R8-H3`).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
struct IssuedAttemptGrantRow {
    grant_schema_version: u64,
    attempt_grant_digest_hex: String,
    credential_grant_id: Option<String>,
    credential_grant_revision: Option<u64>,
    issued_at_ms: u64,
    grant_expires_at_ms: u64,
}

/// Verifies `SignedCryptoSealReceipt` against the Control-recorded `crypto_seal_encrypt`
/// attempt grant (`R8-H3`), enforcing strict completion-before-expiry (`sealed_at_ms <
/// grant_expires_at_ms`) even for downgraded v1 Crypto Workers and exact signed
/// `attempt_grant_digest_hex` binding on upgraded receipts.
fn verify_crypto_seal_receipt_against_issued_grant(
    row: &WriteAttemptRow,
    issued_grant: &IssuedAttemptGrantRow,
    receipt: &SignedCryptoSealReceipt,
    now_ms: u64,
) -> std::result::Result<(), (&'static str, &'static str, u16)> {
    if row.grant_ledger_epoch < 1 {
        return Err((
            "pre_migration_attempt_requires_fresh_id",
            "Pre-migration or stale-issuer attempt is fenced across cutover; allocate a fresh attempt_id",
            409,
        ));
    }
    // R9-H2: ALWAYS require exact `attempt_grant_digest_hex` binding on every post-cutover
    // (`grant_ledger_epoch >= 1`) Crypto attempt — for BOTH v1 and v2 grants — so an unrecorded
    // v1 grant signed by an overlapping legacy Control version can never inherit a recorded
    // grant's longer lifetime via a digestless receipt!
    if receipt.attempt_grant_digest_hex.as_deref()
        != Some(issued_grant.attempt_grant_digest_hex.as_str())
    {
        return Err((
            "crypto_receipt_attempt_grant_digest_mismatch",
            "Signed crypto seal receipt missing or mismatched attempt_grant_digest_hex for recorded Control attempt grant",
            409,
        ));
    }
    if receipt.sealed_at_ms >= issued_grant.grant_expires_at_ms {
        return Err((
            "crypto_receipt_grant_expired",
            "Signed crypto seal receipt sealed_at_ms met or exceeded Control-issued attempt grant expiry",
            409,
        ));
    }
    if receipt.sealed_at_ms < row.created_at_ms
        || receipt.sealed_at_ms
            < issued_grant
                .issued_at_ms
                .saturating_sub(SINK_RECEIPT_CLOCK_SKEW_MS)
        || receipt.sealed_at_ms > row.publication_deadline_ms
        || receipt.sealed_at_ms > now_ms.saturating_add(SINK_RECEIPT_CLOCK_SKEW_MS)
    {
        return Err((
            "crypto_receipt_timestamp_out_of_bounds",
            "Signed crypto seal receipt sealed_at_ms is outside attempt or issued grant lifetime",
            409,
        ));
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "verifies P-256 Byte-Mover signature, issued attempt grant digest & deadline, attempt bindings, D4.6 scope, and Google Drive V2 / Aliyun V1 contracts in one fail-closed path"
)]
fn verify_signed_sink_receipt_against_authoritative_scope(
    row: &WriteAttemptRow,
    issued_grant: &IssuedAttemptGrantRow,
    auth_scope: &AuthoritativeSinkScope,
    pinned_env_pubkey_hex: &str,
    receipt: &SignedSinkVerificationReceipt,
    cipher_sha256_hex: &str,
    encoded_bytes: u64,
    now_ms: u64,
) -> std::result::Result<VerifiedRemoteIdentity, (&'static str, &'static str, u16)> {
    if row.grant_ledger_epoch < 1 {
        return Err((
            "pre_migration_attempt_requires_fresh_id",
            "Pre-migration or stale-issuer attempt is fenced across cutover; allocate a fresh attempt_id",
            409,
        ));
    }
    // R13-M7: Tracked sink grants ALWAYS use v2 canonical domain envelope (`grant_schema_version >= 2`)
    // carrying bound credential `grant_revision`; reject any legacy schema-version-1 sink grant.
    if issued_grant.grant_schema_version < 2 {
        return Err((
            "grant_schema_version_unsupported",
            "Sink receipt publication requires a v2 tracked attempt grant (grant_schema_version >= 2)",
            409,
        ));
    }
    if row.bucket != auth_scope.scope.sink_id || row.winner_scope_id != auth_scope.scope.sink_id {
        return Err((
            "sink_bucket_scope_mismatch",
            "Attempt bucket/winner_scope_id does not match authoritative sink_id",
            409,
        ));
    }
    // R13-H7: Enforce the EXACT same mandatory sink verifier pin validator at publication as at
    // grant issuance — removing `cf_verifier_pubkey_hex` after issuance MUST fail closed with
    // `409 sink_verifier_pubkey_not_pinned` rather than silently falling back to the env key!
    let verified_pubkey_hex = crate::cf_data_plane_ops_routes::validate_sink_verifier_pin_for_tags(
        Some(pinned_env_pubkey_hex),
        &auth_scope.tags,
    )?;
    verify_sink_verification_receipt_signature(receipt, &verified_pubkey_hex)?;

    if receipt.attempt_id != row.attempt_id
        || receipt.dataset_id != row.dataset_id
        || receipt.generation_seq != row.generation_seq
        || receipt.winner_scope_id != row.winner_scope_id
        || receipt.logical_object_id != row.logical_object_id
        || receipt.repair_seq != row.repair_seq
        || receipt.cipher_sha256_hex != cipher_sha256_hex
        || receipt.encoded_bytes != encoded_bytes
    {
        return Err((
            "sink_receipt_attempt_mismatch",
            "Signed sink verification receipt does not match this attempt or publication digest",
            409,
        ));
    }
    if receipt.account_id != auth_scope.account_id
        || receipt.endpoint_generation != auth_scope.endpoint_generation
        || receipt.grant_id.trim().is_empty()
        || issued_grant.credential_grant_id.as_deref() != Some(receipt.grant_id.as_str())
        || receipt.grant_revision == 0
        || issued_grant.credential_grant_revision != Some(receipt.grant_revision)
    {
        return Err((
            "sink_receipt_grant_mismatch",
            "Signed sink verification receipt account_id, grant_id, grant_revision, or endpoint_generation disagrees with authoritative sink or issued attempt grant",
            409,
        ));
    }
    // R8-H2 + R9-H2: ALWAYS require exact `attempt_grant_digest_hex` binding on every
    // post-cutover (`grant_ledger_epoch >= 1`) sink attempt — for BOTH v1 and v2 grants —
    // so an unrecorded v1 grant signed by an overlapping legacy Control version can never
    // inherit a recorded grant's longer lifetime via a digestless receipt!
    if receipt.attempt_grant_digest_hex.as_deref()
        != Some(issued_grant.attempt_grant_digest_hex.as_str())
    {
        return Err((
            "sink_receipt_attempt_grant_digest_mismatch",
            "Signed sink verification receipt missing or mismatched attempt_grant_digest_hex for recorded Control attempt grant",
            409,
        ));
    }
    // R7-H5: Enforce the Control-recorded attempt grant expiry strictly at publication so
    // a downgraded v1 Byte Mover cannot publish a receipt whose verification completed at
    // or after `grant_expires_at_ms` even while `publication_deadline_ms` is still open.
    if receipt.verified_at_ms >= issued_grant.grant_expires_at_ms {
        return Err((
            "sink_receipt_grant_expired",
            "Signed sink verification receipt verified_at_ms met or exceeded Control-issued attempt grant expiry",
            409,
        ));
    }
    if receipt.verified_at_ms < row.created_at_ms
        || receipt.verified_at_ms
            < issued_grant
                .issued_at_ms
                .saturating_sub(SINK_RECEIPT_CLOCK_SKEW_MS)
        || receipt.verified_at_ms > row.publication_deadline_ms
        || receipt.verified_at_ms > now_ms.saturating_add(SINK_RECEIPT_CLOCK_SKEW_MS)
    {
        return Err((
            "sink_receipt_timestamp_out_of_bounds",
            "Signed sink verification receipt verified_at_ms is outside attempt or issued grant lifetime",
            409,
        ));
    }
    if receipt.remote_object_name != row.physical_key {
        return Err((
            "sink_remote_object_name_mismatch",
            "Remote provider object name in signed receipt disagrees with attempt physical_key",
            409,
        ));
    }

    let verified_readback_hex = match receipt.verification_mode {
        SinkVerificationMode::FullByobReadback => {
            let Some(readback) = receipt.readback_sha256_hex.as_deref() else {
                return Err((
                    "missing_readback_sha256",
                    "full_byob_readback receipt must include readback_sha256_hex",
                    400,
                ));
            };
            if !valid_hex_sha256(readback) || !readback.eq_ignore_ascii_case(cipher_sha256_hex) {
                return Err((
                    "sink_readback_checksum_mismatch",
                    "Byte-Mover BYOB read-back SHA-256 disagrees with cipher_sha256_hex",
                    409,
                ));
            }
            Some(readback.to_owned())
        }
        SinkVerificationMode::LookupPlusEnvelopeRange => {
            if receipt.readback_sha256_hex.is_some() {
                return Err((
                    "unexpected_readback_sha256",
                    "lookup_plus_envelope_range receipt must not carry readback_sha256_hex",
                    400,
                ));
            }
            None
        }
    };

    match &receipt.provider_evidence {
        SinkProviderEvidence::GoogleDrive { identity } => {
            if auth_scope.scope.provider_kind != SinkProviderKind::GoogleDrive {
                return Err((
                    "sink_provider_mismatch",
                    "Authoritative D1 sink is not Google Drive",
                    409,
                ));
            }
            if !auth_scope.scope.is_within_scope(
                &identity.drive_id,
                &receipt.remote_parent_id,
                &receipt.remote_object_name,
            ) {
                return Err((
                    "sink_scope_isolation_violation",
                    "Google Drive object escapes D1-pinned root folder or prefix (D4.6)",
                    409,
                ));
            }
            let Some(revision_id) = identity
                .head_revision_id
                .as_deref()
                .filter(|rev| !rev.trim().is_empty())
            else {
                return Err((
                    "missing_remote_revision_id",
                    "Google Drive sink winner requires non-empty headRevisionId (M6)",
                    409,
                ));
            };
            match evaluate_google_drive_verification(
                auth_scope.policy_allows_lookup_verify,
                identity,
                cipher_sha256_hex,
                encoded_bytes,
            ) {
                DriveVerificationDecision::RejectMismatch => {
                    return Err((
                        "sink_verification_mismatch",
                        "Google Drive remote size or sha256Checksum disagrees with ciphertext digest",
                        409,
                    ));
                }
                DriveVerificationDecision::LookupPlusEnvelopeRangeVerify => {}
                DriveVerificationDecision::RequireFullByobReadback => {
                    if receipt.verification_mode != SinkVerificationMode::FullByobReadback {
                        return Err((
                            "missing_full_byob_readback",
                            "Google Drive copy requires full BYOB read-back verification",
                            409,
                        ));
                    }
                }
            }
            let content_hash = if let Some(remote_sha) = identity.sha256_checksum.as_deref() {
                remote_sha.to_owned()
            } else {
                let readback = verified_readback_hex.ok_or((
                    "missing_full_byob_readback",
                    "Google Drive copy without sha256Checksum requires full BYOB read-back digest",
                    409,
                ))?;
                format!("byob_sha256:{readback}")
            };
            Ok(VerifiedRemoteIdentity {
                drive_id: Some(identity.drive_id.clone()),
                file_id: Some(identity.file_id.clone()),
                revision_id: Some(revision_id.to_owned()),
                content_hash: Some(content_hash),
            })
        }
        SinkProviderEvidence::AliyunDrive { identity } => {
            if auth_scope.scope.provider_kind != SinkProviderKind::AliyunDrive {
                return Err((
                    "sink_provider_mismatch",
                    "Authoritative D1 sink is not Aliyun Drive",
                    409,
                ));
            }
            if let Err(msg) = identity.validate() {
                return Err(("invalid_aliyun_identity", msg, 400));
            }
            if identity.size_bytes != encoded_bytes {
                return Err((
                    "sink_verification_mismatch",
                    "Aliyun remote size_bytes disagrees with publication encoded_bytes",
                    409,
                ));
            }
            if !auth_scope.scope.is_within_scope(
                &identity.drive_id,
                &receipt.remote_parent_id,
                &receipt.remote_object_name,
            ) {
                return Err((
                    "sink_scope_isolation_violation",
                    "Aliyun object escapes D1-pinned root folder or attempt-unique name (D4.6)",
                    409,
                ));
            }
            if receipt.verification_mode != SinkVerificationMode::FullByobReadback {
                return Err((
                    "missing_full_byob_readback",
                    "Aliyun copy requires full BYOB read-back verification (V1)",
                    409,
                ));
            }
            Ok(VerifiedRemoteIdentity {
                drive_id: Some(identity.drive_id.clone()),
                file_id: Some(identity.file_id.clone()),
                revision_id: Some(identity.revision_id.clone()),
                content_hash: Some(identity.content_hash_sha1.clone()),
            })
        }
    }
}

/// Cryptographically verify an R2 object's exact byte length AND SHA-256 digest
/// before writing an immutable `v2_publication_winners` row.
///
/// Uses R2 `head.checksum().sha256` when present (single-PUT with signed
/// `x-amz-checksum-sha256`); otherwise streams the object body chunk-by-chunk
/// from R2 (`bucket.get` -> `ObjectBody::stream`) and computes SHA-256 server-side.
/// Never accepts size alone and never trusts uploader custom metadata.
#[derive(Deserialize)]
struct PinnedCryptoIssuerRow {
    mode: String,
    cutover_epoch: u64,
    attestation_issuer_pubkey_hex: Option<String>,
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "verifies R2 HEAD size, required P-256 SignedCryptoSealReceipt + recorded attempt grant deadline for crypto_seal_encrypt, and bounded checksum-only stream fallback for client_staging_upload"
)]
async fn verify_r2_object_for_publication(
    env: &Env,
    database: &D1Database,
    row: &WriteAttemptRow,
    expected_bytes: u64,
    expected_sha256_hex: &str,
    crypto_seal_receipt: Option<&SignedCryptoSealReceipt>,
    issued_crypto_grant: Option<&IssuedAttemptGrantRow>,
    now_ms: u64,
) -> Result<std::result::Result<(Option<u64>, String), (&'static str, &'static str, u16)>> {
    let bucket_name = row.bucket.as_str();
    let physical_key = row.physical_key.as_str();
    let Some(bucket) = resolve_bound_r2_bucket(env, bucket_name) else {
        return Ok(Err((
            "r2_bucket_binding_unavailable",
            "Attempt R2 bucket is not bound on this Worker; cannot verify object before publication",
            503,
        )));
    };
    let Some(head) = bucket.head(physical_key).await? else {
        return Ok(Err((
            "r2_object_missing",
            "R2 HEAD confirmed attempt object does not exist; refusing publication",
            409,
        )));
    };
    if head.size() != expected_bytes {
        return Ok(Err((
            "r2_object_size_mismatch",
            "R2 HEAD object size disagrees with publication encoded_bytes",
            409,
        )));
    }
    let head_etag = head.etag();
    let head_etag_norm = head_etag.trim().trim_matches('"');

    let mut verified_cutover_epoch: Option<u64> = None;
    if let Some(receipt) = crypto_seal_receipt {
        let Some(issued_grant) = issued_crypto_grant else {
            return Ok(Err((
                "crypto_attempt_grant_not_issued",
                "No Control-issued CryptoSealEncrypt attempt grant is recorded for this attempt",
                409,
            )));
        };
        if let Err(err) =
            verify_crypto_seal_receipt_against_issued_grant(row, issued_grant, receipt, now_ms)
        {
            return Ok(Err(err));
        }
        let Some(issuer_row) = database
            .prepare(
                "SELECT mode, cutover_epoch, attestation_issuer_pubkey_hex
                   FROM crypto_keyring_cutover_state
                  WHERE singleton = 1",
            )
            .first::<PinnedCryptoIssuerRow>(None)
            .await?
        else {
            return Ok(Err((
                "cutover_state_missing",
                "crypto_keyring_cutover_state singleton is missing",
                500,
            )));
        };
        if issuer_row.mode == "cutover_fenced" {
            return Ok(Err((
                "keyring_cutover_fenced",
                "Cannot publish crypto_seal_encrypt attempt while keyring cutover is fenced",
                409,
            )));
        }
        let Some(pinned_crypto_pk) = issuer_row.attestation_issuer_pubkey_hex.as_deref() else {
            return Ok(Err((
                "crypto_issuer_not_pinned",
                "crypto_keyring_cutover_state attestation_issuer_pubkey_hex is not pinned",
                409,
            )));
        };
        if let Err(msg) = verify_crypto_seal_receipt(receipt, pinned_crypto_pk) {
            return Ok(Err(("invalid_crypto_seal_receipt", msg, 403)));
        }
        if receipt.cutover_epoch != issuer_row.cutover_epoch {
            return Ok(Err((
                "stale_cutover_epoch",
                "Signed crypto seal receipt cutover_epoch disagrees with live D1 cutover_epoch",
                409,
            )));
        }
        let receipt_etag_norm = receipt.ciphertext_etag.trim().trim_matches('"');
        if receipt.attempt_id != row.attempt_id
            || receipt.ciphertext_bucket != row.bucket
            || receipt.ciphertext_key != row.physical_key
            || receipt.plan_binding_digest_hex != row.plan_binding_digest_hex
            || receipt.cipher_sha256_hex != expected_sha256_hex
            || receipt.encoded_bytes != expected_bytes
            || receipt_etag_norm != head_etag_norm
        {
            return Ok(Err((
                "crypto_seal_receipt_mismatch",
                "Signed crypto seal receipt disagrees with attempt plan binding, R2 ETag, size, or ciphertext digest",
                409,
            )));
        }
        verified_cutover_epoch = Some(issuer_row.cutover_epoch);
    }

    // A multipart checksum, when present, may describe composed parts.
    // Stage publication needs SHA-256 of the entire body.
    let canary_stage = row.dataset_id == CANARY_ID && row.attempt_kind == "client_staging_upload";
    let multipart_staging = if canary_stage {
        let session = upload_session(database, &row.attempt_id).await?;
        let authorization=database.prepare("SELECT operation_id FROM v2_spend_ledger WHERE operation_id IN ('stage-multipart:'||?1,'stage-single:'||?1)")
            .bind(&[value_string(&row.attempt_id)])?.first::<String>(Some("operation_id")).await?;
        match (session, authorization.as_deref()) {
            (Some(s), Some(auth))
                if auth == format!("stage-multipart:{}", row.attempt_id)
                    && s.expected_plaintext_bytes == expected_bytes
                    && s.expected_plaintext_sha256_hex == expected_sha256_hex =>
            {
                true
            }
            (None, Some(auth)) if auth == format!("stage-single:{}", row.attempt_id) => false,
            _ => {
                return Ok(Err((
                    "staging_upload_authorization_missing",
                    "Canary publication must bind its exact authorized single PUT or registered multipart",
                    409,
                )));
            }
        }
    } else {
        row.attempt_kind == "client_staging_upload"
            && head_etag_norm
                .rsplit_once('-')
                .is_some_and(|(etag, count)| {
                    etag.len() == 32
                        && etag.bytes().all(|byte| byte.is_ascii_hexdigit())
                        && count.parse::<u16>().is_ok_and(|n| n > 0)
                })
    };
    if !multipart_staging && let Some(sha_bytes) = head.checksum().sha256 {
        let actual_hex = hex::encode(sha_bytes);
        if !actual_hex.eq_ignore_ascii_case(expected_sha256_hex) {
            return Ok(Err((
                "r2_object_checksum_mismatch",
                "R2 HEAD sha256 checksum disagrees with publication cipher_sha256_hex",
                409,
            )));
        }
        return Ok(Ok((verified_cutover_epoch, head_etag_norm.to_owned())));
    }
    if canary_stage && !multipart_staging {
        return Ok(Err((
            "r2_object_checksum_required",
            "Single-PUT canary publication requires independent whole-object SHA-256 on HEAD",
            409,
        )));
    }
    if verified_cutover_epoch.is_some() {
        return Ok(Ok((verified_cutover_epoch, head_etag_norm.to_owned())));
    }

    let max_stream_bytes = if row.dataset_id == CANARY_ID || phase1::development(env) {
        configured_max_r2_stream_verify_bytes(env)
    } else {
        DEFAULT_MAX_R2_STREAM_VERIFY_BYTES
    };
    if expected_bytes > max_stream_bytes {
        return Ok(Err((
            "r2_object_checksum_required",
            "R2 object exceeds bounded Worker streaming verification ceiling and lacks whole-object SHA-256 checksum on HEAD",
            409,
        )));
    }

    let Some(object) = bucket
        .get(physical_key)
        .only_if(worker::Conditional {
            etag_matches: Some(head_etag_norm.to_owned()),
            ..Default::default()
        })
        .execute()
        .await?
    else {
        return Ok(Err((
            "r2_object_missing",
            "R2 GET confirmed attempt object does not exist; refusing publication",
            409,
        )));
    };
    if object.size() != expected_bytes || object.etag().trim_matches('"') != head_etag_norm {
        return Ok(Err((
            "r2_object_size_mismatch",
            "R2 GET object size or ETag disagrees with publication identity",
            409,
        )));
    }
    let Some(body) = object.body() else {
        return Ok(Err((
            "r2_object_body_missing",
            "R2 GET returned object without body stream; refusing publication",
            409,
        )));
    };
    let Ok(actual_hex) = hash_exact_staging_body(
        body,
        expected_bytes,
        row.publication_deadline_ms
            .min(now_ms.saturating_add(600_000)),
    )
    .await
    else {
        return Ok(Err((
            "r2_staging_readback_failed",
            "Could not independently hash the complete ETag-pinned R2 staging object",
            409,
        )));
    };
    if !actual_hex.eq_ignore_ascii_case(expected_sha256_hex) {
        return Ok(Err((
            "r2_object_checksum_mismatch",
            "Server-computed R2 SHA-256 digest disagrees with publication cipher_sha256_hex",
            409,
        )));
    }
    Ok(Ok((verified_cutover_epoch, head_etag_norm.to_owned())))
}

// The native BYOB reader checks the precise body length and hashes large
// chunks without copying them into Wasm or issuing a second request.
async fn hash_exact_staging_body(
    body: worker::ObjectBody<'_>,
    bytes: u64,
    expires_at_ms: u64,
) -> Result<String> {
    let worker::ResponseBody::Stream(readable) = body.response_body()? else {
        return Err(worker::Error::RustError(
            "R2 staging body is not a stream".into(),
        ));
    };
    carrack_cf_data_plane::worker_stream::hash_exact_body(&readable, bytes, expires_at_ms, 10_000)
        .await
        .map_err(|e| worker::Error::RustError(e.0))
}

#[expect(
    clippy::too_many_lines,
    reason = "verifies authoritative R2 HEAD or D1-pinned sink evidence, executes atomic single-winner D1 batch, and emits commit telemetry"
)]
async fn publish_attempt(
    request: &mut Request,
    env: &Env,
    database: &D1Database,
    attempt_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let payload: PublishAttemptRequest = match read_json_body(request).await {
        Ok(p) => p,
        Err(resp) => return Ok(resp),
    };
    if !valid_hex_sha256(&payload.cipher_sha256_hex) || payload.encoded_bytes == 0 {
        return error_response(
            "invalid_publication_request",
            "cipher_sha256_hex must be 64 lowercase hex chars and encoded_bytes must be positive",
            400,
        );
    }
    let Some(row) = load_attempt_row(database, attempt_id).await? else {
        return error_response("attempt_not_found", "Write attempt does not exist", 404);
    };
    if row.state != "live_uploaded" {
        return error_response(
            "attempt_not_uploaded",
            "Only live_uploaded attempts can be published (M6)",
            409,
        );
    }

    let canary_plan = if row.dataset_id == CANARY_ID {
        let Some(plan) = phase1::object_plan(
            database,
            &row.dataset_id,
            row.generation_seq,
            &row.logical_object_id,
        )
        .await?
        else {
            return error_response(
                "canary_publication_plan_missing",
                "The exact frozen plan is required",
                409,
            );
        };
        let stage = row.attempt_kind == "client_staging_upload";
        if row.plan_binding_digest_hex != plan.plan_binding_digest_hex
            || payload.encoded_bytes
                != if stage {
                    plan.plaintext_bytes
                } else {
                    plan.ciphertext_bytes
                }
            || (stage && payload.cipher_sha256_hex != plan.plaintext_sha256_hex)
        {
            return error_response(
                "canary_publication_plan_mismatch",
                "Object length or digest does not match frozen plan",
                409,
            );
        }
        if row.attempt_kind == "crypto_seal_encrypt"
            && payload.crypto_seal_receipt.as_ref().is_none_or(|r| {
                r.archive_id != CANARY_ID
                    || r.plaintext_sha256_hex != plan.plaintext_sha256_hex
                    || r.plaintext_bytes != plan.plaintext_bytes
                    || r.frame_manifest_digest_hex != plan.frame_manifest_digest_hex
                    || r.attempt_grant_digest_hex.is_none()
            })
        {
            return error_response(
                "canary_seal_evidence_mismatch",
                "Seal evidence does not bind exact plaintext and frame manifest",
                409,
            );
        }
        let meters = if stage {
            RolloutMeters {
                r2_class_b_ops: 2,
                worker_cpu_ms: plan.plaintext_bytes.div_ceil(1 << 20) * 2 + 100,
                ..Default::default()
            }
        } else {
            RolloutMeters {
                r2_class_b_ops: u64::from(row.attempt_kind == "crypto_seal_encrypt"),
                ..Default::default()
            }
        };
        let charge = budget::operation_statement(
            database,
            row.generation_seq,
            &phase1::random_operation_id("publish-verify")?,
            &Charge::operation(meters)?,
            now_ms,
        )?;
        d1_compat::run_changes(&charge).await?;
        Some(plan)
    } else {
        None
    };

    let is_sink_kind = matches!(
        row.attempt_kind.as_str(),
        "sink_copy_verify" | "backup_repair_copy"
    );
    let mut verified_r2_etag = None;
    let (remote, verified_cutover_epoch, sink_precondition, verified_grant_evidence) =
        if is_sink_kind {
            let Some(receipt) = payload.sink_verification.as_ref() else {
                return error_response(
                    "missing_sink_verification",
                    "sink_copy_verify and backup_repair_copy publications MUST provide a signed Byte-Mover sink_verification receipt (V1/V2/D4.6)",
                    400,
                );
            };
            let Some(pinned_pubkey_hex) = load_pinned_sink_verifier_pubkey_hex(env) else {
                return error_response(
                    "sink_verifier_pubkey_unavailable",
                    "CARRACK_V2_SINK_VERIFIER_PUBKEY_HEX is not configured on this Worker; refusing sink publication",
                    503,
                );
            };
            let mut auth_scope =
                match load_authoritative_sink_scope(database, &row.winner_scope_id).await? {
                    Ok(scope) => scope,
                    Err((code, msg, status)) => return error_response(code, msg, status),
                };
            if row.grant_ledger_epoch < 1 {
                return error_response(
                    "pre_migration_attempt_requires_fresh_id",
                    "Pre-migration or stale-issuer sink attempt is fenced across cutover; allocate a fresh attempt_id",
                    409,
                );
            }
            // R14-H1: `backup_repair_copy` accepts EITHER a pre-R2-retirement `sink_copy_verify`
            // grant OR a post-R2-retirement surviving-sink `backup_repair_copy` grant, while
            // `sink_copy_verify` strictly requires a `sink_copy_verify` grant!
            let grant_query = if row.attempt_kind == "backup_repair_copy" {
                "SELECT grant_schema_version, attempt_grant_digest_hex, credential_grant_id,
                        credential_grant_revision, issued_at_ms, grant_expires_at_ms
                   FROM v2_attempt_grants
                  WHERE attempt_id = ?1
                    AND grant_operation IN ('sink_copy_verify', 'backup_repair_copy')"
            } else {
                "SELECT grant_schema_version, attempt_grant_digest_hex, credential_grant_id,
                        credential_grant_revision, issued_at_ms, grant_expires_at_ms
                   FROM v2_attempt_grants
                  WHERE attempt_id = ?1
                    AND grant_operation = 'sink_copy_verify'"
            };
            let Some(issued_grant) = database
                .prepare(grant_query)
                .bind(&[value_string(&row.attempt_id)])?
                .first::<IssuedAttemptGrantRow>(None)
                .await?
            else {
                return error_response(
                    "sink_attempt_grant_not_issued",
                    "No Control-issued sink_copy_verify or backup_repair_copy attempt grant is recorded for this attempt",
                    409,
                );
            };
            let lookup_policy =
                crate::cf_data_plane_ops_routes::resolve_dataset_lookup_verify_permission(
                    database,
                    &row.dataset_id,
                    row.generation_seq,
                    row.created_at_ms,
                    &auth_scope.tags,
                )
                .await?;
            auth_scope.policy_allows_lookup_verify = lookup_policy.allowed;
            match verify_signed_sink_receipt_against_authoritative_scope(
                &row,
                &issued_grant,
                &auth_scope,
                &pinned_pubkey_hex,
                receipt,
                &payload.cipher_sha256_hex,
                payload.encoded_bytes,
                now_ms,
            ) {
                Ok(remote) => {
                    // R10-H5 + R14-H2: Capture authoritative sink, dataset policy head, AND
                    // generation birth activation so `INSERT INTO v2_publication_winners`
                    // atomically aborts if sink status/scope or generation-bound lookup-verify
                    // policy changes concurrently before commit!
                    let required_lookup_policy = if receipt.verification_mode
                        == SinkVerificationMode::FullByobReadback
                    {
                        None
                    } else {
                        let (Some(act_seq), Some(pol_digest), Some(gen_act_seq)) = (
                            lookup_policy.active_activation_seq,
                            lookup_policy.active_policy_content_digest_hex,
                            lookup_policy.generation_bound_activation_seq,
                        ) else {
                            return error_response(
                                "sink_lookup_verify_policy_revoked",
                                "Lookup-only sink verification requires an active dataset policy activation bound to this generation",
                                409,
                            );
                        };
                        Some((act_seq, pol_digest, gen_act_seq))
                    };
                    let sink_guard = SinkPublishPrecondition {
                        sink_id: row.winner_scope_id.clone(),
                        account_id: auth_scope.account_id.clone(),
                        endpoint_generation: auth_scope.endpoint_generation.clone(),
                        tags_json: auth_scope.tags_json.clone(),
                        required_lookup_policy,
                    };
                    (
                        remote,
                        None,
                        Some(sink_guard),
                        Some((
                            issued_grant.attempt_grant_digest_hex,
                            receipt.verified_at_ms,
                            Some(receipt.grant_revision),
                        )),
                    )
                }
                Err((code, msg, status)) => return error_response(code, msg, status),
            }
        } else {
            if payload.sink_verification.is_some() {
                return error_response(
                    "unexpected_sink_verification",
                    "R2 attempt publication must not include cloud-drive sink_verification",
                    400,
                );
            }
            // R8-H3: `crypto_seal_encrypt` MUST present a signed CryptoSealReceipt matched
            // against its write-once Control-recorded grant in `v2_attempt_grants`; checksum-only
            // publication stays reserved strictly for `client_staging_upload`!
            let issued_crypto_grant = if row.attempt_kind == "crypto_seal_encrypt" {
                if row.grant_ledger_epoch < 1 {
                    return error_response(
                        "pre_migration_attempt_requires_fresh_id",
                        "Pre-migration or stale-issuer crypto_seal_encrypt attempt is fenced across cutover; allocate a fresh attempt_id",
                        409,
                    );
                }
                if payload.crypto_seal_receipt.is_none() {
                    return error_response(
                        "missing_crypto_seal_receipt",
                        "crypto_seal_encrypt publication MUST provide a signed crypto_seal_receipt bound to its Control-issued attempt grant",
                        400,
                    );
                }
                let Some(grant_row) = database
                .prepare(
                    "SELECT grant_schema_version, attempt_grant_digest_hex, credential_grant_id,
                            credential_grant_revision, issued_at_ms, grant_expires_at_ms
                       FROM v2_attempt_grants
                      WHERE attempt_id = ?1
                        AND grant_operation = 'crypto_seal_encrypt'",
                )
                .bind(&[value_string(&row.attempt_id)])?
                .first::<IssuedAttemptGrantRow>(None)
                .await?
            else {
                return error_response(
                    "crypto_attempt_grant_not_issued",
                    "No Control-issued CryptoSealEncrypt attempt grant is recorded for this attempt",
                    409,
                );
            };
                Some(grant_row)
            } else {
                if payload.crypto_seal_receipt.is_some() {
                    return error_response(
                        "unexpected_crypto_seal_receipt",
                        "client_staging_upload publication must not include crypto_seal_receipt",
                        400,
                    );
                }
                None
            };
            let (verified_epoch, verified_etag) = match verify_r2_object_for_publication(
                env,
                database,
                &row,
                payload.encoded_bytes,
                &payload.cipher_sha256_hex,
                payload.crypto_seal_receipt.as_ref(),
                issued_crypto_grant.as_ref(),
                now_ms,
            )
            .await?
            {
                Ok(ep) => ep,
                Err((code, msg, status)) => return error_response(code, msg, status),
            };
            verified_r2_etag = Some(verified_etag);
            let grant_evidence = match (issued_crypto_grant, payload.crypto_seal_receipt.as_ref()) {
                (Some(grant_row), Some(seal_receipt)) => Some((
                    grant_row.attempt_grant_digest_hex,
                    seal_receipt.sealed_at_ms,
                    None,
                )),
                _ => None,
            };
            (
                VerifiedRemoteIdentity {
                    drive_id: None,
                    file_id: None,
                    revision_id: None,
                    content_hash: None,
                },
                verified_epoch,
                None,
                grant_evidence,
            )
        };

    let VerifiedRemoteIdentity {
        drive_id: remote_drive_id,
        file_id: remote_file_id,
        revision_id: remote_revision_id,
        content_hash: remote_content_hash,
    } = remote;
    let verified_grant_digest_hex = verified_grant_evidence.as_ref().map(|(d, _, _)| d.as_str());
    let verified_receipt_completed_at_ms = verified_grant_evidence.as_ref().map(|(_, ts, _)| *ts);
    let verified_credential_grant_revision = verified_grant_evidence
        .as_ref()
        .and_then(|(_, _, rev)| *rev);

    let insert_winner = if let Some(cutover_epoch) = verified_cutover_epoch {
        database
            .prepare(
                "INSERT INTO v2_publication_winners (
                     dataset_id, generation_seq, winner_scope_id, logical_object_id, repair_seq,
                     winning_attempt_id, bucket, physical_key, incarnation_id,
                     remote_drive_id, remote_file_id, remote_revision_id, remote_content_hash,
                     cipher_sha256_hex, encoded_bytes, published_at_ms,
                     verified_attempt_grant_digest_hex, verified_receipt_completed_at_ms,
                     verified_credential_grant_revision
                 )
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19
                  WHERE EXISTS (
                            SELECT 1 FROM crypto_keyring_cutover_state s
                             WHERE s.singleton = 1
                               AND s.mode != 'cutover_fenced'
                               AND s.cutover_epoch = ?20
                        )",
            )
            .bind(&[
                value_string(&row.dataset_id),
                value_u64(row.generation_seq)?,
                value_string(&row.winner_scope_id),
                value_string(&row.logical_object_id),
                value_u64(row.repair_seq)?,
                value_string(attempt_id),
                value_string(&row.bucket),
                value_string(&row.physical_key),
                value_string(&row.incarnation_id),
                value_opt_string(remote_drive_id.as_deref()),
                value_opt_string(remote_file_id.as_deref()),
                value_opt_string(remote_revision_id.as_deref()),
                value_opt_string(remote_content_hash.as_deref()),
                value_string(&payload.cipher_sha256_hex),
                value_u64(payload.encoded_bytes)?,
                value_u64(now_ms)?,
                value_opt_string(verified_grant_digest_hex),
                match verified_receipt_completed_at_ms {
                    Some(ts) => value_u64(ts)?,
                    None => worker::wasm_bindgen::JsValue::NULL,
                },
                match verified_credential_grant_revision {
                    Some(rev) => value_u64(rev)?,
                    None => worker::wasm_bindgen::JsValue::NULL,
                },
                value_u64(cutover_epoch)?,
            ])?
    } else if let Some(sink_guard) = &sink_precondition {
        if let Some((act_seq, pol_digest, gen_act_seq)) = &sink_guard.required_lookup_policy {
            database
                .prepare(
                    "INSERT INTO v2_publication_winners (
                         dataset_id, generation_seq, winner_scope_id, logical_object_id, repair_seq,
                         winning_attempt_id, bucket, physical_key, incarnation_id,
                         remote_drive_id, remote_file_id, remote_revision_id, remote_content_hash,
                         cipher_sha256_hex, encoded_bytes, published_at_ms,
                         verified_attempt_grant_digest_hex, verified_receipt_completed_at_ms,
                         verified_credential_grant_revision
                     )
                     SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19
                      WHERE EXISTS (
                                SELECT 1 FROM v2_archive_sink_inventory i
                                 WHERE i.sink_id = ?20
                                   AND i.status = 'active'
                                   AND i.account_id = ?21
                                   AND i.endpoint_generation = ?22
                                   AND i.tags_json = ?23
                            )
                        AND (
                                SELECT act.activation_seq
                                  FROM dataset_policy_activations act
                                 WHERE act.dataset_id = ?1
                                 ORDER BY act.activation_seq DESC
                                 LIMIT 1
                            ) = ?24
                        AND EXISTS (
                                SELECT 1 FROM dataset_policy_activations act
                                 WHERE act.dataset_id = ?1
                                   AND act.activation_seq = ?24
                                   AND act.policy_content_digest_hex = ?25
                            )
                        AND EXISTS (
                                SELECT 1 FROM archive_generations_v2 g
                                 WHERE g.dataset_id = ?1
                                   AND g.generation_seq = ?2
                                   AND g.activation_seq = ?26
                            )",
                )
                .bind(&[
                    value_string(&row.dataset_id),
                    value_u64(row.generation_seq)?,
                    value_string(&row.winner_scope_id),
                    value_string(&row.logical_object_id),
                    value_u64(row.repair_seq)?,
                    value_string(attempt_id),
                    value_string(&row.bucket),
                    value_string(&row.physical_key),
                    value_string(&row.incarnation_id),
                    value_opt_string(remote_drive_id.as_deref()),
                    value_opt_string(remote_file_id.as_deref()),
                    value_opt_string(remote_revision_id.as_deref()),
                    value_opt_string(remote_content_hash.as_deref()),
                    value_string(&payload.cipher_sha256_hex),
                    value_u64(payload.encoded_bytes)?,
                    value_u64(now_ms)?,
                    value_opt_string(verified_grant_digest_hex),
                    match verified_receipt_completed_at_ms {
                        Some(ts) => value_u64(ts)?,
                        None => worker::wasm_bindgen::JsValue::NULL,
                    },
                    match verified_credential_grant_revision {
                        Some(rev) => value_u64(rev)?,
                        None => worker::wasm_bindgen::JsValue::NULL,
                    },
                    value_string(&sink_guard.sink_id),
                    value_string(&sink_guard.account_id),
                    value_string(&sink_guard.endpoint_generation),
                    value_string(&sink_guard.tags_json),
                    value_u64(*act_seq)?,
                    value_string(pol_digest),
                    value_u64(*gen_act_seq)?,
                ])?
        } else {
            database
                .prepare(
                    "INSERT INTO v2_publication_winners (
                         dataset_id, generation_seq, winner_scope_id, logical_object_id, repair_seq,
                         winning_attempt_id, bucket, physical_key, incarnation_id,
                         remote_drive_id, remote_file_id, remote_revision_id, remote_content_hash,
                         cipher_sha256_hex, encoded_bytes, published_at_ms,
                         verified_attempt_grant_digest_hex, verified_receipt_completed_at_ms,
                         verified_credential_grant_revision
                     )
                     SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19
                      WHERE EXISTS (
                                SELECT 1 FROM v2_archive_sink_inventory i
                                 WHERE i.sink_id = ?20
                                   AND i.status = 'active'
                                   AND i.account_id = ?21
                                   AND i.endpoint_generation = ?22
                                   AND i.tags_json = ?23
                            )",
                )
                .bind(&[
                    value_string(&row.dataset_id),
                    value_u64(row.generation_seq)?,
                    value_string(&row.winner_scope_id),
                    value_string(&row.logical_object_id),
                    value_u64(row.repair_seq)?,
                    value_string(attempt_id),
                    value_string(&row.bucket),
                    value_string(&row.physical_key),
                    value_string(&row.incarnation_id),
                    value_opt_string(remote_drive_id.as_deref()),
                    value_opt_string(remote_file_id.as_deref()),
                    value_opt_string(remote_revision_id.as_deref()),
                    value_opt_string(remote_content_hash.as_deref()),
                    value_string(&payload.cipher_sha256_hex),
                    value_u64(payload.encoded_bytes)?,
                    value_u64(now_ms)?,
                    value_opt_string(verified_grant_digest_hex),
                    match verified_receipt_completed_at_ms {
                        Some(ts) => value_u64(ts)?,
                        None => worker::wasm_bindgen::JsValue::NULL,
                    },
                    match verified_credential_grant_revision {
                        Some(rev) => value_u64(rev)?,
                        None => worker::wasm_bindgen::JsValue::NULL,
                    },
                    value_string(&sink_guard.sink_id),
                    value_string(&sink_guard.account_id),
                    value_string(&sink_guard.endpoint_generation),
                    value_string(&sink_guard.tags_json),
                ])?
        }
    } else {
        database
            .prepare(
                "INSERT INTO v2_publication_winners (
                     dataset_id, generation_seq, winner_scope_id, logical_object_id, repair_seq,
                     winning_attempt_id, bucket, physical_key, incarnation_id,
                     remote_drive_id, remote_file_id, remote_revision_id, remote_content_hash,
                     cipher_sha256_hex, encoded_bytes, published_at_ms,
                     verified_attempt_grant_digest_hex, verified_receipt_completed_at_ms,
                     verified_credential_grant_revision
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
            )
            .bind(&[
                value_string(&row.dataset_id),
                value_u64(row.generation_seq)?,
                value_string(&row.winner_scope_id),
                value_string(&row.logical_object_id),
                value_u64(row.repair_seq)?,
                value_string(attempt_id),
                value_string(&row.bucket),
                value_string(&row.physical_key),
                value_string(&row.incarnation_id),
                value_opt_string(remote_drive_id.as_deref()),
                value_opt_string(remote_file_id.as_deref()),
                value_opt_string(remote_revision_id.as_deref()),
                value_opt_string(remote_content_hash.as_deref()),
                value_string(&payload.cipher_sha256_hex),
                value_u64(payload.encoded_bytes)?,
                value_u64(now_ms)?,
                value_opt_string(verified_grant_digest_hex),
                match verified_receipt_completed_at_ms {
                    Some(ts) => value_u64(ts)?,
                    None => worker::wasm_bindgen::JsValue::NULL,
                },
                match verified_credential_grant_revision {
                    Some(rev) => value_u64(rev)?,
                    None => worker::wasm_bindgen::JsValue::NULL,
                },
            ])?
    };
    let mark_published = database
        .prepare(
            "UPDATE v2_write_attempts
                SET state = 'published',
                    published_at_ms = ?1
              WHERE attempt_id = ?2
                AND state = 'live_uploaded'
                AND EXISTS (
                    SELECT 1 FROM v2_publication_winners w
                     WHERE w.winning_attempt_id = ?2
                )",
        )
        .bind(&[value_u64(now_ms)?, value_string(attempt_id)])?;

    let mut publication = vec![insert_winner, mark_published];
    if let Some(etag) = verified_r2_etag
        && crate::v2_committed_r2_delete::canonical_bucket(
            &phase1::Buckets::load(env)?,
            &row.attempt_kind,
        ) == Some(row.bucket.as_str())
    {
        // Persist the exact independently verified ETag in the publication
        // transaction. Never pin an identity later by trusting a fresh HEAD.
        publication.push(
            database
                .prepare(
                    "INSERT INTO v2_published_r2_identities (
                 attempt_id, bucket, physical_key, incarnation_id, r2_etag,
                 encoded_bytes, sha256_hex
             )
             SELECT w.winning_attempt_id, w.bucket, w.physical_key, w.incarnation_id,
                    ?2, w.encoded_bytes, w.cipher_sha256_hex
               FROM v2_publication_winners w
               JOIN v2_write_attempts a ON a.attempt_id = w.winning_attempt_id
              WHERE w.winning_attempt_id = ?1 AND a.state = 'published'",
                )
                .bind(&[value_string(attempt_id), value_string(&etag)])?,
        );
    }
    if let Some(plan) = canary_plan.as_ref() {
        if row.attempt_kind == "crypto_seal_encrypt" {
            let receipt = payload
                .crypto_seal_receipt
                .as_ref()
                .ok_or_else(|| phase1::invalid("Missing canary seal receipt"))?;
            let binding = receipt
                .attempt_grant_digest_hex
                .as_deref()
                .ok_or_else(|| phase1::invalid("Missing tracked seal receipt digest"))?;
            publication.push(database.prepare("INSERT INTO v2_seal_publication_evidence(attempt_id,dataset_id,generation_seq,ordinal,staging_attempt_id,key_id,
                frame_manifest_digest_hex,plaintext_sha256_hex,plaintext_bytes,wire_version,cipher_sha256_hex,encoded_bytes,seal_receipt_sha256_hex,sealed_at_ms)
                VALUES(?1,?2,?3,?4,(SELECT source_attempt_id FROM v2_canary_grant_sources WHERE attempt_id=?1 AND attempt_grant_digest_hex=?5
                AND expected_pack_wire_version=4 AND expected_plaintext_sha256_hex=?8 AND expected_frame_manifest_digest_hex=?7),?6,?7,?8,?9,4,?10,?11,?12,?13)")
                .bind(&[value_string(attempt_id),value_string(CANARY_ID),value_u64(row.generation_seq)?,value_string(&row.logical_object_id),
                    value_string(binding),value_string(&receipt.key_id),value_string(&plan.frame_manifest_digest_hex),value_string(&plan.plaintext_sha256_hex),
                    value_u64(plan.plaintext_bytes)?,value_string(&receipt.cipher_sha256_hex),value_u64(receipt.encoded_bytes)?,
                    value_string(&crate::dataset_policy_support::sha256_hex(serde_json::to_vec(receipt)?)),value_u64(receipt.sealed_at_ms)?])?);
        } else if row.attempt_kind == "sink_copy_verify" {
            let receipt = payload
                .sink_verification
                .as_ref()
                .ok_or_else(|| phase1::invalid("Missing canary sink receipt"))?;
            let SinkProviderEvidence::GoogleDrive { identity } = &receipt.provider_evidence else {
                return error_response(
                    "canary_sink_provider_mismatch",
                    "Canary must use pinned Google Drive",
                    409,
                );
            };
            let Some(revision) = identity.head_revision_id.as_deref() else {
                return error_response(
                    "canary_sink_revision_required",
                    "Pinned immutable Google revision required",
                    409,
                );
            };
            let Some(binding) = receipt.attempt_grant_digest_hex.as_deref() else {
                return error_response(
                    "canary_sink_digest_required",
                    "Tracked sink receipt required",
                    409,
                );
            };
            if receipt.account_id != phase1::ACCOUNT_ID
                || receipt.winner_scope_id != phase1::SINK_ID
                || receipt.endpoint_generation != phase1::ENDPOINT
                || receipt.grant_id != phase1::GRANT_ID
                || identity.drive_id != "my_drive"
            {
                return error_response(
                    "canary_sink_identity_mismatch",
                    "Receipt scope is not the exact canary sink",
                    409,
                );
            }
            let mode = match receipt.verification_mode {
                SinkVerificationMode::LookupPlusEnvelopeRange => "lookup_envelope",
                SinkVerificationMode::FullByobReadback => "full_readback",
            };
            publication.push(database.prepare("INSERT INTO v2_sink_publication_evidence(attempt_id,dataset_id,generation_seq,ordinal,seal_attempt_id,
                sink_id,account_id,endpoint_generation,grant_revision,provider_file_id,head_revision_id,remote_parent_id,remote_object_name,
                encoded_bytes,cipher_sha256_hex,verification_mode,verified_at_ms,sink_receipt_sha256_hex,verifier_pubkey_hex)
                VALUES(?1,?2,?3,?4,(SELECT source_attempt_id FROM v2_canary_grant_sources WHERE attempt_id=?1 AND attempt_grant_digest_hex=?5),
                ?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19)")
                .bind(&[value_string(attempt_id),value_string(CANARY_ID),value_u64(row.generation_seq)?,value_string(&row.logical_object_id),
                    value_string(binding),value_string(&receipt.winner_scope_id),value_string(&receipt.account_id),value_string(&receipt.endpoint_generation),
                    value_u64(receipt.grant_revision)?,value_string(&identity.file_id),value_string(revision),value_string(&receipt.remote_parent_id),
                    value_string(&receipt.remote_object_name),value_u64(receipt.encoded_bytes)?,value_string(&receipt.cipher_sha256_hex),value_string(mode),
                    value_u64(receipt.verified_at_ms)?,value_string(&crate::dataset_policy_support::sha256_hex(serde_json::to_vec(receipt)?)),value_string(&receipt.issuer_pubkey_hex)])?);
        }
    }
    let changes = match d1_compat::batch_changes(database, publication).await {
        Ok(c) => c,
        Err(err) => return Ok(d1_mutation_error(&err)),
    };
    if changes.get(1).copied().unwrap_or(0) == 0 {
        if sink_precondition.is_some() {
            return error_response(
                "sink_publication_precondition_changed",
                "Atomic sink publication aborted because sink inventory, verification policy activation, or attempt state changed",
                409,
            );
        }
        return error_response(
            "cutover_fenced_during_publish",
            "Atomic publication aborted because keyring cutover mode/epoch or attempt state changed",
            409,
        );
    }

    if let Ok(log) = AttemptTransitionLog::new(
        attempt_id,
        row.generation_seq,
        None,
        &row.logical_object_id,
        PipelineStage::Commit,
        StageOutcome::Succeeded,
        None,
        now_ms,
    ) {
        let _ = observability::emit_cf_attempt_transition(env, &log);
    }
    let point = AnalyticsEngineStagePoint {
        stage: PipelineStage::Commit,
        sink: row.winner_scope_id.clone(),
        outcome: StageOutcome::Succeeded,
        bytes_in: payload.encoded_bytes,
        bytes_out: payload.encoded_bytes,
        wall_ms: payload.wall_ms,
        part_count: 1,
        retry_count: 0,
        http_429_count: 0,
        abandoned_bytes: 0,
    };
    let _ = observability::record_cf_stage_point(env, &point);

    json_response(
        &json!({
            "attempt_id": attempt_id,
            "state": "published",
            "published_at_ms": now_ms,
            "cipher_sha256_hex": payload.cipher_sha256_hex,
            "encoded_bytes": payload.encoded_bytes,
        }),
        200,
    )
}

async fn mark_attempt_dead(
    request: &mut Request,
    env: &Env,
    database: &D1Database,
    attempt_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let payload: MarkDeadRequest = match read_json_body(request).await {
        Ok(p) => p,
        Err(resp) => return Ok(resp),
    };
    if !matches!(
        payload.dead_reason.as_str(),
        "upload_deadline_expired"
            | "publication_deadline_expired"
            | "abandoned_on_ambiguity"
            | "verification_failed"
            | "superseded_by_winner"
            | "generation_fenced"
    ) {
        return error_response("invalid_dead_reason", "Unrecognized dead_reason", 400);
    }
    if payload.retry_count > MAX_MARK_DEAD_TELEMETRY_COUNTER
        || payload.http_429_count > MAX_MARK_DEAD_TELEMETRY_COUNTER
    {
        return error_response(
            "invalid_failure_telemetry",
            "retry_count and http_429_count must not exceed 1024",
            400,
        );
    }
    let Some(row) = load_attempt_row(database, attempt_id).await? else {
        return error_response("attempt_not_found", "Write attempt does not exist", 404);
    };
    let stmt = database
        .prepare(
            "UPDATE v2_write_attempts
                SET state = 'dead',
                    dead_at_ms = ?1,
                    dead_reason = ?2
              WHERE attempt_id = ?3
                AND state IN ('live_uploading', 'live_uploaded')",
        )
        .bind(&[
            value_u64(now_ms)?,
            value_string(&payload.dead_reason),
            value_string(attempt_id),
        ])?;
    let changes = match d1_compat::run_changes(&stmt).await {
        Ok(changes) => changes,
        Err(err) => return Ok(d1_mutation_error(&err)),
    };
    if changes == 0 {
        return error_response(
            "invalid_attempt_transition",
            "Attempt is already terminal",
            409,
        );
    }

    if let Ok(log) = AttemptTransitionLog::new(
        attempt_id,
        row.generation_seq,
        None,
        &row.logical_object_id,
        PipelineStage::Commit,
        StageOutcome::Abandoned,
        Some(&payload.dead_reason),
        now_ms,
    ) {
        let _ = observability::emit_cf_attempt_transition(env, &log);
    }
    // R4-M6: Record abandoned stage telemetry whenever ANY failure counter
    // (abandoned_bytes, retry_count, or http_429_count) is non-zero so
    // zero-byte throttled failures remain visible in tuning diagnostics rollups.
    if payload.abandoned_bytes > 0 || payload.retry_count > 0 || payload.http_429_count > 0 {
        let point = AnalyticsEngineStagePoint {
            stage: PipelineStage::Commit,
            sink: payload.sink.unwrap_or_else(|| row.winner_scope_id.clone()),
            outcome: StageOutcome::Abandoned,
            bytes_in: payload.abandoned_bytes,
            bytes_out: 0,
            wall_ms: 0,
            part_count: 0,
            retry_count: u64::from(payload.retry_count),
            http_429_count: u64::from(payload.http_429_count),
            abandoned_bytes: payload.abandoned_bytes,
        };
        let _ = observability::record_cf_stage_point(env, &point);
    }

    json_response(
        &json!({
            "attempt_id": attempt_id,
            "state": "dead",
            "dead_reason": payload.dead_reason,
            "dead_at_ms": now_ms,
        }),
        200,
    )
}

async fn create_attempt_pin(
    request: &mut Request,
    database: &D1Database,
    attempt_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let payload: CreateAttemptPinRequest = match read_json_body(request).await {
        Ok(p) => p,
        Err(resp) => return Ok(resp),
    };
    if !valid_colon_control_id(&payload.pin_id)
        || !valid_non_empty_text(&payload.holder_id, 128)
        || !matches!(
            payload.pin_kind.as_str(),
            "pending_generation" | "copy_lease" | "adoption" | "signer" | "admission"
        )
    {
        return error_response(
            "invalid_pin_request",
            "Invalid pin_id, pin_kind, or holder_id",
            400,
        );
    }
    let stmt = database
        .prepare(
            "INSERT INTO v2_attempt_pins (pin_id, attempt_id, pin_kind, holder_id, created_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .bind(&[
            value_string(&payload.pin_id),
            value_string(attempt_id),
            value_string(&payload.pin_kind),
            value_string(&payload.holder_id),
            value_u64(now_ms)?,
        ])?;
    if let Err(err) = d1_compat::run_changes(&stmt).await {
        return Ok(d1_mutation_error(&err));
    }
    json_response(
        &json!({
            "pin_id": payload.pin_id,
            "attempt_id": attempt_id,
            "pin_kind": payload.pin_kind,
            "holder_id": payload.holder_id,
            "created_at_ms": now_ms,
        }),
        201,
    )
}

async fn release_attempt_pin(database: &D1Database, pin_id: &str, now_ms: u64) -> Result<Response> {
    let stmt = database
        .prepare(
            "UPDATE v2_attempt_pins
                SET released_at_ms = ?1
              WHERE pin_id = ?2
                AND released_at_ms IS NULL",
        )
        .bind(&[value_u64(now_ms)?, value_string(pin_id)])?;
    let changes = match d1_compat::run_changes(&stmt).await {
        Ok(changes) => changes,
        Err(err) => return Ok(d1_mutation_error(&err)),
    };
    if changes == 0 {
        return error_response(
            "pin_not_active",
            "Attempt pin does not exist or is already released",
            409,
        );
    }
    json_response(
        &json!({
            "pin_id": pin_id,
            "released_at_ms": now_ms,
        }),
        200,
    )
}

async fn get_gc_authority(database: &D1Database) -> Result<Response> {
    let authority = database
        .prepare(
            "SELECT gc_enabled, authority_epoch, reconciled_head_anchor_digest_hex,
                    reconciled_at_ms, updated_at_ms
               FROM v2_gc_authority_state
              WHERE singleton = 1",
        )
        .first::<GcAuthorityRow>(None)
        .await?;
    let hold_epoch = database
        .prepare("SELECT hold_epoch FROM control_hold_state WHERE singleton = 1")
        .first::<HoldEpochRow>(None)
        .await?
        .map_or(0, |r| r.hold_epoch);
    let open_sweeps = database
        .prepare(
            "SELECT COUNT(*) AS total FROM v2_gc_sweep_decisions WHERE state = 'sweep_authorized'",
        )
        .first::<CountRow>(None)
        .await?
        .map_or(0, |r| r.total);
    json_response(
        &json!({
            "authority": authority,
            "hold_epoch": hold_epoch,
            "open_sweep_decisions": open_sweeps,
        }),
        200,
    )
}

async fn update_gc_authority(
    request: &mut Request,
    database: &D1Database,
    now_ms: u64,
) -> Result<Response> {
    let payload: UpdateGcAuthorityRequest = match read_json_body(request).await {
        Ok(p) => p,
        Err(resp) => return Ok(resp),
    };
    if let Some(digest) = payload.reconciled_head_anchor_digest_hex.as_deref()
        && !valid_hex_sha256(digest)
    {
        return error_response(
            "invalid_anchor_digest",
            "reconciled_head_anchor_digest_hex must be 64 lowercase hex chars",
            400,
        );
    }
    let stmt = database
        .prepare(
            "UPDATE v2_gc_authority_state
                SET gc_enabled = ?1,
                    authority_epoch = ?2,
                    reconciled_head_anchor_digest_hex = ?3,
                    reconciled_at_ms = ?4,
                    updated_at_ms = ?5
              WHERE singleton = 1",
        )
        .bind(&[
            value_u64(u64::from(payload.gc_enabled))?,
            value_u64(payload.authority_epoch)?,
            value_opt_string(payload.reconciled_head_anchor_digest_hex.as_deref()),
            value_opt_u64(payload.reconciled_at_ms)?,
            value_u64(now_ms)?,
        ])?;
    if let Err(err) = d1_compat::run_changes(&stmt).await {
        return Ok(d1_mutation_error(&err));
    }
    get_gc_authority(database).await
}

async fn authorize_gc_sweep(
    request: &mut Request,
    env: &Env,
    database: &D1Database,
    now_ms: u64,
) -> Result<Response> {
    let payload: AuthorizeGcSweepRequest = match read_json_body(request).await {
        Ok(p) => p,
        Err(resp) => return Ok(resp),
    };
    if !valid_colon_control_id(&payload.decision_id) || !valid_attempt_id(&payload.attempt_id) {
        return error_response(
            "invalid_sweep_request",
            "decision_id or attempt_id is invalid",
            400,
        );
    }
    let Some(external_fence) = load_external_gc_authority_fence(env) else {
        return error_response(
            "gc_external_fence_unavailable",
            "Server-side out-of-D1 GC authority fence is not configured (G2/H2)",
            409,
        );
    };
    if !external_fence.gc_enabled {
        return error_response(
            "gc_suspended",
            "Server-side out-of-D1 GC authority fence has GC suspended",
            409,
        );
    }
    let Some(attempt) = load_attempt_row(database, &payload.attempt_id).await? else {
        return error_response("attempt_not_found", "Write attempt does not exist", 404);
    };
    let Some(authority) = database
        .prepare(
            "SELECT gc_enabled, authority_epoch, reconciled_head_anchor_digest_hex,
                    reconciled_at_ms, updated_at_ms
               FROM v2_gc_authority_state
              WHERE singleton = 1",
        )
        .first::<GcAuthorityRow>(None)
        .await?
    else {
        return error_response("gc_authority_missing", "GC authority state missing", 500);
    };
    if authority.gc_enabled != 1 || external_fence.authority_epoch != authority.authority_epoch {
        return error_response(
            "gc_authority_epoch_mismatch",
            "D1 GC authority state disagrees with server-side out-of-D1 external authority fence",
            409,
        );
    }
    let hold_epoch = database
        .prepare("SELECT hold_epoch FROM control_hold_state WHERE singleton = 1")
        .first::<HoldEpochRow>(None)
        .await?
        .map_or(0, |r| r.hold_epoch);

    let rescan_until_ms = payload
        .rescan_until_ms
        .max(attempt.late_write_window_ends_at_ms)
        .max(now_ms);
    let stmt = database
        .prepare(
            "INSERT INTO v2_gc_sweep_decisions (
                 decision_id, attempt_id, authority_epoch, hold_epoch,
                 bucket, physical_key, incarnation_id, state,
                 authorized_at_ms, rescan_until_ms, last_rescan_at_ms,
                 confirmed_at_ms, external_authority_nonce
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'sweep_authorized', ?8, ?9, NULL, NULL, ?10)",
        )
        .bind(&[
            value_string(&payload.decision_id),
            value_string(&attempt.attempt_id),
            value_u64(authority.authority_epoch)?,
            value_u64(hold_epoch)?,
            value_string(&attempt.bucket),
            value_string(&attempt.physical_key),
            value_string(&attempt.incarnation_id),
            value_u64(now_ms)?,
            value_u64(rescan_until_ms)?,
            value_string(&external_fence.authority_nonce),
        ])?;
    if let Err(err) = d1_compat::run_changes(&stmt).await {
        return Ok(d1_mutation_error(&err));
    }

    json_response(
        &json!({
            "decision_id": payload.decision_id,
            "attempt_id": attempt.attempt_id,
            "authority_epoch": authority.authority_epoch,
            "hold_epoch": hold_epoch,
            "state": "sweep_authorized",
            "authorized_at_ms": now_ms,
            "rescan_until_ms": rescan_until_ms,
        }),
        201,
    )
}

#[expect(
    clippy::too_many_lines,
    reason = "sweep confirmation loads server-side external fence, verifies live D1 snapshot, executes Worker R2 HEAD/delete verification, and commits guarded D1 update"
)]
async fn confirm_gc_sweep_absent(
    request: &mut Request,
    env: &Env,
    database: &D1Database,
    decision_id: &str,
    now_ms: u64,
) -> Result<Response> {
    let payload: ConfirmGcSweepAbsentRequest = match read_json_body(request).await {
        Ok(p) => p,
        Err(resp) => return Ok(resp),
    };
    let Some(external_fence) = load_external_gc_authority_fence(env) else {
        return error_response(
            "gc_external_fence_unavailable",
            "Server-side out-of-D1 GC authority fence is not configured (G2/H2)",
            409,
        );
    };
    let Some(decision) = database
        .prepare(
            "SELECT decision_id, attempt_id, authority_epoch, hold_epoch, bucket, physical_key,
                    incarnation_id, state, authorized_at_ms, rescan_until_ms,
                    last_rescan_at_ms, confirmed_at_ms, external_authority_nonce
               FROM v2_gc_sweep_decisions
              WHERE decision_id = ?1",
        )
        .bind(&[value_string(decision_id)])?
        .first::<SweepDecisionRow>(None)
        .await?
    else {
        return error_response(
            "sweep_decision_not_found",
            "GC sweep decision not found",
            404,
        );
    };
    let Some(authority) = database
        .prepare(
            "SELECT gc_enabled, authority_epoch, reconciled_head_anchor_digest_hex,
                    reconciled_at_ms, updated_at_ms
               FROM v2_gc_authority_state
              WHERE singleton = 1",
        )
        .first::<GcAuthorityRow>(None)
        .await?
    else {
        return error_response("gc_authority_missing", "GC authority state missing", 500);
    };
    let hold_epoch = database
        .prepare("SELECT hold_epoch FROM control_hold_state WHERE singleton = 1")
        .first::<HoldEpochRow>(None)
        .await?
        .map_or(0, |r| r.hold_epoch);
    let d1_now_ms = database
        .prepare("SELECT CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER) AS now_ms")
        .first::<LiveClockRow>(None)
        .await?
        .map_or(now_ms, |r| r.now_ms);

    let dead_unpinned = database
        .prepare(
            "SELECT COUNT(*) AS total
               FROM v2_write_attempts a
              WHERE a.attempt_id = ?1
                AND a.state = 'dead'
                AND NOT EXISTS (
                    SELECT 1 FROM v2_attempt_pins p
                     WHERE p.attempt_id = a.attempt_id AND p.released_at_ms IS NULL
                )",
        )
        .bind(&[value_string(&decision.attempt_id)])?
        .first::<CountRow>(None)
        .await?
        .is_some_and(|r| r.total == 1);

    let referenced = database
        .prepare(
            "SELECT (
                 EXISTS (SELECT 1 FROM v2_publication_winners w WHERE w.bucket = ?1 AND w.physical_key = ?2)
                 OR EXISTS (SELECT 1 FROM staging_copies sc WHERE sc.physical_key = ?2)
                 OR EXISTS (SELECT 1 FROM ingest_copy_deletions icd WHERE icd.physical_key = ?2)
                 OR EXISTS (SELECT 1 FROM v2_copy_active_references r WHERE r.physical_key = ?2 AND r.released_at_ms IS NULL)
                 OR EXISTS (SELECT 1 FROM artifact_copies ac WHERE ac.object_key = ?2 AND ac.verification_state != 'retired')
             ) AS total",
        )
        .bind(&[
            value_string(&decision.bucket),
            value_string(&decision.physical_key),
        ])?
        .first::<CountRow>(None)
        .await?
        .is_none_or(|r| r.total != 0);

    let job = GcSweepQueueJob {
        decision_id: decision.decision_id.clone(),
        attempt_id: decision.attempt_id.clone(),
        authority_epoch: decision.authority_epoch,
        hold_epoch: decision.hold_epoch,
        external_authority_nonce: decision.external_authority_nonce.unwrap_or_default(),
        bucket: decision.bucket.clone(),
        physical_key: decision.physical_key.clone(),
        incarnation_id: decision.incarnation_id.clone(),
        rescan_until_ms: decision.rescan_until_ms,
    };
    let d1_snapshot = LiveD1SweepSnapshot {
        gc_enabled: authority.gc_enabled == 1,
        authority_epoch: authority.authority_epoch,
        hold_epoch,
        decision_is_authorized_match: decision.state == "sweep_authorized",
        attempt_still_dead_and_unpinned: dead_unpinned,
        key_unreferenced_and_unpublished: !referenced,
        d1_now_ms,
    };
    let action = evaluate_gc_sweep_pre_delete(&job, &d1_snapshot, &external_fence);

    match action {
        GcSweepExecutionAction::DeleteAndConfirmFinalAbsence => {
            let Some(bucket) = resolve_bound_r2_bucket(env, &decision.bucket) else {
                return error_response(
                    "r2_bucket_binding_unavailable",
                    "Sweep R2 bucket is not bound on this Worker; cannot confirm object absence",
                    503,
                );
            };
            if bucket.head(&decision.physical_key).await?.is_some() {
                if payload.delete_if_present {
                    bucket.delete(&decision.physical_key).await?;
                    if bucket.head(&decision.physical_key).await?.is_some() {
                        return error_response(
                            "r2_object_still_present",
                            "Deleted R2 object remained visible to follow-up R2 HEAD",
                            409,
                        );
                    }
                } else {
                    return error_response(
                        "r2_object_still_present",
                        "R2 HEAD confirmed object still exists; refusing sweep_confirmed_absent",
                        409,
                    );
                }
            }

            let confirm_ms = d1_now_ms.max(decision.authorized_at_ms);
            let stmt = database
                .prepare(
                    "UPDATE v2_gc_sweep_decisions
                        SET state = 'sweep_confirmed_absent',
                            last_rescan_at_ms = ?1,
                            confirmed_at_ms = ?1
                      WHERE decision_id = ?2
                        AND state = 'sweep_authorized'",
                )
                .bind(&[value_u64(confirm_ms)?, value_string(decision_id)])?;
            if let Err(err) = d1_compat::run_changes(&stmt).await {
                return Ok(d1_mutation_error(&err));
            }
            let point = AnalyticsEngineStagePoint {
                stage: PipelineStage::GcSweep,
                sink: "r2_gc".to_owned(),
                outcome: StageOutcome::Succeeded,
                bytes_in: 0,
                bytes_out: 0,
                wall_ms: payload.wall_ms,
                part_count: 1,
                retry_count: 0,
                http_429_count: 0,
                abandoned_bytes: 0,
            };
            let _ = observability::record_cf_stage_point(env, &point);
            json_response(
                &json!({
                    "decision_id": decision_id,
                    "state": "sweep_confirmed_absent",
                    "action": "delete_and_confirm_final_absence",
                    "confirmed_at_ms": confirm_ms,
                }),
                200,
            )
        }
        GcSweepExecutionAction::DeleteAndRescanLater => {
            let rescan_ms = d1_now_ms.max(decision.authorized_at_ms);
            let stmt = database
                .prepare(
                    "UPDATE v2_gc_sweep_decisions
                        SET last_rescan_at_ms = ?1
                      WHERE decision_id = ?2
                        AND state = 'sweep_authorized'",
                )
                .bind(&[value_u64(rescan_ms)?, value_string(decision_id)])?;
            let _ = d1_compat::run_changes(&stmt).await;
            json_response(
                &json!({
                    "decision_id": decision_id,
                    "state": "sweep_authorized",
                    "action": "delete_and_rescan_later",
                    "last_rescan_at_ms": rescan_ms,
                    "rescan_until_ms": decision.rescan_until_ms,
                }),
                202,
            )
        }
        GcSweepExecutionAction::SupersedeStaleEpoch
        | GcSweepExecutionAction::SupersedeHoldOrStateDrift => {
            let stmt = database
                .prepare(
                    "UPDATE v2_gc_sweep_decisions
                        SET state = 'sweep_superseded'
                      WHERE decision_id = ?1
                        AND state = 'sweep_authorized'",
                )
                .bind(&[value_string(decision_id)])?;
            let _ = d1_compat::run_changes(&stmt).await;
            let reason = if action == GcSweepExecutionAction::SupersedeStaleEpoch {
                "supersede_stale_epoch"
            } else {
                "supersede_hold_or_state_drift"
            };
            json_response(
                &json!({
                    "decision_id": decision_id,
                    "state": "sweep_superseded",
                    "action": reason,
                }),
                409,
            )
        }
        GcSweepExecutionAction::SuspendedDrop => error_response(
            "gc_suspended",
            "GC is suspended on either D1 or server-side external authority fence",
            409,
        ),
    }
}

async fn supersede_gc_sweep(database: &D1Database, decision_id: &str) -> Result<Response> {
    let stmt = database
        .prepare(
            "UPDATE v2_gc_sweep_decisions
                SET state = 'sweep_superseded'
              WHERE decision_id = ?1
                AND state = 'sweep_authorized'",
        )
        .bind(&[value_string(decision_id)])?;
    let changes = match d1_compat::run_changes(&stmt).await {
        Ok(changes) => changes,
        Err(err) => return Ok(d1_mutation_error(&err)),
    };
    if changes == 0 {
        return error_response(
            "sweep_decision_not_open",
            "GC sweep decision does not exist or is already terminal",
            409,
        );
    }
    json_response(
        &json!({
            "decision_id": decision_id,
            "state": "sweep_superseded",
        }),
        200,
    )
}

/// Scoped evidence acceptance and exact staging transport for the independent
/// shadow lane. No shadow attempt is inserted into legacy publication/GC.
#[allow(
    dead_code,
    reason = "P2-06/07/08 consume the typed shadow publication interfaces"
)]
pub(crate) mod shadow {
    use super::*;
    use crate::cf_data_plane_ops_routes::shadow as authority;
    use crate::cf_v2_phase1_common::{invalid, shadow::canonical_digest};
    use crate::cf_v2_phase1_stage_results::shadow::StageReceipt;
    use carrack_cf_data_plane::attempt_grant::{
        AttemptGrantPayload, SignedAttemptGrant,
        shadow::{Content, Grant, Lease, R2Target, Work},
        signed_attempt_grant_digest_hex,
    };
    use carrack_cf_data_plane::crypto_seal_receipt::{
        SignedMetadataMarkerSealReceipt, verify_shadow_pack_seal_receipt,
    };
    use carrack_cf_data_plane::sink_receipt::{
        SignedMetadataMarkerCopyReceipt, verify_shadow_pack_copy_receipt,
    };
    use worker::d1::D1PreparedStatement;

    const PACK_COPY_EVIDENCE_SQL: &str = "INSERT INTO v2_shadow_sink_evidence
        VALUES(?2,?1,?15,?18,?16,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?17,?13,?14)";

    fn checked_grant(signed: &SignedAttemptGrant) -> Result<&Grant> {
        let AttemptGrantPayload::Shadow { grant } = &signed.payload else {
            return Err(invalid("Shadow capability required"));
        };
        Ok(grant)
    }

    /// Publication evidence is independently anchored to the signed digest
    /// and the same current attempt CAS as issuance.
    struct R2Evidence<'a> {
        target: &'a R2Target,
        etag: &'a str,
        bytes: u64,
        sha256: &'a str,
        receipt_digest: String,
        observed_at_ms: u64,
    }

    async fn exact_head(
        env: &Env,
        target: &R2Target,
        etag: &str,
        bytes: u64,
    ) -> Result<worker::Object> {
        let bucket = resolve_bound_r2_bucket(env, &target.bucket)
            .ok_or_else(|| invalid("Shadow bucket not bound"))?;
        let head = bucket
            .head(&target.key)
            .await?
            .ok_or_else(|| invalid("Shadow R2 object missing"))?;
        if head.etag().trim_matches('"') != etag || head.size() != bytes {
            return Err(invalid("Shadow R2 incarnation/geometry mismatch"));
        }
        Ok(head)
    }

    fn terminal_statements(
        db: &D1Database,
        signed: &SignedAttemptGrant,
        digest: &str,
        at: u64,
    ) -> Result<Vec<D1PreparedStatement>> {
        let grant = checked_grant(signed)?;
        Ok(vec![
            authority::reconciliation_statement(db,signed,digest,at)?,
            db.prepare("INSERT INTO v2_shadow_attempt_reconciliations VALUES(?1,?2,'verified',?3)")
                .bind(&[value_string(&grant.attempt.attempt_id),value_u64(at)?,value_string(digest)])?,
            db.prepare("UPDATE v2_shadow_attempts SET state='verified',terminal_at_ms=?2 WHERE attempt_id=?1 AND state='live'")
                .bind(&[value_string(&grant.attempt.attempt_id),value_u64(at)?])?,
        ])
    }

    async fn replayed_evidence(
        db: &D1Database,
        signed: &SignedAttemptGrant,
        digest: &str,
    ) -> Result<bool> {
        let g = checked_grant(signed)?;
        let binding = signed_attempt_grant_digest_hex(signed).map_err(invalid)?;
        let prior = db
            .prepare(
                "SELECT evidence_sha256_hex FROM v2_shadow_attempt_winners WHERE attempt_id=?1",
            )
            .bind(&[value_string(&g.attempt.attempt_id)])?
            .first::<String>(Some("evidence_sha256_hex"))
            .await?;
        let Some(prior) = prior else {
            return Ok(false);
        };
        if prior!=digest || db.prepare("SELECT 1 AS exact FROM v2_shadow_attempt_grants g
            JOIN v2_shadow_grant_reconciliations r USING(grant_id)
            WHERE g.grant_id=?1 AND g.attempt_id=?2 AND g.binding_sha256_hex=?3 AND r.evidence_sha256_hex=?4
              AND g.reservation_id=?5 AND g.attempt_set_revision=?6 AND g.grant_kind=?7")
            .bind(&[value_string(&g.attempt.grant_id),value_string(&g.attempt.attempt_id),value_string(&binding),
                value_string(digest),value_string(&g.scope.reservation_id),value_u64(g.attempt.attempt_set_revision)?,
                value_string(g.work.kind())])?
            .first::<u64>(Some("exact")).await?.is_none(){
            return Err(invalid("Conflicting shadow receipt replay"));
        }
        Ok(true)
    }

    async fn accept_r2(
        db: &D1Database,
        env: &Env,
        signed: &SignedAttemptGrant,
        e: R2Evidence<'_>,
        now: u64,
    ) -> Result<()> {
        if replayed_evidence(db, signed, &e.receipt_digest).await? {
            return Ok(());
        }
        if e.observed_at_ms > now {
            return Err(invalid("Future shadow R2 observation"));
        }
        authority::validate_returned_write(db, env, signed, now).await?;
        let g = checked_grant(signed)?;
        let head = exact_head(env, e.target, e.etag, e.bytes).await?;
        if head
            .checksum()
            .sha256
            .is_some_and(|hash| hex::encode(hash) != e.sha256)
            && g.work.staging().is_none()
        {
            return Err(invalid(
                "Shadow R2 checksum differs from signed seal evidence",
            ));
        }
        let stmt = db
            .prepare("INSERT INTO v2_shadow_r2_evidence VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)")
            .bind(&[
                value_string(&g.attempt.attempt_id),
                value_string(&e.target.bucket),
                value_string(&e.target.key),
                value_string(&e.target.incarnation_id),
                value_string(e.etag),
                value_u64(e.bytes)?,
                value_string(e.sha256),
                value_string(&e.receipt_digest),
                value_u64(e.observed_at_ms)?,
            ])?;
        let mut writes = terminal_statements(db, signed, &e.receipt_digest, e.observed_at_ms)?;
        writes.insert(1, stmt);
        let changes = d1_compat::batch_changes(db, writes).await?;
        // The attempt transition creates the immutable winner via trigger.
        // D1 reports those changes together with the single direct row.
        if changes.contains(&0) {
            return Err(invalid("Shadow attempt evidence CAS failed"));
        }
        Ok(())
    }

    /// Independently verify the frozen V4 seal receipt and exact ciphertext
    /// incarnation. The canonical receipt digest is the one P2-03 consumes.
    pub(crate) async fn accept_pack_seal(
        db: &D1Database,
        env: &Env,
        signed: &SignedAttemptGrant,
        receipt: &SignedCryptoSealReceipt,
        now: u64,
    ) -> Result<()> {
        verify_shadow_pack_seal_receipt(receipt, signed).map_err(invalid)?;
        let g = checked_grant(signed)?;
        let (Work::Seal { target, .. } | Work::RepairSeal { target, .. }) = &g.work else {
            return Err(invalid("Pack seal capability required"));
        };
        accept_r2(
            db,
            env,
            signed,
            R2Evidence {
                target,
                etag: &receipt.ciphertext_etag,
                bytes: receipt.encoded_bytes,
                sha256: &receipt.cipher_sha256_hex,
                receipt_digest: canonical_digest(receipt)?,
                observed_at_ms: receipt.sealed_at_ms,
            },
            now,
        )
        .await
    }

    /// Separate metadata-only seal evidence. No pack receipt can authorize it.
    pub(crate) async fn accept_marker_seal(
        db: &D1Database,
        env: &Env,
        signed: &SignedAttemptGrant,
        receipt: &SignedMetadataMarkerSealReceipt,
        now: u64,
    ) -> Result<()> {
        receipt.verify(signed).map_err(invalid)?;
        let g = checked_grant(signed)?;
        let Work::MarkerSeal { target, .. } = &g.work else {
            return Err(invalid("Marker seal capability required"));
        };
        accept_r2(
            db,
            env,
            signed,
            R2Evidence {
                target,
                etag: &receipt.ciphertext_etag,
                bytes: receipt.encoded_bytes,
                sha256: &receipt.cipher_sha256_hex,
                receipt_digest: canonical_digest(receipt)?,
                observed_at_ms: receipt.sealed_at_ms,
            },
            now,
        )
        .await
    }

    async fn accept_copy(
        db: &D1Database,
        env: &Env,
        signed: &SignedAttemptGrant,
        receipt: &SignedSinkVerificationReceipt,
        digest: &str,
        now: u64,
    ) -> Result<()> {
        if replayed_evidence(db, signed, digest).await? {
            return Ok(());
        }
        if receipt.verified_at_ms > now {
            return Err(invalid("Future shadow sink observation"));
        }
        authority::validate_returned_write(db, env, signed, now).await?;
        let g = checked_grant(signed)?;
        let Some((source, _)) = g.work.sink_copy() else {
            return Err(invalid("Copy capability required"));
        };
        let SinkProviderEvidence::GoogleDrive { identity } = &receipt.provider_evidence else {
            return Err(invalid("Google identity required"));
        };
        let revision = identity
            .head_revision_id
            .as_deref()
            .ok_or_else(|| invalid("Missing remote revision"))?;
        let gscope = &g.google;
        let mut v = vec![
            value_string(&g.scope.reservation_id),
            value_string(&g.attempt.attempt_id),
            value_string(&gscope.sink_id),
            value_string(&gscope.account_id),
            value_string(&gscope.endpoint_generation),
            value_u64(gscope.credential_revision)?,
            value_string(&identity.file_id),
            value_string(revision),
            value_string(&receipt.remote_parent_id),
            value_string(&receipt.remote_object_name),
            value_u64(receipt.encoded_bytes)?,
            value_string(&receipt.cipher_sha256_hex),
            value_string(digest),
            value_u64(receipt.verified_at_ms)?,
        ];
        let stmt = if g.is_marker() {
            db.prepare("INSERT INTO v2_shadow_marker_evidence VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)").bind(&v)?
        } else {
            v.extend([
                value_string(&g.plan.ordinal),
                value_string(&source.attempt_id),
                value_string(match receipt.verification_mode {
                    SinkVerificationMode::FullByobReadback => "full_readback",
                    SinkVerificationMode::LookupPlusEnvelopeRange => "checksum_plus_envelope",
                }),
                value_u64(g.attempt.attempt_set_revision)?,
            ]);
            db.prepare(PACK_COPY_EVIDENCE_SQL).bind(&v)?
        };
        let mut writes = terminal_statements(db, signed, digest, receipt.verified_at_ms)?;
        writes.push(stmt);
        let changes = d1_compat::batch_changes(db, writes).await?;
        if changes.contains(&0) {
            return Err(invalid("Shadow copy evidence CAS failed"));
        }
        Ok(())
    }

    /// Accept only the exact V4 final-copy evidence under its tracked grant.
    pub(crate) async fn accept_pack_copy(
        db: &D1Database,
        env: &Env,
        signed: &SignedAttemptGrant,
        receipt: &SignedSinkVerificationReceipt,
        now: u64,
    ) -> Result<()> {
        verify_shadow_pack_copy_receipt(receipt, signed).map_err(invalid)?;
        accept_copy(db, env, signed, receipt, &canonical_digest(receipt)?, now).await
    }

    /// Accept a committed create-only marker only after verified ciphertext
    /// and exact remote evidence; triggers also create its scrub schedule.
    pub(crate) async fn accept_marker_copy(
        db: &D1Database,
        env: &Env,
        signed: &SignedAttemptGrant,
        receipt: &SignedMetadataMarkerCopyReceipt,
        now: u64,
    ) -> Result<()> {
        receipt.verify(signed).map_err(invalid)?;
        accept_copy(
            db,
            env,
            signed,
            &receipt.marker_copy,
            &canonical_digest(receipt)?,
            now,
        )
        .await
    }

    // Staging URLs are never persisted. The existing immutable shadow
    // outbox records exactly what was authorized, including MPU identity,
    // bitwise checksums and finite request deadlines; no duplicate initiation.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Presign {
        shadow_grant: SignedAttemptGrant,
        payload: PresignExecutorStagingRequest,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Register {
        shadow_grant: SignedAttemptGrant,
        payload: RegisterUploadSession,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Complete {
        shadow_grant: SignedAttemptGrant,
        receipt: StageReceipt,
    }
    /// Exact independently verified marker staging evidence, not a pack
    /// stage result or generic task publication capability.
    #[derive(Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct MarkerStageReceipt {
        pub(crate) grant_sha256_hex: String,
        pub(crate) bucket: String,
        pub(crate) key: String,
        pub(crate) incarnation_id: String,
        pub(crate) etag: String,
        pub(crate) plaintext_bytes: u64,
        pub(crate) marker_sha256_hex: String,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct CompleteMarker {
        shadow_grant: SignedAttemptGrant,
        marker_receipt: MarkerStageReceipt,
    }

    #[derive(Deserialize)]
    struct IntentRow {
        request_sha256_hex: String,
        intent_json: String,
        created_at_ms: u64,
        deadline_ms: u64,
    }

    async fn stage_grant<'a>(
        db: &D1Database,
        env: &Env,
        signed: &'a SignedAttemptGrant,
        executor: &str,
        generation: u64,
        attempt: &str,
        now: u64,
    ) -> Result<(&'a Grant, &'a R2Target, &'a Lease)> {
        authority::validate_returned_write(db, env, signed, now).await?;
        let g = checked_grant(signed)?;
        let Some((target, lease)) = g.work.staging() else {
            return Err(invalid("Staging capability required"));
        };
        if g.attempt.attempt_id != attempt
            || lease.executor_id != executor
            || lease.executor_generation != generation
        {
            return Err(invalid(
                "Exact selected executor and staging attempt required",
            ));
        }
        Ok((g, target, lease))
    }

    async fn intent(db: &D1Database, g: &Grant, op: &str) -> Result<Option<IntentRow>> {
        db.prepare("SELECT request_sha256_hex,intent_json,created_at_ms,deadline_ms FROM v2_shadow_dispatch_outbox WHERE enrollment_id=?1 AND operation_id=?2")
            .bind(&[value_string(&g.scope.enrollment_id),value_string(op)])?.first(None).await
    }

    /// Add per-operation intent at the same exact live grant/lease predicate.
    async fn record_intent(
        db: &D1Database,
        signed: &SignedAttemptGrant,
        op: &str,
        value: &serde_json::Value,
        now: u64,
        expiry: u64,
    ) -> Result<(u64, u64)> {
        let g = checked_grant(signed)?;
        let json = serde_json::to_string(value)?;
        let digest = canonical_digest(value)?;
        if let Some(row) = intent(db, g, op).await? {
            if row.request_sha256_hex != digest
                || row.deadline_ms <= now
                || row.deadline_ms > signed.expires_at_ms
                || !authority::live_write(db, signed).await?
            {
                return Err(invalid("Conflicting or expired staging operation replay"));
            }
            return Ok((row.created_at_ms, row.deadline_ms));
        }
        let insert =
            authority::stage_intent_statement(db, signed, op, &digest, &json, now, expiry)?;
        if d1_compat::run_changes(&insert).await? == 0 {
            return Err(invalid("Staging operation lost live grant CAS"));
        }
        Ok((now, expiry))
    }

    async fn session(db: &D1Database, g: &Grant) -> Result<Option<UploadSession>> {
        let op = format!("stage-session:{}", g.attempt.attempt_id);
        let Some(row) = intent(db, g, &op).await? else {
            return Ok(None);
        };
        Ok(Some(serde_json::from_str(&row.intent_json)?))
    }

    fn stage_operation_id(g: &Grant, suffix: &str) -> String {
        format!("shadow-stage:{}:{suffix}", g.attempt.attempt_id)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exact finite multipart operations and durable scoped authorization"
    )]
    async fn presign(
        db: &D1Database,
        env: &Env,
        input: Presign,
        executor: &str,
        generation: u64,
        attempt: &str,
        now: u64,
    ) -> Result<Response> {
        let (g, _target, lease) = stage_grant(
            db,
            env,
            &input.shadow_grant,
            executor,
            generation,
            attempt,
            now,
        )
        .await?;
        let p = input.payload;
        if p.staging_pool_id != "apac-tokyo" {
            return Err(invalid("Exact shadow staging pool required"));
        }
        let issuer = V2StagingCredentialIssuer::from_env(env, &p.staging_pool_id)
            .ok_or_else(|| invalid("Shadow staging credentials unavailable"))?;
        let object = V2StagingTarget::AttemptObject {
            physical_root_slug: &g.scope.physical_root_slug,
            executor_id: &lease.executor_id,
            executor_generation: lease.executor_generation,
            attempt_id: attempt,
            object_name: &p.object_name,
        };
        let bounds = crate::r2_presigned_staging::AttemptPresignBounds::from_shadow_stage(
            &crate::cf_v2_phase1_common::Buckets::load(env)?.staging,
            &input.shadow_grant,
            SERVER_MAX_IN_FLIGHT_REQUEST_MS,
        )
        .map_err(invalid)?;
        let key =
            crate::r2_presigned_staging::resolve_target_object_key(issuer.pool_prefix(), object)
                .map_err(invalid)?;
        let expires = bounds
            .verify_and_clamp_expires_at_ms(
                issuer.bucket(),
                &key,
                now,
                now.saturating_add(p.requested_ttl_ms.unwrap_or(600_000).min(600_000)),
            )
            .map_err(invalid)?;
        let init_op = stage_operation_id(g, "init");
        let init = intent(db, g, &init_op).await?;
        let active_session = session(db, g).await?;
        let signed = &input.shadow_grant;
        let grant_digest = signed_attempt_grant_digest_hex(signed).map_err(invalid)?;
        let request_value = json!({"grant_sha256_hex":grant_digest,"operation":p.operation});
        let r = match p.operation {
            PresignStagingOperation::SinglePut {
                content_length,
                sha256_hex,
            } => {
                if content_length != g.plan.plaintext_bytes
                    || sha256_hex != g.plan.plaintext_sha256_hex
                    || active_session.is_some()
                {
                    return Err(invalid("Shadow single PUT disagrees with exact plan"));
                }
                let (at, until) =
                    record_intent(db, signed, &init_op, &request_value, now, expires).await?;
                issuer.presign_create_only_put_bounded(
                    object,
                    content_length,
                    Some(&sha256_hex),
                    at,
                    until,
                    &bounds,
                )
            }
            PresignStagingOperation::CreateMultipart => {
                if g.is_marker() || active_session.is_some() {
                    return Err(invalid(
                        "Shadow marker uses single PUT; duplicate MPU forbidden",
                    ));
                }
                let (at, until) =
                    record_intent(db, signed, &init_op, &request_value, now, expires).await?;
                issuer.presign_create_multipart_upload_bounded(object, at, until, &bounds)
            }
            PresignStagingOperation::UploadParts {
                upload_id,
                start_part,
                parts,
            } => {
                let session = active_session
                    .ok_or_else(|| invalid("Exact shadow upload session required"))?;
                if !wave_matches_session(&session, &upload_id, start_part, &parts) {
                    return Err(invalid(
                        "Shadow multipart wave disagrees with registered geometry",
                    ));
                }
                let mut replies = Vec::with_capacity(parts.len());
                for part in parts {
                    let op = stage_operation_id(g, &format!("part:{}", part.part_number));
                    let value =
                        json!({"grant_sha256_hex":grant_digest,"upload_id":upload_id,"part":part});
                    let (at, until) = record_intent(db, signed, &op, &value, now, expires).await?;
                    let url = issuer
                        .presign_upload_part_bounded(
                            object,
                            &upload_id,
                            part.part_number,
                            part.content_length,
                            None,
                            Some(&part.content_md5),
                            at,
                            until,
                            &bounds,
                        )
                        .map_err(invalid)?;
                    replies.push(json!({"part_number":part.part_number,"presigned":url}));
                }
                return json_response(
                    &json!({"attempt_id":attempt,"presigned_parts":replies}),
                    200,
                );
            }
            PresignStagingOperation::UploadPart { .. } => {
                return Err(invalid(
                    "Shadow multipart uses exact checksum-bound part waves",
                ));
            }
            PresignStagingOperation::CompleteMultipart { upload_id } => {
                let session = active_session
                    .ok_or_else(|| invalid("Exact shadow upload session required"))?;
                if session.upload_id != upload_id || init.is_none() {
                    return Err(invalid("Shadow MPU completion identity mismatch"));
                }
                for part in 1..=session.part_count {
                    if intent(db, g, &stage_operation_id(g, &format!("part:{part}")))
                        .await?
                        .is_none()
                    {
                        return Err(invalid("Shadow MPU part was not authorized"));
                    }
                }
                let (at, until) = record_intent(
                    db,
                    signed,
                    &stage_operation_id(g, "complete"),
                    &request_value,
                    now,
                    expires,
                )
                .await?;
                issuer.presign_complete_multipart_upload_bounded(
                    object, &upload_id, at, until, &bounds,
                )
            }
        }
        .map_err(invalid)?;
        json_response(&json!({"attempt_id":attempt,"presigned":r}), 200)
    }

    async fn register(
        db: &D1Database,
        env: &Env,
        input: Register,
        executor: &str,
        generation: u64,
        attempt: &str,
        now: u64,
    ) -> Result<Response> {
        let (g, _, _) = stage_grant(
            db,
            env,
            &input.shadow_grant,
            executor,
            generation,
            attempt,
            now,
        )
        .await?;
        let init = intent(db, g, &stage_operation_id(g, "init"))
            .await?
            .ok_or_else(|| invalid("No exact multipart initiation"))?;
        let doc: serde_json::Value = serde_json::from_str(&init.intent_json)?;
        if doc["operation"]["kind"] != "create_multipart" {
            return Err(invalid("Not a multipart-authorized attempt"));
        }
        let p = input.payload;
        if p.upload_id.is_empty()
            || p.upload_id.len() > 1024
            || p.upload_id.bytes().any(|b| b <= 0x20 || b == 0x7f)
            || !valid_part_geometry(p.part_size_bytes, p.part_count, g.plan.plaintext_bytes)
        {
            return Err(invalid(
                "Invalid shadow multipart session or exact geometry",
            ));
        }
        let row = UploadSession {
            upload_id: p.upload_id,
            part_size_bytes: p.part_size_bytes,
            part_count: p.part_count,
            expected_plaintext_bytes: g.plan.plaintext_bytes,
            expected_plaintext_sha256_hex: g.plan.plaintext_sha256_hex.clone(),
        };
        record_intent(
            db,
            &input.shadow_grant,
            &format!("stage-session:{attempt}"),
            &serde_json::to_value(&row)?,
            now,
            input.shadow_grant.expires_at_ms,
        )
        .await?;
        json_response(&serde_json::to_value(&row)?, 200)
    }

    async fn complete_marker(
        db: &D1Database,
        env: &Env,
        input: CompleteMarker,
        executor: &str,
        generation: u64,
        attempt: &str,
        now: u64,
    ) -> Result<Response> {
        let g = checked_grant(&input.shadow_grant)?;
        let Work::MarkerStage { target, lease } = &g.work else {
            return Err(invalid("Metadata stage capability required"));
        };
        let r = &input.marker_receipt;
        let digest = canonical_digest(r)?;
        if g.attempt.attempt_id != attempt
            || lease.executor_id != executor
            || lease.executor_generation != generation
            || r.grant_sha256_hex
                != signed_attempt_grant_digest_hex(&input.shadow_grant).map_err(invalid)?
            || r.bucket != target.bucket
            || r.key != target.key
            || r.incarnation_id != target.incarnation_id
            || r.plaintext_bytes != g.plan.plaintext_bytes
            || r.marker_sha256_hex != g.plan.plaintext_sha256_hex
        {
            return Err(invalid("Marker stage receipt scope mismatch"));
        }
        if !replayed_evidence(db, &input.shadow_grant, &digest).await? {
            stage_grant(
                db,
                env,
                &input.shadow_grant,
                executor,
                generation,
                attempt,
                now,
            )
            .await?;
            let init = intent(db, g, &stage_operation_id(g, "init"))
                .await?
                .ok_or_else(|| invalid("No marker stage authorization"))?;
            let doc: serde_json::Value = serde_json::from_str(&init.intent_json)?;
            if doc["operation"]["kind"] != "single_put" {
                return Err(invalid("Metadata stage requires single PUT"));
            }
            let head = exact_head(env, target, &r.etag, r.plaintext_bytes).await?;
            if head.checksum().sha256.map(hex::encode).as_deref()
                != Some(r.marker_sha256_hex.as_str())
            {
                return Err(invalid("Metadata stage checksum mismatch"));
            }
            let observed = worker::Date::now().as_millis();
            accept_r2(
                db,
                env,
                &input.shadow_grant,
                R2Evidence {
                    target,
                    etag: &r.etag,
                    bytes: r.plaintext_bytes,
                    sha256: &r.marker_sha256_hex,
                    receipt_digest: digest,
                    observed_at_ms: observed,
                },
                observed,
            )
            .await?;
        }
        json_response(&serde_json::to_value(r)?, 200)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exact tracked stage receipt and independently hashed R2 acceptance"
    )]
    async fn complete(
        db: &D1Database,
        env: &Env,
        input: Complete,
        executor: &str,
        generation: u64,
        attempt: &str,
        now: u64,
    ) -> Result<Response> {
        let g = checked_grant(&input.shadow_grant)?;
        if let Work::Stage { lease, .. } | Work::RepairStage { lease, .. } = &g.work
            && g.attempt.attempt_id == attempt
            && lease.executor_id == executor
            && lease.executor_generation == generation
            && replayed_evidence(db, &input.shadow_grant, &canonical_digest(&input.receipt)?)
                .await?
        {
            return json_response(&serde_json::to_value(&input.receipt)?, 200);
        }
        let (g, target, _) = stage_grant(
            db,
            env,
            &input.shadow_grant,
            executor,
            generation,
            attempt,
            now,
        )
        .await?;
        let Content::Pack {
            frame_manifest_digest_hex,
            ..
        } = &g.plan.content
        else {
            return Err(invalid("Pack staging receipt requires V4 pack capability"));
        };
        let r = &input.receipt;
        let digest = signed_attempt_grant_digest_hex(&input.shadow_grant).map_err(invalid)?;
        let init = intent(db, g, &stage_operation_id(g, "init"))
            .await?
            .ok_or_else(|| invalid("No shadow staging authorization"))?;
        let multipart = session(db, g).await?;
        let max_ops = multipart
            .as_ref()
            .map_or(1, |s| u64::from(s.part_count) + 2);
        let doc: serde_json::Value = serde_json::from_str(&init.intent_json)?;
        if r.grant_id != g.attempt.grant_id
            || r.grant_revision != g.attempt.grant_revision
            || r.grant_binding_sha256_hex != digest
            || r.bucket != target.bucket
            || r.key != target.key
            || r.incarnation_id != target.incarnation_id
            || r.pack_bytes != g.plan.plaintext_bytes
            || r.pack_sha256 != g.plan.plaintext_sha256_hex
            || r.frame_manifest_digest_hex != *frame_manifest_digest_hex
            || !(1..=max_ops).contains(&r.r2_class_a_ops_attempted)
            || (multipart.is_none() && doc["operation"]["kind"] != "single_put")
            || (multipart.is_some()
                && intent(db, g, &stage_operation_id(g, "complete"))
                    .await?
                    .is_none())
        {
            return Err(invalid(
                "Shadow staging receipt disagrees with frozen stage authorization",
            ));
        }
        let bucket = resolve_bound_r2_bucket(env, &target.bucket)
            .ok_or_else(|| invalid("Shadow staging bucket unavailable"))?;
        let head = exact_head(env, target, &r.etag, r.pack_bytes).await?;
        if multipart.is_none() {
            if head.checksum().sha256.map(hex::encode).as_deref() != Some(r.pack_sha256.as_str()) {
                return Err(invalid("Shadow single PUT checksum required"));
            }
        } else {
            let obj = bucket
                .get(&target.key)
                .only_if(worker::Conditional {
                    etag_matches: Some(r.etag.clone()),
                    ..Default::default()
                })
                .execute()
                .await?
                .ok_or_else(|| invalid("Shadow staged multipart missing"))?;
            if obj.size() != r.pack_bytes || obj.etag().trim_matches('"') != r.etag {
                return Err(invalid("Shadow staged multipart incarnation mismatch"));
            }
            let body = obj
                .body()
                .ok_or_else(|| invalid("Shadow staged multipart body missing"))?;
            if hash_exact_staging_body(body, r.pack_bytes, input.shadow_grant.expires_at_ms).await?
                != r.pack_sha256
            {
                return Err(invalid("Shadow multipart whole digest mismatch"));
            }
        }
        let observed = worker::Date::now().as_millis();
        accept_r2(
            db,
            env,
            &input.shadow_grant,
            R2Evidence {
                target,
                etag: &r.etag,
                bytes: r.pack_bytes,
                sha256: &r.pack_sha256,
                receipt_digest: canonical_digest(r)?,
                observed_at_ms: observed,
            },
            observed,
        )
        .await?;
        json_response(&serde_json::to_value(r)?, 200)
    }

    /// Executor-authenticated existing staging routes recognize only the
    /// separate closed shadow request shape, never fall back on legacy state.
    pub(super) async fn handle(
        db: &D1Database,
        env: &Env,
        route: ExecutorCfStagingRoute<'_>,
        body: &str,
        executor: &str,
        generation: u64,
        now: u64,
    ) -> Result<Option<Response>> {
        let parsed: serde_json::Value = match serde_json::from_str(body) {
            Ok(v) => v,
            Err(_) => return Ok(None),
        };
        if parsed.get("shadow_grant").is_none() {
            return Ok(None);
        }
        let response = match route {
            ExecutorCfStagingRoute::PresignAttempt { attempt_id, .. } => {
                presign(
                    db,
                    env,
                    serde_json::from_value(parsed)?,
                    executor,
                    generation,
                    attempt_id,
                    now,
                )
                .await
            }
            ExecutorCfStagingRoute::RegisterUploadSession { attempt_id, .. } => {
                register(
                    db,
                    env,
                    serde_json::from_value(parsed)?,
                    executor,
                    generation,
                    attempt_id,
                    now,
                )
                .await
            }
            ExecutorCfStagingRoute::CompleteUpload { attempt_id, .. } => {
                if parsed.get("marker_receipt").is_some() {
                    complete_marker(
                        db,
                        env,
                        serde_json::from_value(parsed)?,
                        executor,
                        generation,
                        attempt_id,
                        now,
                    )
                    .await
                } else {
                    complete(
                        db,
                        env,
                        serde_json::from_value(parsed)?,
                        executor,
                        generation,
                        attempt_id,
                        now,
                    )
                    .await
                }
            }
            _ => error_response(
                "wrong_shadow_operation",
                "Shadow attempts are created/reconciled by Control",
                403,
            ),
        };
        match response {
            Ok(r) => Ok(Some(r)),
            Err(_) => error_response(
                "shadow_stage_rejected",
                "Exact live shadow stage scope and operation required; reconcile on uncertainty",
                409,
            )
            .map(Some),
        }
    }

    #[cfg(test)]
    #[test]
    fn shadow_pack_copy_evidence_sql_fixture_export() {
        if let Ok(path) = std::env::var("CARRACK_SHADOW_LOCAL_COPY_SQL_FIXTURE") {
            std::fs::write(path, PACK_COPY_EVIDENCE_SQL).unwrap();
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn non_canary_production_presign_stays_closed() {
        assert!(!staging_presign_scope_allowed("hl-main", false));
        assert!(!staging_presign_scope_allowed("another-v2-dataset", false));
        assert!(staging_presign_scope_allowed(CANARY_ID, false));
        assert!(staging_presign_scope_allowed("local-fixture", true));
    }

    #[test]
    fn canary_wave_geometry_uses_the_registered_final_tail() {
        let session = UploadSession {
            upload_id: "u1".into(),
            part_size_bytes: 32 << 20,
            part_count: 12,
            expected_plaintext_bytes: 11 * (32 << 20) + 987,
            expected_plaintext_sha256_hex: "ab".repeat(32),
        };
        let part = |part_number, length| StagingUploadPart {
            part_number,
            content_length: length,
            sha256_hex: "ab".repeat(32),
            content_md5: "AAAAAAAAAAAAAAAAAAAAAA==".into(),
        };
        let first = (1..=8).map(|n| part(n, 32 << 20)).collect::<Vec<_>>();
        let final_wave = vec![
            part(9, 32 << 20),
            part(10, 32 << 20),
            part(11, 32 << 20),
            part(12, 987),
        ];
        assert!(wave_matches_session(&session, "u1", Some(1), &first));
        assert!(wave_matches_session(&session, "u1", Some(9), &final_wave));
        assert!(!wave_matches_session(&session, "u2", Some(9), &final_wave));
        assert!(!wave_matches_session(
            &session,
            "u1",
            Some(1),
            &[part(1, 987)]
        ));
        assert!(!wave_matches_session(
            &session,
            "u1",
            Some(9),
            &[part(9, 987)]
        ));
        assert!(!wave_matches_session(
            &session,
            "u1",
            Some(12),
            &[part(12, 32 << 20)]
        ));
        assert!(!wave_matches_session(
            &session,
            "u1",
            Some(13),
            &[part(13, 1)]
        ));
    }

    use super::*;
    use crate::sink_byte_movers::{AliyunRemoteIdentity, GoogleDriveRemoteIdentity};
    use p256::ecdsa::SigningKey;

    #[test]
    fn staging_batch_caps_part_count_and_checks_contiguous_uniform_geometry() {
        let part = |part_number, content_length| StagingUploadPart {
            part_number,
            content_length,
            sha256_hex: "5".repeat(64),
            content_md5: "AAAAAAAAAAAAAAAAAAAAAA==".to_owned(),
        };
        assert!(valid_staging_part_batch(&[
            part(1, MIN_BATCH_PART_BYTES),
            part(2, 1)
        ]));
        assert!(!valid_staging_part_batch(&[
            part(1, MIN_BATCH_PART_BYTES),
            part(1, 1)
        ]));
        assert!(!valid_staging_part_batch(&[
            part(1, MIN_BATCH_PART_BYTES - 1),
            part(2, 1)
        ]));
        assert!(!valid_staging_part_batch(&[
            part(1, MIN_BATCH_PART_BYTES),
            part(2, MIN_BATCH_PART_BYTES + 1)
        ]));
        assert!(!valid_staging_part_batch(&[part(1, 1 << 30), part(2, 1)]));
        assert!(!valid_staging_part_batch(&[part(1, 0)]));
        assert!(!valid_staging_part_batch(&[]));
        assert!(!valid_staging_part_batch(
            &(1..=9)
                .map(|number| part(number, MIN_BATCH_PART_BYTES))
                .collect::<Vec<_>>()
        ));
    }

    #[test]
    fn executor_staging_ownership_binds_exact_executor_generation_and_attempt() {
        let row = WriteAttemptRow {
            attempt_id: "att-01".to_owned(),
            attempt_kind: "client_staging_upload".to_owned(),
            dataset_id: "hl-main".to_owned(),
            task_id: Some("task-1".to_owned()),
            artifact_id: None,
            artifact_copy_id: None,
            generation_seq: 1,
            winner_scope_id: "staging".to_owned(),
            logical_object_id: "pack-1".to_owned(),
            repair_seq: 0,
            plan_binding_digest_hex: "a".repeat(64),
            bucket: "bkt-stage".to_owned(),
            physical_key: "v2/datasets/hl-main/ingest/hawk/3/attempts/att-01/pack.carrpk"
                .to_owned(),
            incarnation_id: "inc-1".to_owned(),
            state: "live_uploading".to_owned(),
            created_at_ms: 1000,
            upload_deadline_ms: 2000,
            publication_deadline_ms: 3000,
            late_write_window_ends_at_ms: 4000,
            uploaded_at_ms: None,
            published_at_ms: None,
            dead_at_ms: None,
            dead_reason: None,
            grant_ledger_epoch: 1,
        };
        assert!(executor_owns_staging_attempt(&row, "hawk", 3));
        assert!(!executor_owns_staging_attempt(&row, "hawk", 2));
        assert!(!executor_owns_staging_attempt(&row, "other", 3));
    }

    #[test]
    fn server_staging_deadlines_default_to_one_day_clamped_by_task_deadline_and_g4_tail() {
        // Active 10-minute heartbeat lease with a 2-day task deadline defaults to a full 1-day upload window.
        let now = 10_000;
        let lease_exp = now + 600_000;
        let task_dl = now + 2 * 86_400_000;
        let d = derive_server_staging_deadlines(now, lease_exp, task_dl, None)
            .expect("1-day default upload window");
        assert_eq!(d.upload_deadline_ms, now + 86_400_000);
        assert_eq!(
            d.publication_deadline_ms,
            d.upload_deadline_ms + SERVER_PUBLICATION_GRACE_MS
        );
        assert_eq!(
            d.late_write_window_ends_at_ms,
            d.publication_deadline_ms + SERVER_LATE_WRITE_TAIL_MS
        );
        assert!(
            d.late_write_window_ends_at_ms - d.upload_deadline_ms > SERVER_MAX_IN_FLIGHT_REQUEST_MS
        );

        // Task deadline shorter than 1 day clamps upload_deadline_ms to task_deadline_ms.
        let clamped = derive_server_staging_deadlines(now, lease_exp, 600_000, Some(99_999_999))
            .expect("clamped to task deadline");
        assert_eq!(clamped.upload_deadline_ms, 600_000);

        // Expired lease or too-short task deadline fails closed.
        assert!(derive_server_staging_deadlines(now, now, task_dl, None).is_err());
        assert!(derive_server_staging_deadlines(now, lease_exp, now + 5_000, None).is_err());
    }

    #[test]
    fn request_dtos_reject_caller_injected_fence_scope_and_in_flight_bounds() {
        assert!(
            serde_json::from_str::<ConfirmGcSweepAbsentRequest>(
                r#"{"external_fence":{"gc_enabled":true,"authority_epoch":1,"authority_nonce":"x"}}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<ConfirmGcSweepAbsentRequest>(
                r#"{"job_external_authority_nonce":"x"}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<PublishAttemptRequest>(
                r#"{"cipher_sha256_hex":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","encoded_bytes":100,"remote_file_id":"spoof"}"#
            )
            .is_err()
        );
        // Valid nested PresignExecutorStagingRequest operations MUST deserialize cleanly from JSON.
        let valid_single = format!(
            r#"{{"staging_pool_id":"pool","object_name":"p.carrpk","operation":{{"kind":"single_put","content_length":1024,"sha256_hex":"{}"}}}}"#,
            "a".repeat(64)
        );
        assert!(serde_json::from_str::<PresignExecutorStagingRequest>(&valid_single).is_ok());
        assert!(
            serde_json::from_str::<PresignExecutorStagingRequest>(
                r#"{"staging_pool_id":"pool","object_name":"p.carrpk","operation":{"kind":"create_multipart"}}"#
            )
            .is_ok()
        );
        let valid_part = format!(
            r#"{{"staging_pool_id":"pool","object_name":"p.carrpk","operation":{{"kind":"upload_part","upload_id":"up1","part_number":1,"content_length":1024,"sha256_hex":"{}"}}}}"#,
            "b".repeat(64)
        );
        assert!(serde_json::from_str::<PresignExecutorStagingRequest>(&valid_part).is_ok());
        assert!(
            serde_json::from_str::<PresignExecutorStagingRequest>(
                r#"{"staging_pool_id":"pool","object_name":"p.carrpk","operation":{"kind":"complete_multipart","upload_id":"up1"}}"#
            )
            .is_ok()
        );

        // Unknown fields (max_in_flight_request_ms) and missing sha256_hex MUST be rejected.
        assert!(
            serde_json::from_str::<PresignExecutorStagingRequest>(
                r#"{"staging_pool_id":"pool","object_name":"p.carrpk","max_in_flight_request_ms":1,"operation":{"kind":"create_multipart"}}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<PresignExecutorStagingRequest>(
                r#"{"staging_pool_id":"pool","object_name":"p.carrpk","operation":{"kind":"single_put","content_length":1024}}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<PresignExecutorStagingRequest>(
                r#"{"staging_pool_id":"pool","object_name":"p.carrpk","operation":{"kind":"upload_part","upload_id":"up1","part_number":1,"content_length":1024}}"#
            )
            .is_err()
        );
        // Executor staging creation MUST reject caller-supplied artifact_id (retention hold safety).
        let with_artifact_id = format!(
            r#"{{"attempt_id":"att-1","staging_pool_id":"pool","task_id":"task-1","artifact_id":"spoof","generation_seq":1,"winner_scope_id":"stage","logical_object_id":"obj-1","plan_binding_digest_hex":"{}","object_name":"p.carrpk","incarnation_id":"inc-1"}}"#,
            "c".repeat(64)
        );
        assert!(
            serde_json::from_str::<CreateExecutorStagingAttemptRequest>(&with_artifact_id).is_err()
        );
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exercises P-256 signed Byte-Mover receipts, tampering, scope isolation, no-revision rejection, and BYOB read-back hash tagging"
    )]
    #[test]
    fn signed_sink_verification_receipts_and_authoritative_scope_fail_closed() {
        let signing_key = SigningKey::from_slice(&[7_u8; 32]).expect("p256 key");
        let other_key = SigningKey::from_slice(&[9_u8; 32]).expect("other p256 key");
        let pinned_pubkey_hex =
            hex::encode(signing_key.verifying_key().to_sec1_point(true).as_bytes());

        let gdrive_tags = json!({
            "cf_provider_kind": "google_drive",
            "cf_drive_id": "my_drive",
            "cf_root_folder_id": "folder-carrack-root",
            "cf_object_prefix": "carrack-v2-",
            "cf_policy_allows_lookup_verify": "true",
            "cf_verifier_pubkey_hex": pinned_pubkey_hex
        })
        .to_string();
        let auth_scope = parse_authoritative_sink_scope_from_tags(
            "gdrive-main",
            "acct-gdrive",
            "eg-1",
            "active",
            &gdrive_tags,
        )
        .expect("valid active gdrive scope");
        assert!(auth_scope.policy_allows_lookup_verify);
        assert_eq!(
            auth_scope.pinned_verifier_pubkey_hex.as_deref(),
            Some(pinned_pubkey_hex.as_str())
        );

        assert_eq!(
            parse_authoritative_sink_scope_from_tags(
                "gdrive-main",
                "acct-gdrive",
                "eg-1",
                "draining",
                &gdrive_tags
            )
            .unwrap_err()
            .0,
            "sink_not_active"
        );

        let cipher_sha = "b".repeat(64);
        let row = WriteAttemptRow {
            attempt_id: "att-sink-1".to_owned(),
            attempt_kind: "sink_copy_verify".to_owned(),
            dataset_id: "hl-main".to_owned(),
            task_id: None,
            artifact_id: None,
            artifact_copy_id: None,
            generation_seq: 1,
            winner_scope_id: "gdrive-main".to_owned(),
            logical_object_id: "pack-1".to_owned(),
            repair_seq: 0,
            plan_binding_digest_hex: "a".repeat(64),
            bucket: "gdrive-main".to_owned(),
            physical_key: "carrack-v2-pack1-att-1.enc".to_owned(),
            incarnation_id: "inc-1".to_owned(),
            state: "live_uploaded".to_owned(),
            created_at_ms: 1000,
            upload_deadline_ms: 2000,
            publication_deadline_ms: 3000,
            late_write_window_ends_at_ms: 4000,
            uploaded_at_ms: Some(1500),
            published_at_ms: None,
            dead_at_ms: None,
            dead_reason: None,
            grant_ledger_epoch: 1,
        };
        let valid_identity = GoogleDriveRemoteIdentity {
            drive_id: "my_drive".to_owned(),
            file_id: "file-123".to_owned(),
            head_revision_id: Some("rev-1".to_owned()),
            sha256_checksum: Some(cipher_sha.clone()),
            size_bytes: 4096,
        };
        let grant_digest_hex = "d".repeat(64);
        let base_receipt = SignedSinkVerificationReceipt {
            attempt_id: "att-sink-1".to_owned(),
            dataset_id: "hl-main".to_owned(),
            generation_seq: 1,
            winner_scope_id: "gdrive-main".to_owned(),
            logical_object_id: "pack-1".to_owned(),
            repair_seq: 0,
            account_id: "acct-gdrive".to_owned(),
            grant_id: "grant-gdrive-1".to_owned(),
            grant_revision: 1,
            endpoint_generation: "eg-1".to_owned(),
            remote_parent_id: "folder-carrack-root".to_owned(),
            remote_object_name: "carrack-v2-pack1-att-1.enc".to_owned(),
            provider_evidence: SinkProviderEvidence::GoogleDrive {
                identity: valid_identity.clone(),
            },
            cipher_sha256_hex: cipher_sha.clone(),
            encoded_bytes: 4096,
            verification_mode: SinkVerificationMode::LookupPlusEnvelopeRange,
            readback_sha256_hex: None,
            verified_at_ms: 2000,
            attempt_grant_digest_hex: Some(grant_digest_hex.clone()),
            issuer_pubkey_hex: String::new(),
            signature_hex: String::new(),
        };

        let issued_gdrive_grant = IssuedAttemptGrantRow {
            grant_schema_version: 2,
            attempt_grant_digest_hex: grant_digest_hex.clone(),
            credential_grant_id: Some("grant-gdrive-1".to_owned()),
            credential_grant_revision: Some(1),
            issued_at_ms: 1500,
            grant_expires_at_ms: 2200,
        };

        // 1. Valid signed Google Drive V2 lookup receipt MUST round-trip cleanly through
        //    JSON serialization and PublishAttemptRequest deserialization, then verify!
        let ok_signed =
            sign_sink_verification_receipt(&signing_key, base_receipt.clone()).expect("sign");
        let publish_json = json!({
            "cipher_sha256_hex": cipher_sha,
            "encoded_bytes": 4096_u64,
            "sink_verification": ok_signed,
            "wall_ms": 12_u64
        })
        .to_string();
        let decoded_publish: PublishAttemptRequest =
            serde_json::from_str(&publish_json).expect("PublishAttemptRequest JSON round-trip");
        let decoded_receipt = decoded_publish
            .sink_verification
            .as_ref()
            .expect("decoded signed receipt");
        let resolved = verify_signed_sink_receipt_against_authoritative_scope(
            &row,
            &issued_gdrive_grant,
            &auth_scope,
            &pinned_pubkey_hex,
            decoded_receipt,
            &decoded_publish.cipher_sha256_hex,
            decoded_publish.encoded_bytes,
            2500,
        )
        .expect("valid signed gdrive receipt after JSON round-trip");
        assert_eq!(resolved.file_id.as_deref(), Some("file-123"));
        assert_eq!(resolved.revision_id.as_deref(), Some("rev-1"));
        assert_eq!(resolved.content_hash.as_deref(), Some(cipher_sha.as_str()));

        // R7-H5: A v1-downgraded Byte Mover receipt whose verified_at_ms meets or exceeds
        // the Control-issued attempt grant expiry (while still <= row.publication_deadline_ms)
        // MUST be rejected at publication!
        for late_ts in [2200_u64, 2400_u64] {
            let mut late_v1 = base_receipt.clone();
            late_v1.verified_at_ms = late_ts;
            let late_v1_signed =
                sign_sink_verification_receipt(&signing_key, late_v1).expect("sign");
            assert_eq!(
                verify_signed_sink_receipt_against_authoritative_scope(
                    &row,
                    &issued_gdrive_grant,
                    &auth_scope,
                    &pinned_pubkey_hex,
                    &late_v1_signed,
                    &cipher_sha,
                    4096,
                    2500,
                )
                .unwrap_err()
                .0,
                "sink_receipt_grant_expired"
            );
        }
        let mut wrong_grant = base_receipt.clone();
        wrong_grant.grant_id = "grant-other-99".to_owned();
        let wrong_grant_signed =
            sign_sink_verification_receipt(&signing_key, wrong_grant).expect("sign");
        assert_eq!(
            verify_signed_sink_receipt_against_authoritative_scope(
                &row,
                &issued_gdrive_grant,
                &auth_scope,
                &pinned_pubkey_hex,
                &wrong_grant_signed,
                &cipher_sha,
                4096,
                2500,
            )
            .unwrap_err()
            .0,
            "sink_receipt_grant_mismatch"
        );

        // 2. Tampering with any field after signing fails with 403 invalid_sink_verification_signature.
        let mut tampered = ok_signed.clone();
        tampered.remote_parent_id = "other-folder".to_owned();
        assert_eq!(
            verify_signed_sink_receipt_against_authoritative_scope(
                &row,
                &issued_gdrive_grant,
                &auth_scope,
                &pinned_pubkey_hex,
                &tampered,
                &cipher_sha,
                4096,
                2500,
            )
            .unwrap_err()
            .0,
            "invalid_sink_verification_signature"
        );

        // 3. Receipt signed by an untrusted key is rejected.
        let untrusted =
            sign_sink_verification_receipt(&other_key, base_receipt.clone()).expect("sign");
        assert_eq!(
            verify_signed_sink_receipt_against_authoritative_scope(
                &row,
                &issued_gdrive_grant,
                &auth_scope,
                &pinned_pubkey_hex,
                &untrusted,
                &cipher_sha,
                4096,
                2500,
            )
            .unwrap_err()
            .0,
            "invalid_sink_verification_signature"
        );

        // 4. Remote observed object name mismatching row.physical_key is rejected.
        let mut wrong_name = base_receipt.clone();
        wrong_name.remote_object_name = "carrack-v2-different.enc".to_owned();
        let wrong_name_signed =
            sign_sink_verification_receipt(&signing_key, wrong_name).expect("sign");
        assert_eq!(
            verify_signed_sink_receipt_against_authoritative_scope(
                &row,
                &issued_gdrive_grant,
                &auth_scope,
                &pinned_pubkey_hex,
                &wrong_name_signed,
                &cipher_sha,
                4096,
                2500,
            )
            .unwrap_err()
            .0,
            "sink_remote_object_name_mismatch"
        );

        // 5. Escaping D4.6 pinned parent folder fails closed.
        let mut wrong_folder = base_receipt.clone();
        wrong_folder.remote_parent_id = "root".to_owned();
        let wrong_folder_signed =
            sign_sink_verification_receipt(&signing_key, wrong_folder).expect("sign");
        assert_eq!(
            verify_signed_sink_receipt_against_authoritative_scope(
                &row,
                &issued_gdrive_grant,
                &auth_scope,
                &pinned_pubkey_hex,
                &wrong_folder_signed,
                &cipher_sha,
                4096,
                2500,
            )
            .unwrap_err()
            .0,
            "sink_scope_isolation_violation"
        );

        // 6. Missing head_revision_id is rejected up front (consistent with M6 trigger).
        let mut no_rev = base_receipt.clone();
        no_rev.provider_evidence = SinkProviderEvidence::GoogleDrive {
            identity: GoogleDriveRemoteIdentity {
                head_revision_id: None,
                ..valid_identity.clone()
            },
        };
        let no_rev_signed = sign_sink_verification_receipt(&signing_key, no_rev).expect("sign");
        assert_eq!(
            verify_signed_sink_receipt_against_authoritative_scope(
                &row,
                &issued_gdrive_grant,
                &auth_scope,
                &pinned_pubkey_hex,
                &no_rev_signed,
                &cipher_sha,
                4096,
                2500,
            )
            .unwrap_err()
            .0,
            "missing_remote_revision_id"
        );

        // 7. Missing Drive sha256Checksum refuses lookup mode, and under full BYOB read-back
        //    records explicit "byob_sha256:<digest>" (never masquerading as Drive's checksum).
        let mut no_sha_lookup = base_receipt.clone();
        no_sha_lookup.provider_evidence = SinkProviderEvidence::GoogleDrive {
            identity: GoogleDriveRemoteIdentity {
                sha256_checksum: None,
                ..valid_identity.clone()
            },
        };
        let no_sha_lookup_signed =
            sign_sink_verification_receipt(&signing_key, no_sha_lookup.clone()).expect("sign");
        assert_eq!(
            verify_signed_sink_receipt_against_authoritative_scope(
                &row,
                &issued_gdrive_grant,
                &auth_scope,
                &pinned_pubkey_hex,
                &no_sha_lookup_signed,
                &cipher_sha,
                4096,
                2500,
            )
            .unwrap_err()
            .0,
            "missing_full_byob_readback"
        );

        let mut no_sha_byob = no_sha_lookup;
        no_sha_byob.verification_mode = SinkVerificationMode::FullByobReadback;
        no_sha_byob.readback_sha256_hex = Some(cipher_sha.clone());
        let no_sha_byob_signed =
            sign_sink_verification_receipt(&signing_key, no_sha_byob).expect("sign");
        let resolved_byob = verify_signed_sink_receipt_against_authoritative_scope(
            &row,
            &issued_gdrive_grant,
            &auth_scope,
            &pinned_pubkey_hex,
            &no_sha_byob_signed,
            &cipher_sha,
            4096,
            2500,
        )
        .expect("signed full BYOB readback accepted");
        assert_eq!(
            resolved_byob.content_hash.as_deref(),
            Some(format!("byob_sha256:{cipher_sha}").as_str())
        );

        // 8. Aliyun receipt on a Google Drive sink fails with sink_provider_mismatch.
        let mut wrong_provider = base_receipt.clone();
        wrong_provider.verification_mode = SinkVerificationMode::FullByobReadback;
        wrong_provider.readback_sha256_hex = Some(cipher_sha.clone());
        wrong_provider.provider_evidence = SinkProviderEvidence::AliyunDrive {
            identity: AliyunRemoteIdentity {
                drive_id: "my_drive".to_owned(),
                file_id: "file-ali-1".to_owned(),
                revision_id: "rev-ali-1".to_owned(),
                content_hash_sha1: "c".repeat(40),
                size_bytes: 4096,
            },
        };
        let wrong_provider_signed =
            sign_sink_verification_receipt(&signing_key, wrong_provider).expect("sign");
        assert_eq!(
            verify_signed_sink_receipt_against_authoritative_scope(
                &row,
                &issued_gdrive_grant,
                &auth_scope,
                &pinned_pubkey_hex,
                &wrong_provider_signed,
                &cipher_sha,
                4096,
                2500,
            )
            .unwrap_err()
            .0,
            "sink_provider_mismatch"
        );

        // 9. Signed Aliyun receipt round-trips through JSON PublishAttemptRequest and verifies on an Aliyun sink!
        let aliyun_tags = json!({
            "cf_provider_kind": "aliyun_drive",
            "cf_drive_id": "ali-drive-1",
            "cf_root_folder_id": "folder-ali-root",
            "cf_object_prefix": "carrack-v2-",
            "cf_verifier_pubkey_hex": pinned_pubkey_hex
        })
        .to_string();
        let aliyun_scope = parse_authoritative_sink_scope_from_tags(
            "aliyun-main",
            "acct-aliyun",
            "eg-1",
            "active",
            &aliyun_tags,
        )
        .expect("valid aliyun scope");
        let mut aliyun_row = row;
        aliyun_row.winner_scope_id = "aliyun-main".to_owned();
        aliyun_row.bucket = "aliyun-main".to_owned();
        let aliyun_grant_digest = "e".repeat(64);
        let issued_aliyun_grant = IssuedAttemptGrantRow {
            grant_schema_version: 2,
            attempt_grant_digest_hex: aliyun_grant_digest.clone(),
            credential_grant_id: Some("grant-aliyun-1".to_owned()),
            credential_grant_revision: Some(1),
            issued_at_ms: 1500,
            grant_expires_at_ms: 2200,
        };
        let aliyun_receipt = SignedSinkVerificationReceipt {
            attempt_id: aliyun_row.attempt_id.clone(),
            dataset_id: aliyun_row.dataset_id.clone(),
            generation_seq: 1,
            winner_scope_id: "aliyun-main".to_owned(),
            logical_object_id: "pack-1".to_owned(),
            repair_seq: 0,
            account_id: "acct-aliyun".to_owned(),
            grant_id: "grant-aliyun-1".to_owned(),
            grant_revision: 1,
            endpoint_generation: "eg-1".to_owned(),
            remote_parent_id: "folder-ali-root".to_owned(),
            remote_object_name: "carrack-v2-pack1-att-1.enc".to_owned(),
            provider_evidence: SinkProviderEvidence::AliyunDrive {
                identity: AliyunRemoteIdentity {
                    drive_id: "ali-drive-1".to_owned(),
                    file_id: "file-ali-1".to_owned(),
                    revision_id: "rev-ali-1".to_owned(),
                    content_hash_sha1: "c".repeat(40),
                    size_bytes: 4096,
                },
            },
            cipher_sha256_hex: cipher_sha.clone(),
            encoded_bytes: 4096,
            verification_mode: SinkVerificationMode::FullByobReadback,
            readback_sha256_hex: Some(cipher_sha.clone()),
            verified_at_ms: 2000,
            attempt_grant_digest_hex: Some(aliyun_grant_digest),
            issuer_pubkey_hex: String::new(),
            signature_hex: String::new(),
        };
        let aliyun_signed =
            sign_sink_verification_receipt(&signing_key, aliyun_receipt).expect("sign aliyun");
        let aliyun_publish_json = json!({
            "cipher_sha256_hex": cipher_sha,
            "encoded_bytes": 4096_u64,
            "sink_verification": aliyun_signed,
        })
        .to_string();
        let decoded_aliyun_publish: PublishAttemptRequest =
            serde_json::from_str(&aliyun_publish_json).expect("Aliyun PublishAttemptRequest JSON");
        let resolved_aliyun = verify_signed_sink_receipt_against_authoritative_scope(
            &aliyun_row,
            &issued_aliyun_grant,
            &aliyun_scope,
            &pinned_pubkey_hex,
            decoded_aliyun_publish
                .sink_verification
                .as_ref()
                .expect("decoded aliyun receipt"),
            &decoded_aliyun_publish.cipher_sha256_hex,
            decoded_aliyun_publish.encoded_bytes,
            2500,
        )
        .expect("valid signed aliyun receipt after JSON round-trip");
        assert_eq!(
            resolved_aliyun.content_hash.as_deref(),
            Some("c".repeat(40).as_str())
        );

        // R8-H2 + R9-H2: Post-cutover (`grant_ledger_epoch >= 1`) sink grants MUST reject
        // missing OR mismatched attempt_grant_digest_hex for BOTH v1 and v2 grants (preventing
        // unrecorded legacy v1 grants from inheriting a recorded grant's longer lifetime), AND
        // pre-migration (`grant_ledger_epoch == 0`) attempts MUST fail closed!
        let mut v1_no_digest_receipt = base_receipt.clone();
        v1_no_digest_receipt.attempt_grant_digest_hex = None;
        let v1_no_digest_signed =
            sign_sink_verification_receipt(&signing_key, v1_no_digest_receipt).expect("sign v1");
        assert_eq!(
            verify_signed_sink_receipt_against_authoritative_scope(
                &aliyun_row,
                &issued_gdrive_grant,
                &auth_scope,
                &pinned_pubkey_hex,
                &v1_no_digest_signed,
                &cipher_sha,
                4096,
                2500,
            )
            .unwrap_err()
            .0,
            "sink_bucket_scope_mismatch"
        );
        let mut gdrive_row = aliyun_row.clone();
        gdrive_row.winner_scope_id = "gdrive-main".to_owned();
        gdrive_row.bucket = "gdrive-main".to_owned();
        assert_eq!(
            verify_signed_sink_receipt_against_authoritative_scope(
                &gdrive_row,
                &issued_gdrive_grant,
                &auth_scope,
                &pinned_pubkey_hex,
                &v1_no_digest_signed,
                &cipher_sha,
                4096,
                2500,
            )
            .unwrap_err()
            .0,
            "sink_receipt_attempt_grant_digest_mismatch"
        );
        // R13-M7: Sink grants MUST carry `grant_schema_version >= 2`; reject v1 sink grant even
        // when the receipt is otherwise validly signed!
        let issued_gdrive_v1_grant = IssuedAttemptGrantRow {
            grant_schema_version: 1,
            ..issued_gdrive_grant.clone()
        };
        assert_eq!(
            verify_signed_sink_receipt_against_authoritative_scope(
                &gdrive_row,
                &issued_gdrive_v1_grant,
                &auth_scope,
                &pinned_pubkey_hex,
                &ok_signed,
                &cipher_sha,
                4096,
                2500,
            )
            .unwrap_err()
            .0,
            "grant_schema_version_unsupported"
        );
        // R13-H7: Removing `cf_verifier_pubkey_hex` from authoritative sink tags between grant
        // issuance and publication MUST fail closed with `sink_verifier_pubkey_not_pinned`!
        let mut unpinned_scope = auth_scope.clone();
        unpinned_scope.tags.remove("cf_verifier_pubkey_hex");
        unpinned_scope.pinned_verifier_pubkey_hex = None;
        assert_eq!(
            verify_signed_sink_receipt_against_authoritative_scope(
                &gdrive_row,
                &issued_gdrive_grant,
                &unpinned_scope,
                &pinned_pubkey_hex,
                &ok_signed,
                &cipher_sha,
                4096,
                2500,
            )
            .unwrap_err()
            .0,
            "sink_verifier_pubkey_not_pinned"
        );
        let mut wrong_digest_receipt = base_receipt.clone();
        wrong_digest_receipt.attempt_grant_digest_hex = Some("f".repeat(64));
        let wrong_digest_signed =
            sign_sink_verification_receipt(&signing_key, wrong_digest_receipt).expect("sign");
        assert_eq!(
            verify_signed_sink_receipt_against_authoritative_scope(
                &gdrive_row,
                &issued_gdrive_grant,
                &auth_scope,
                &pinned_pubkey_hex,
                &wrong_digest_signed,
                &cipher_sha,
                4096,
                2500,
            )
            .unwrap_err()
            .0,
            "sink_receipt_attempt_grant_digest_mismatch"
        );
        // R12-H2: Receipt signed with promoted credential grant_revision N+1 MUST be rejected
        // when the Control-issued attempt grant bound eligible credential grant_revision N!
        let mut bumped_rev_receipt = base_receipt.clone();
        bumped_rev_receipt.grant_revision = 2;
        let bumped_rev_signed =
            sign_sink_verification_receipt(&signing_key, bumped_rev_receipt).expect("sign");
        assert_eq!(
            verify_signed_sink_receipt_against_authoritative_scope(
                &gdrive_row,
                &issued_gdrive_grant,
                &auth_scope,
                &pinned_pubkey_hex,
                &bumped_rev_signed,
                &cipher_sha,
                4096,
                2500,
            )
            .unwrap_err()
            .0,
            "sink_receipt_grant_mismatch"
        );

        let mut pre_mig_row = gdrive_row.clone();
        pre_mig_row.grant_ledger_epoch = 0;
        assert_eq!(
            verify_signed_sink_receipt_against_authoritative_scope(
                &pre_mig_row,
                &issued_gdrive_grant,
                &auth_scope,
                &pinned_pubkey_hex,
                &ok_signed,
                &cipher_sha,
                4096,
                2500,
            )
            .unwrap_err()
            .0,
            "pre_migration_attempt_requires_fresh_id"
        );

        // R8-H3 + R9-H2: Crypto seal receipt grant verification rejects expired sealed_at_ms,
        // missing/mismatched attempt_grant_digest_hex on BOTH v1 and v2 grants, and pre-migration
        // attempts!
        let mut crypto_row = gdrive_row;
        crypto_row.attempt_kind = "crypto_seal_encrypt".to_owned();
        let crypto_digest = "7".repeat(64);
        let crypto_v1_grant = IssuedAttemptGrantRow {
            grant_schema_version: 1,
            attempt_grant_digest_hex: crypto_digest.clone(),
            credential_grant_id: None,
            credential_grant_revision: None,
            issued_at_ms: 1500,
            grant_expires_at_ms: 2200,
        };
        let crypto_v2_grant = IssuedAttemptGrantRow {
            grant_schema_version: 2,
            ..crypto_v1_grant.clone()
        };
        let mut crypto_receipt = SignedCryptoSealReceipt {
            attempt_id: crypto_row.attempt_id.clone(),
            archive_id: "arch/1".to_owned(),
            key_id: "0123456789abcdef".to_owned(),
            cutover_epoch: 1,
            ciphertext_bucket: "cipher-bkt".to_owned(),
            ciphertext_key: crypto_row.physical_key.clone(),
            ciphertext_etag: "etag-1".to_owned(),
            cipher_sha256_hex: cipher_sha.clone(),
            encoded_bytes: 4096,
            plaintext_sha256_hex: "a".repeat(64),
            plaintext_bytes: 4000,
            frame_manifest_digest_hex: "c".repeat(64),
            plan_binding_digest_hex: "a".repeat(64),
            member_count: 1,
            sealed_at_ms: 2000,
            attempt_grant_digest_hex: Some(crypto_digest),
            issuer_pubkey_hex: String::new(),
            signature_hex: String::new(),
        };
        assert!(
            verify_crypto_seal_receipt_against_issued_grant(
                &crypto_row,
                &crypto_v2_grant,
                &crypto_receipt,
                2500
            )
            .is_ok()
        );
        assert!(
            verify_crypto_seal_receipt_against_issued_grant(
                &crypto_row,
                &crypto_v1_grant,
                &crypto_receipt,
                2500
            )
            .is_ok()
        );
        // Late Crypto seal at/after grant expiry (while < publication_deadline_ms) MUST fail!
        let mut late_v1_seal = crypto_receipt.clone();
        late_v1_seal.sealed_at_ms = 2200;
        assert_eq!(
            verify_crypto_seal_receipt_against_issued_grant(
                &crypto_row,
                &crypto_v1_grant,
                &late_v1_seal,
                2500
            )
            .unwrap_err()
            .0,
            "crypto_receipt_grant_expired"
        );
        // R9-H2: BOTH v1 and v2 Crypto grants missing attempt_grant_digest_hex MUST fail!
        let mut missing_digest = crypto_receipt.clone();
        missing_digest.attempt_grant_digest_hex = None;
        assert_eq!(
            verify_crypto_seal_receipt_against_issued_grant(
                &crypto_row,
                &crypto_v1_grant,
                &missing_digest,
                2500
            )
            .unwrap_err()
            .0,
            "crypto_receipt_attempt_grant_digest_mismatch"
        );
        assert_eq!(
            verify_crypto_seal_receipt_against_issued_grant(
                &crypto_row,
                &crypto_v2_grant,
                &missing_digest,
                2500
            )
            .unwrap_err()
            .0,
            "crypto_receipt_attempt_grant_digest_mismatch"
        );
        // Pre-migration crypto attempt MUST fail!
        crypto_row.grant_ledger_epoch = 0;
        crypto_receipt.sealed_at_ms = 2000;
        assert_eq!(
            verify_crypto_seal_receipt_against_issued_grant(
                &crypto_row,
                &crypto_v2_grant,
                &crypto_receipt,
                2500
            )
            .unwrap_err()
            .0,
            "pre_migration_attempt_requires_fresh_id"
        );
    }

    #[test]
    fn migration_0120_atomically_caps_staging_attempts_per_task_at_32() {
        use rusqlite::{Connection, params};
        use std::fs;
        use std::path::Path;

        let conn = Connection::open_in_memory().expect("in-memory sqlite");
        conn.execute_batch("PRAGMA foreign_keys = ON;")
            .expect("enable foreign keys");
        let migrations_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
        let mut files: Vec<_> = fs::read_dir(&migrations_dir)
            .expect("read migrations")
            .filter_map(|e| e.ok().map(|entry| entry.path()))
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("sql"))
            .collect();
        files.sort();
        for file in files {
            let sql = fs::read_to_string(&file).expect("read sql");
            conn.execute_batch(&sql)
                .unwrap_or_else(|e| panic!("migration {} failed: {e}", file.display()));
        }

        let digest = "d".repeat(64);
        for idx in 0_u64..32 {
            let att_id = format!("att-cap-{idx:02}");
            let key = format!("v2/datasets/hl-cap/ingest/hawk/1/attempts/{att_id}/p.carrpk");
            let inc = format!("inc-cap-{idx:02}");
            let obj = format!("obj-cap-{idx:02}");
            conn.execute(
                "INSERT INTO v2_write_attempts (
                     attempt_id, attempt_kind, dataset_id, task_id, generation_seq,
                     winner_scope_id, logical_object_id, repair_seq, plan_binding_digest_hex,
                     bucket, physical_key, incarnation_id, state, created_at_ms,
                     upload_deadline_ms, publication_deadline_ms, late_write_window_ends_at_ms
                 ) VALUES (?1, 'client_staging_upload', 'hl-cap', 'task-cap-1', 1, 'stage',
                           ?2, 0, ?3, 'bkt-stage', ?4, ?5, 'live_uploading',
                           1000, 2000, 3000, 4000)",
                params![att_id, obj, digest, key, inc],
            )
            .expect("attempts 0..32 succeed");
        }

        // 33rd staging attempt for the same task MUST be rejected atomically by trigger!
        let err = conn
            .execute(
                "INSERT INTO v2_write_attempts (
                     attempt_id, attempt_kind, dataset_id, task_id, generation_seq,
                     winner_scope_id, logical_object_id, repair_seq, plan_binding_digest_hex,
                     bucket, physical_key, incarnation_id, state, created_at_ms,
                     upload_deadline_ms, publication_deadline_ms, late_write_window_ends_at_ms
                 ) VALUES ('att-cap-32', 'client_staging_upload', 'hl-cap', 'task-cap-1', 1, 'stage',
                           'obj-cap-32', 0, ?1, 'bkt-stage',
                           'v2/datasets/hl-cap/ingest/hawk/1/attempts/att-cap-32/p.carrpk',
                           'inc-cap-32', 'live_uploading', 1000, 2000, 3000, 4000)",
                params![digest],
            )
            .expect_err("33rd staging attempt for same task must be rejected by 0120 trigger");
        assert!(
            err.to_string().contains("at most 32 attempts per task"),
            "unexpected trigger error: {err}"
        );
    }

    #[test]
    fn d1_mutation_error_maps_no_replace_triggers_to_409_conflict() {
        assert_eq!(
            classify_d1_mutation_error_message(
                "D1_ERROR: attempt_already_exists_cannot_replace: SQLITE_CONSTRAINT"
            ),
            (409, "state_constraint_conflict")
        );
        assert_eq!(
            classify_d1_mutation_error_message(
                "D1_ERROR: publication_winner_already_exists: SQLITE_CONSTRAINT"
            ),
            (409, "state_constraint_conflict")
        );
        assert_eq!(
            classify_d1_mutation_error_message("D1_ERROR: database is locked"),
            (500, "d1_mutation_failed")
        );
    }
}
