//! Tier-1 AI-Safe Parameter Tuning HTTP routes, pre-D1 rate limiting, atomic
//! single-shard D1 persistence, live `dataset_tunable_configs` synchronization,
//! LKG rollback, freeze switch, and grant-minting loaders (`Migration 0122`).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use carrack_backup_contract::ai_tuning::jsonc::{
    MAX_TUNING_BUNDLE_JSONC_BYTES, parse_strict_jsonc_value,
};
use carrack_backup_contract::ai_tuning::shadow::{
    MAX_SHADOW_TUNING_BYTES, ShadowTuningAction, ShadowTuningChange, ShadowTuningFreezeChange,
    ShadowTuningTarget,
};
use carrack_backup_contract::ai_tuning::{
    DataPlaneTier1Tunables, DatasetPolicyEnvelopeContext, DatasetTier1Tunables, ParsedTier1Bundle,
    ScopeValidationContext, SinkTier1Tunables, TIER1_AUTONOMOUS_COOLDOWN_MS,
    TIER1_TUNING_BUNDLE_SCHEMA, Tier1ScopeConfig, Tier1ScopeKind, Tier1SinkProviderKind,
    canonical_bundle_digest_hex, parse_tier1_bundle_jsonc, tier1_kernel_bounds_descriptor,
    valid_printable_ascii, valid_scope_id, validate_tier1_bundle,
};
use carrack_backup_contract::dataset_policy::{
    APPLIED_TUNABLE_SCALARS_SCHEMA, AppliedTunableScalars, EffectiveDatasetPolicy,
    IngestFlushPolicy, TopologyLegPolicy, validate_applied_tunables_against_policy,
};
use carrack_backup_pack::carrenc1_max_plaintext_for_encoded_ceiling;
use futures_util::StreamExt as _;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use worker::d1::D1PreparedStatement;
use worker::{D1Database, Method, Request, Response, Result};

use crate::dataset_policy_support::{json_response, value_opt_string, value_string, value_u64};
use crate::http::{Tier1TuningRoute, error_response};

const DEFAULT_AUDIT_RETENTION_MS: u64 = 180 * 86_400_000;
const DEFAULT_REQUEST_IDEMPOTENCY_RETENTION_MS: u64 = 30 * 86_400_000;
const RATE_WINDOW_MS: u64 = 60_000;
const MAX_READ_PREVIEW_PER_MIN: u32 = 60;
const MAX_WRITE_PER_MIN: u32 = 20;
const MAX_EMERGENCY_OPERATOR_PER_MIN: u32 = 30;
const MAX_DIAGNOSTICS_AUDIT_ROWS: u64 = 20;
const DEFAULT_DIAGNOSTICS_SCOPE_LIMIT: u64 = 128;
const MAX_DIAGNOSTICS_SCOPE_LIMIT: u64 = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RateBucketKind {
    ReadOrPreview,
    TuningWrite,
    OperatorEmergency,
}

#[derive(Default)]
struct IsolateRateBucket {
    window_start_ms: u64,
    read_count: u32,
    write_count: u32,
    operator_emergency_count: u32,
}

impl IsolateRateBucket {
    fn admit(&mut self, now_ms: u64, kind: RateBucketKind) -> bool {
        if now_ms.saturating_sub(self.window_start_ms) >= RATE_WINDOW_MS {
            self.window_start_ms = now_ms;
            self.read_count = 0;
            self.write_count = 0;
            self.operator_emergency_count = 0;
        }
        match kind {
            RateBucketKind::ReadOrPreview => {
                if self.read_count >= MAX_READ_PREVIEW_PER_MIN {
                    return false;
                }
                self.read_count += 1;
                true
            }
            RateBucketKind::TuningWrite => {
                if self.write_count >= MAX_WRITE_PER_MIN {
                    return false;
                }
                self.write_count += 1;
                true
            }
            RateBucketKind::OperatorEmergency => {
                if self.operator_emergency_count >= MAX_EMERGENCY_OPERATOR_PER_MIN {
                    return false;
                }
                self.operator_emergency_count += 1;
                true
            }
        }
    }
}

thread_local! {
    static TUNING_RATE_BUCKET: RefCell<IsolateRateBucket> = RefCell::new(IsolateRateBucket::default());
    static SHADOW_TUNING_RATE_BUCKET: RefCell<IsolateRateBucket> = RefCell::new(IsolateRateBucket::default());
}

/// Enforces per-isolate token-bucket rate limiting **before the first D1 query**
/// so rejected requests issue zero billable D1 reads.
///
/// Operator emergency actions (`freeze`, `unfreeze`, and operator `rollback`)
/// use an isolated bucket so autonomous tuner traffic can never starve
/// emergency operator intervention (#25).
fn check_pre_d1_rate_limit(now_ms: u64, kind: RateBucketKind) -> bool {
    TUNING_RATE_BUCKET.with(|cell| cell.borrow_mut().admit(now_ms, kind))
}

fn current_wall_ms() -> u64 {
    worker::Date::now().as_millis()
}

fn sha256_hex_bytes(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn bounded_bundle_and_event_ids(
    action: &str,
    now_ms: u64,
    apply_request_id: &str,
) -> (String, String) {
    let req_hash = sha256_hex_bytes(apply_request_id.as_bytes());
    let short_hash = &req_hash[..24];
    let bundle_id = format!("bnd-{action}-{now_ms}-{short_hash}");
    let event_prefix = format!("evt-{now_ms}-{short_hash}");
    (bundle_id, event_prefix)
}

async fn read_bounded_utf8_body(
    request: &mut Request,
    max_bytes: usize,
) -> std::result::Result<String, Response> {
    let Ok(mut stream) = request.stream() else {
        return Err(
            error_response("invalid_body", "Could not open request body stream", 400)
                .unwrap_or_else(|_| Response::empty().expect("empty")),
        );
    };
    let mut bytes = Vec::new();
    while let Some(chunk_res) = stream.next().await {
        let Ok(chunk) = chunk_res else {
            return Err(
                error_response("invalid_body", "Failed reading request body stream", 400)
                    .unwrap_or_else(|_| Response::empty().expect("empty")),
            );
        };
        if bytes.len().saturating_add(chunk.len()) > max_bytes {
            return Err(error_response(
                "payload_too_large",
                &format!("Request body exceeds {max_bytes} bytes"),
                413,
            )
            .unwrap_or_else(|_| Response::empty().expect("empty")));
        }
        bytes.extend_from_slice(&chunk);
    }
    if bytes.is_empty() {
        return Err(
            error_response("empty_body", "Request body must not be empty", 400)
                .unwrap_or_else(|_| Response::empty().expect("empty")),
        );
    }
    String::from_utf8(bytes).map_err(|_| {
        error_response("invalid_utf8", "Request body must be valid UTF-8", 400)
            .unwrap_or_else(|_| Response::empty().expect("empty"))
    })
}

fn valid_request_id(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

#[derive(Deserialize)]
struct FreezeStateRow {
    frozen: u64,
    freeze_epoch: u64,
    crypto_grant_v2_enabled: u64,
    byte_mover_grant_v2_enabled: u64,
    updated_by: String,
    audit_reason: String,
    updated_at_ms: u64,
}

#[derive(Deserialize)]
struct ScopeRow {
    scope_kind: String,
    scope_id: String,
    config_revision: u64,
    active_tunables_json: String,
    active_digest_hex: String,
    lkg_revision: u64,
    lkg_tunables_json: String,
    lkg_digest_hex: String,
    baseline_tunables_json: String,
    baseline_digest_hex: String,
    policy_activation_seq: Option<u64>,
    policy_envelope_digest_hex: Option<String>,
    lkg_policy_activation_seq: Option<u64>,
    lkg_policy_envelope_digest_hex: Option<String>,
    baseline_policy_activation_seq: Option<u64>,
    baseline_policy_envelope_digest_hex: Option<String>,
    synced_tunable_revision: Option<u64>,
    observation_started_at_ms: u64,
    last_applied_at_ms: u64,
    last_applied_by: String,
    last_bundle_id: String,
    updated_at_ms: u64,
}

#[derive(Deserialize)]
struct TuningRequestRow {
    action: String,
    canonical_request_digest_hex: String,
    response_json: String,
}

#[derive(Deserialize, Serialize)]
struct AuditEventRow {
    event_id: String,
    bundle_id: String,
    apply_request_id: String,
    action: String,
    scope_kind: String,
    scope_id: String,
    prev_revision: u64,
    new_revision: u64,
    actor: String,
    reason: String,
    evidence_ref: Option<String>,
    freeze_epoch: u64,
    created_at_ms: u64,
}

#[derive(Deserialize, Serialize)]
struct LatestRollupSummary {
    rollup_id: String,
    cadence: String,
    window_end_ms: u64,
    verified_bytes: u64,
    cpu_ms_per_mib: f64,
    derived_usd_per_tib: f64,
    rate_429_ratio: f64,
    wasted_byte_ratio: f64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RollbackOrPromoteRequest {
    apply_request_id: String,
    #[serde(default)]
    expected_freeze_epoch: Option<u64>,
    reason: String,
    #[serde(default)]
    evidence_ref: Option<String>,
    scopes: Vec<RollbackScopeTarget>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RollbackScopeTarget {
    scope_kind: Tier1ScopeKind,
    scope_id: String,
    expected_revision: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FreezeMutationRequest {
    expected_freeze_epoch: u64,
    reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetWorkerCapabilitiesRequest {
    expected_freeze_epoch: u64,
    crypto_grant_v2_enabled: bool,
    byte_mover_grant_v2_enabled: bool,
    reason: String,
}

/// Decodes and cryptographically verifies a persisted `tier1_tuning_scopes`
/// JSON snapshot against its expected scope kind and canonical SHA-256 digest.
///
/// Fails closed on corrupt JSON, variant mismatch, or digest tampering (#21).
///
/// # Errors
///
/// Returns a Worker runtime error when the stored payload fails parsing or verification.
pub fn decode_verified_scope_config(
    raw_json: &str,
    expected_kind: Tier1ScopeKind,
    expected_digest_hex: &str,
    scope_id: &str,
) -> Result<Tier1ScopeConfig> {
    let parsed = serde_json::from_str::<Tier1ScopeConfig>(raw_json).map_err(|err| {
        worker::Error::RustError(format!(
            "corrupt tier1_tuning_scopes JSON for {}:{scope_id}: {err}",
            expected_kind.as_str()
        ))
    })?;
    if parsed.kind() != expected_kind {
        return Err(worker::Error::RustError(format!(
            "tier1_tuning_scopes kind mismatch for {}:{scope_id}: found {}",
            expected_kind.as_str(),
            parsed.kind().as_str()
        )));
    }
    let (_, computed_digest) = parsed.canonical_json_and_digest().map_err(|err| {
        worker::Error::RustError(format!(
            "failed canonicalizing stored tier1_tuning_scopes for {}:{scope_id}: {err}",
            expected_kind.as_str()
        ))
    })?;
    if computed_digest != expected_digest_hex {
        return Err(worker::Error::RustError(format!(
            "tier1_tuning_scopes digest mismatch for {}:{scope_id}",
            expected_kind.as_str()
        )));
    }
    Ok(parsed)
}

const SELECT_SCOPE_ROW_COLUMNS: &str =
    "scope_kind, scope_id, config_revision, active_tunables_json,
    active_digest_hex, lkg_revision, lkg_tunables_json, lkg_digest_hex,
    baseline_tunables_json, baseline_digest_hex,
    policy_activation_seq, policy_envelope_digest_hex,
    lkg_policy_activation_seq, lkg_policy_envelope_digest_hex,
    baseline_policy_activation_seq, baseline_policy_envelope_digest_hex,
    synced_tunable_revision, observation_started_at_ms,
    last_applied_at_ms, last_applied_by, last_bundle_id, updated_at_ms";

/// Single-query atomic snapshot pairing `tier1_tuning_freeze_state` capability
/// epoch/flags with the matching `tier1_tuning_scopes` revision & verified config
/// so grant issuance can never combine a stale scope override with a later
/// capability epoch (`R8-H6`).
pub(crate) const ATOMIC_GRANT_SNAPSHOT_SQL: &str = "SELECT f.freeze_epoch,
       f.crypto_grant_v2_enabled,
       f.byte_mover_grant_v2_enabled,
       COALESCE(s.config_revision, 0) AS scope_config_revision,
       s.active_tunables_json AS scope_active_tunables_json,
       s.active_digest_hex AS scope_active_digest_hex
  FROM tier1_tuning_freeze_state f
  LEFT JOIN tier1_tuning_scopes s
    ON s.scope_kind = ?1 AND s.scope_id = ?2
 WHERE f.singleton = 1";

#[derive(Deserialize)]
struct RawAtomicGrantSnapshotRow {
    freeze_epoch: u64,
    crypto_grant_v2_enabled: u64,
    byte_mover_grant_v2_enabled: u64,
    scope_config_revision: u64,
    scope_active_tunables_json: Option<String>,
    scope_active_digest_hex: Option<String>,
}

/// Verified atomic snapshot of D1 worker capability flags and one Tier-1 scope
/// used by Control grant issuance (`R8-H6`).
#[derive(Clone, Debug)]
pub(crate) struct AtomicTier1GrantSnapshot<T> {
    pub freeze_epoch: u64,
    pub d1_crypto_grant_v2_enabled: bool,
    pub d1_byte_mover_grant_v2_enabled: bool,
    pub scope_config_revision: u64,
    pub scope_config: Option<T>,
}

/// Loads `data_plane:global` and `tier1_tuning_freeze_state` in a single atomic
/// D1 `SQLite` read (`R8-H6`).
///
/// # Errors
///
/// Returns a Worker runtime error if D1 cannot be queried, the freeze singleton
/// is absent, or the stored scope JSON/digest is corrupt.
pub(crate) async fn load_atomic_data_plane_grant_snapshot(
    database: &D1Database,
) -> Result<AtomicTier1GrantSnapshot<DataPlaneTier1Tunables>> {
    let Some(raw) = database
        .prepare(ATOMIC_GRANT_SNAPSHOT_SQL)
        .bind(&[value_string("data_plane"), value_string("global")])?
        .first::<RawAtomicGrantSnapshotRow>(None)
        .await?
    else {
        return Err(worker::Error::RustError(
            "tier1_tuning_freeze_state singleton missing".to_owned(),
        ));
    };
    let scope_config = match (
        raw.scope_active_tunables_json.as_deref(),
        raw.scope_active_digest_hex.as_deref(),
    ) {
        (Some(json_str), Some(digest_hex)) => {
            let parsed = decode_verified_scope_config(
                json_str,
                Tier1ScopeKind::DataPlane,
                digest_hex,
                "global",
            )?;
            match parsed {
                Tier1ScopeConfig::DataPlane(cfg) => Some(cfg),
                _ => {
                    return Err(worker::Error::RustError(
                        "corrupt data_plane:global tier1_tuning_scopes variant".to_owned(),
                    ));
                }
            }
        }
        (None, None) => None,
        _ => {
            return Err(worker::Error::RustError(
                "corrupt data_plane:global tier1_tuning_scopes null column".to_owned(),
            ));
        }
    };
    Ok(AtomicTier1GrantSnapshot {
        freeze_epoch: raw.freeze_epoch,
        d1_crypto_grant_v2_enabled: raw.crypto_grant_v2_enabled != 0,
        d1_byte_mover_grant_v2_enabled: raw.byte_mover_grant_v2_enabled != 0,
        scope_config_revision: raw.scope_config_revision,
        scope_config,
    })
}

/// Loads `sink:<sink_id>` and `tier1_tuning_freeze_state` in a single atomic
/// D1 `SQLite` read (`R8-H6`).
///
/// # Errors
///
/// Returns a Worker runtime error if D1 cannot be queried, the freeze singleton
/// is absent, or the stored scope JSON/digest is corrupt.
pub(crate) async fn load_atomic_sink_grant_snapshot(
    database: &D1Database,
    sink_id: &str,
) -> Result<AtomicTier1GrantSnapshot<SinkTier1Tunables>> {
    let Some(raw) = database
        .prepare(ATOMIC_GRANT_SNAPSHOT_SQL)
        .bind(&[value_string("sink"), value_string(sink_id)])?
        .first::<RawAtomicGrantSnapshotRow>(None)
        .await?
    else {
        return Err(worker::Error::RustError(
            "tier1_tuning_freeze_state singleton missing".to_owned(),
        ));
    };
    let scope_config = match (
        raw.scope_active_tunables_json.as_deref(),
        raw.scope_active_digest_hex.as_deref(),
    ) {
        (Some(json_str), Some(digest_hex)) => {
            let parsed =
                decode_verified_scope_config(json_str, Tier1ScopeKind::Sink, digest_hex, sink_id)?;
            match parsed {
                Tier1ScopeConfig::Sink(cfg) => Some(cfg),
                _ => {
                    return Err(worker::Error::RustError(format!(
                        "corrupt sink:{sink_id} tier1_tuning_scopes variant"
                    )));
                }
            }
        }
        (None, None) => None,
        _ => {
            return Err(worker::Error::RustError(format!(
                "corrupt sink:{sink_id} tier1_tuning_scopes null column"
            )));
        }
    };
    Ok(AtomicTier1GrantSnapshot {
        freeze_epoch: raw.freeze_epoch,
        d1_crypto_grant_v2_enabled: raw.crypto_grant_v2_enabled != 0,
        d1_byte_mover_grant_v2_enabled: raw.byte_mover_grant_v2_enabled != 0,
        scope_config_revision: raw.scope_config_revision,
        scope_config,
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ScopeMutationMode {
    Rollback,
    PromoteLkg,
    ResetBaseline,
}

impl ScopeMutationMode {
    const fn action_str(self) -> &'static str {
        match self {
            Self::Rollback => "rollback",
            Self::PromoteLkg => "promote_lkg",
            Self::ResetBaseline => "reset_baseline",
        }
    }
}

fn rate_bucket_for_route(route: Tier1TuningRoute, is_autonomous_tuner: bool) -> RateBucketKind {
    match route {
        Tier1TuningRoute::Diagnostics | Tier1TuningRoute::Preview => RateBucketKind::ReadOrPreview,
        Tier1TuningRoute::Freeze
        | Tier1TuningRoute::Unfreeze
        | Tier1TuningRoute::SetWorkerCapabilities
        | Tier1TuningRoute::ResetBaseline => RateBucketKind::OperatorEmergency,
        Tier1TuningRoute::Rollback if !is_autonomous_tuner => RateBucketKind::OperatorEmergency,
        Tier1TuningRoute::Apply | Tier1TuningRoute::Rollback | Tier1TuningRoute::PromoteLkg => {
            RateBucketKind::TuningWrite
        }
    }
}

/// Main router for `/api/v1/tuning/*` routes (called after bearer auth).
///
/// # Errors
///
/// Returns a Worker runtime error on unrecoverable D1 or response failures.
pub async fn handle_tier1_tuning_route(
    mut request: Request,
    env: &worker::Env,
    database: &D1Database,
    route: Tier1TuningRoute,
    actor: &str,
    is_autonomous_tuner: bool,
    now_ms: u64,
) -> Result<Response> {
    let expected_method = match route {
        Tier1TuningRoute::Diagnostics => Method::Get,
        Tier1TuningRoute::Preview
        | Tier1TuningRoute::Apply
        | Tier1TuningRoute::Rollback
        | Tier1TuningRoute::PromoteLkg
        | Tier1TuningRoute::Freeze
        | Tier1TuningRoute::Unfreeze
        | Tier1TuningRoute::SetWorkerCapabilities
        | Tier1TuningRoute::ResetBaseline => Method::Post,
    };
    if request.method() != expected_method {
        return error_response("method_not_allowed", "Method not allowed", 405);
    }

    let rate_kind = rate_bucket_for_route(route, is_autonomous_tuner);
    if !check_pre_d1_rate_limit(now_ms, rate_kind) {
        return error_response(
            "rate_limited",
            "Tier-1 tuning per-isolate rate limit exceeded",
            429,
        );
    }

    match route {
        Tier1TuningRoute::Diagnostics => handle_diagnostics(&request, database, now_ms).await,
        Tier1TuningRoute::Preview => {
            handle_preview_or_apply(&mut request, env, database, actor, false).await
        }
        Tier1TuningRoute::Apply => {
            handle_preview_or_apply(&mut request, env, database, actor, true).await
        }
        Tier1TuningRoute::Rollback => {
            handle_rollback_or_promote(
                &mut request,
                env,
                database,
                actor,
                ScopeMutationMode::Rollback,
            )
            .await
        }
        Tier1TuningRoute::PromoteLkg => {
            handle_rollback_or_promote(
                &mut request,
                env,
                database,
                actor,
                ScopeMutationMode::PromoteLkg,
            )
            .await
        }
        Tier1TuningRoute::ResetBaseline => {
            handle_rollback_or_promote(
                &mut request,
                env,
                database,
                actor,
                ScopeMutationMode::ResetBaseline,
            )
            .await
        }
        Tier1TuningRoute::Freeze => handle_freeze_toggle(&mut request, database, actor, true).await,
        Tier1TuningRoute::Unfreeze => {
            handle_freeze_toggle(&mut request, database, actor, false).await
        }
        Tier1TuningRoute::SetWorkerCapabilities => {
            handle_set_worker_capabilities(&mut request, env, database, actor).await
        }
    }
}

fn shadow_rate_bucket(action: ShadowTuningAction, operator: bool) -> RateBucketKind {
    match action {
        ShadowTuningAction::Status | ShadowTuningAction::Preview => RateBucketKind::ReadOrPreview,
        ShadowTuningAction::Freeze | ShadowTuningAction::Unfreeze => {
            RateBucketKind::OperatorEmergency
        }
        ShadowTuningAction::Rollback if operator => RateBucketKind::OperatorEmergency,
        _ => RateBucketKind::TuningWrite,
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ShadowRequest {
    Change(ShadowTuningChange),
    Freeze(ShadowTuningFreezeChange),
    Status(ShadowTuningTarget),
}

impl ShadowRequest {
    fn target(&self) -> &ShadowTuningTarget {
        match self {
            Self::Change(req) => &req.target,
            Self::Freeze(req) => &req.target,
            Self::Status(target) => target,
        }
    }
}

/// P2-11 routes exact shadow actions here. Pins come from the same trusted
/// Control configuration used to ingest P2-02 observations.
#[allow(dead_code, reason = "P2-11 M2 wires Wave 2 shadow tuning")]
pub(crate) async fn handle_shadow_tuning_route(
    mut request: Request,
    env: &worker::Env,
    database: &D1Database,
    pins: &[crate::cf_v2_meter_ingest::ObservationScope],
) -> Result<Response> {
    use crate::cf_v2_tuning_reconciler as shadow;

    let Some(action) =
        ShadowTuningAction::from_path(&request.path()).filter(|_| shadow::enabled(env))
    else {
        return error_response("not_found", "Shadow tuning route unavailable", 404);
    };
    if request.method() != Method::Post {
        return error_response("method_not_allowed", "Method not allowed", 405);
    }
    let operator = crate::http::authorized(&request, env)?;
    let freeze = matches!(
        action,
        ShadowTuningAction::Freeze | ShadowTuningAction::Unfreeze
    );
    if !operator && (freeze || !crate::http::authorized_tuner_agent(&request, env)?) {
        return error_response(
            "unauthorized",
            "Valid scoped tuning or operator authority required",
            401,
        );
    }
    let rate = shadow_rate_bucket(action, operator);
    if !SHADOW_TUNING_RATE_BUCKET.with(|cell| cell.borrow_mut().admit(current_wall_ms(), rate)) {
        return error_response(
            "rate_limited",
            "Shadow tuning per-isolate rate limit exceeded",
            429,
        );
    }
    let raw = match read_bounded_utf8_body(&mut request, MAX_SHADOW_TUNING_BYTES).await {
        Ok(raw) => raw,
        Err(response) => return Ok(response),
    };
    let parsed = parse_strict_jsonc_value(&raw, MAX_SHADOW_TUNING_BYTES)
        .ok()
        .and_then(|value| serde_json::from_value::<ShadowRequest>(value).ok())
        .filter(|req| match req {
            ShadowRequest::Change(req) => req.valid(action),
            ShadowRequest::Freeze(req) => freeze && req.valid(),
            ShadowRequest::Status(target) => action == ShadowTuningAction::Status && target.valid(),
        });
    let Some(parsed) = parsed else {
        return error_response("invalid_request", "Invalid shadow tuning request", 400);
    };
    let target = parsed.target();
    let mut candidates = pins.iter().filter(|pin| {
        pin.enrollment_id == target.enrollment_id && pin.activation_seq == target.activation_seq
    });
    let Some(pin) = candidates
        .next()
        .filter(|pin| pin.valid() && candidates.next().is_none())
    else {
        return error_response(
            "shadow_tuning_scope_unavailable",
            "Exact pinned shadow observation scope required",
            409,
        );
    };
    let actor = if operator {
        "control-api-token"
    } else {
        "tuner-api-token"
    };
    let now = current_wall_ms();
    match parsed {
        ShadowRequest::Status(target) => shadow::status(database, target, pin, now).await,
        ShadowRequest::Change(req) => {
            shadow::execute(database, pin, &req, action, actor, now).await
        }
        ShadowRequest::Freeze(req) => {
            shadow::set_freeze(
                database,
                &req,
                pin,
                action == ShadowTuningAction::Freeze,
                actor,
                now,
            )
            .await
        }
    }
}

const LEGACY_SHADOW_TARGET_GUARD_SQL: &str = "SELECT EXISTS(
    SELECT 1 FROM json_each(?1) id JOIN v2_shadow_enrollments e ON e.dataset_id=id.value
    UNION ALL
    SELECT 1 FROM json_each(?2) id JOIN v2_shadow_policy_activations a ON a.sink_id=id.value
    UNION ALL
    SELECT 1 FROM json_each(?2) id JOIN v2_archive_sink_inventory s ON s.sink_id=id.value
    JOIN v2_shadow_policy_activations a ON a.physical_destination_key=s.physical_destination_key
) AS shadow_target";

fn legacy_shadow_rejection(
    shadow: Option<u8>,
) -> Result<Option<(&'static str, &'static str, u16)>> {
    match shadow {
        Some(0) => Ok(None),
        Some(1) => Ok(Some((
            "shadow_identity_requires_isolated_tuning",
            "Enrolled shadow datasets and destinations require the isolated Wave 2 tuning scope",
            409,
        ))),
        _ => Err(worker::Error::RustError(
            "Legacy shadow tuning guard unavailable".into(),
        )),
    }
}

async fn reject_legacy_shadow_targets<'a>(
    database: &D1Database,
    scopes: impl Iterator<Item = (Tier1ScopeKind, &'a str)>,
) -> Result<Option<Response>> {
    let mut dataset_ids = Vec::new();
    let mut sink_ids = Vec::new();
    for (kind, id) in scopes {
        match kind {
            Tier1ScopeKind::Dataset => dataset_ids.push(id),
            Tier1ScopeKind::Sink => sink_ids.push(id),
            _ => {}
        }
    }
    if dataset_ids.is_empty() && sink_ids.is_empty() {
        return Ok(None);
    }
    let shadow: Option<u8> = database
        .prepare(LEGACY_SHADOW_TARGET_GUARD_SQL)
        .bind(&[
            value_string(&serde_json::to_string(&dataset_ids)?),
            value_string(&serde_json::to_string(&sink_ids)?),
        ])?
        .first(Some("shadow_target"))
        .await?;
    legacy_shadow_rejection(shadow)?
        .map(|(code, message, status)| error_response(code, message, status))
        .transpose()
}

async fn load_freeze_state(database: &D1Database) -> Result<FreezeStateRow> {
    let row: Option<FreezeStateRow> = database
        .prepare(
            "SELECT frozen, freeze_epoch, crypto_grant_v2_enabled, byte_mover_grant_v2_enabled,
                    updated_by, audit_reason, updated_at_ms
               FROM tier1_tuning_freeze_state
              WHERE singleton = 1",
        )
        .first(None)
        .await?;
    row.ok_or_else(|| {
        worker::Error::RustError("tier1_tuning_freeze_state singleton missing".into())
    })
}

async fn check_idempotent_request(
    database: &D1Database,
    apply_request_id: &str,
    expected_action: &str,
    canonical_digest_hex: &str,
) -> Result<Option<Response>> {
    let row: Option<TuningRequestRow> = database
        .prepare(
            "SELECT action, canonical_request_digest_hex, response_json
               FROM tier1_tuning_requests
              WHERE apply_request_id = ?1",
        )
        .bind(&[value_string(apply_request_id)])?
        .first(None)
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    if row.action != expected_action || row.canonical_request_digest_hex != canonical_digest_hex {
        return Ok(Some(error_response(
            "idempotency_key_conflict",
            "apply_request_id was already committed with a different action or canonical payload",
            409,
        )?));
    }
    let mut parsed: Value = serde_json::from_str(&row.response_json).map_err(|err| {
        worker::Error::RustError(format!(
            "corrupt tier1_tuning_requests response_json for {apply_request_id}: {err}"
        ))
    })?;
    if let Some(obj) = parsed.as_object_mut() {
        obj.insert("idempotent_replay".to_owned(), Value::Bool(true));
    }
    Ok(Some(json_response(&parsed, 200)?))
}

/// Before returning ANY mutable-state error (freeze, CAS, validation, observation
/// window), re-check `tier1_tuning_requests` so an overlapping retry of an
/// already-committed request replays `200 idempotent_replay: true` (or `409
/// idempotency_key_conflict` on payload mismatch) rather than a spurious conflict (#8).
async fn replay_or_error(
    database: &D1Database,
    apply_request_id: &str,
    expected_action: &str,
    canonical_digest_hex: &str,
    fallback: Response,
) -> Result<Response> {
    if let Some(replayed) = check_idempotent_request(
        database,
        apply_request_id,
        expected_action,
        canonical_digest_hex,
    )
    .await?
    {
        return Ok(replayed);
    }
    Ok(fallback)
}

#[derive(Clone)]
struct LiveDatasetSyncState {
    active_activation_seq: u64,
    active_allowed_envelope_digest_hex: String,
    effective: EffectiveDatasetPolicy,
    /// Authoritative `dataset_tunable_configs` row revision across activations (`0` if no row exists).
    current_tunable_row_revision: u64,
    /// `dataset_tunable_configs.config_revision` ONLY when bound to `active_activation_seq`, else `0`.
    live_synced_tunable_revision: u64,
    /// Live `AppliedTunableScalars` for `active_activation_seq` (empty defaults on fresh activation).
    live_applied: AppliedTunableScalars,
    max_plaintext_pack_bytes: u64,
    approved_cf_proxy_legs: BTreeSet<String>,
    approved_archive_sinks: BTreeSet<String>,
    envelope_context: DatasetPolicyEnvelopeContext,
}

fn empty_applied_tunables() -> AppliedTunableScalars {
    AppliedTunableScalars {
        schema: APPLIED_TUNABLE_SCALARS_SCHEMA.to_owned(),
        ingest_flush: None,
        compaction_min_pack_bytes: None,
        compaction_target_pack_bytes: None,
        compaction_max_flush_age_ms: None,
        compaction_max_members: None,
        cf_proxy_max_concurrent_shards: BTreeMap::new(),
        priority_class: None,
        quota_weight: None,
        warm_cache_ttl_ms: None,
        max_staging_bytes: None,
        read_preference: None,
        scrub: None,
        monthly_staging_budget_cents: None,
        monthly_transfer_budget_cents: None,
    }
}

/// Projects live `AppliedTunableScalars` into `DatasetTier1Tunables`, stripping
/// unchanged sibling fields materialized in the grouped `ingest_flush` struct
/// solely because their sibling was overridden (R4-H1).
fn dataset_tier1_from_applied(
    applied: &AppliedTunableScalars,
    effective: &EffectiveDatasetPolicy,
) -> DatasetTier1Tunables {
    let default_flush = &effective.policy.packing.ingest_flush;
    DatasetTier1Tunables {
        ingest_target_bytes: applied
            .ingest_flush
            .as_ref()
            .map(|f| f.target_ingest_bytes)
            .filter(|&v| v != default_flush.target_ingest_bytes),
        ingest_max_members: applied
            .ingest_flush
            .as_ref()
            .map(|f| f.max_members)
            .filter(|&v| v != default_flush.max_members),
        compaction_min_pack_bytes: applied.compaction_min_pack_bytes,
        compaction_target_pack_bytes: applied.compaction_target_pack_bytes,
        compaction_max_members: applied.compaction_max_members,
        cf_proxy_max_concurrent_shards: applied.cf_proxy_max_concurrent_shards.clone(),
        read_preference: applied.read_preference.clone(),
    }
}

/// Projects validated Tier-1 dataset overrides into the single authoritative
/// `AppliedTunableScalars` document for `dataset_tunable_configs`, preserving
/// all operator-managed Tier-2 fields untouched (#5, R4-H1).
fn merge_tier1_dataset_into_applied(
    base: &AppliedTunableScalars,
    effective: &EffectiveDatasetPolicy,
    tier1: &DatasetTier1Tunables,
) -> AppliedTunableScalars {
    let mut merged = base.clone();
    APPLIED_TUNABLE_SCALARS_SCHEMA.clone_into(&mut merged.schema);

    let default_flush = &effective.policy.packing.ingest_flush;
    let preserved_non_default_flush_age = base
        .ingest_flush
        .as_ref()
        .map(|f| f.max_flush_age_ms)
        .filter(|&age| age != default_flush.max_flush_age_ms);
    merged.ingest_flush = if tier1.ingest_target_bytes.is_some()
        || tier1.ingest_max_members.is_some()
        || preserved_non_default_flush_age.is_some()
    {
        Some(IngestFlushPolicy {
            max_flush_age_ms: preserved_non_default_flush_age
                .unwrap_or(default_flush.max_flush_age_ms),
            target_ingest_bytes: tier1
                .ingest_target_bytes
                .unwrap_or(default_flush.target_ingest_bytes),
            max_members: tier1
                .ingest_max_members
                .unwrap_or(default_flush.max_members),
        })
    } else {
        None
    };

    merged.compaction_min_pack_bytes = tier1.compaction_min_pack_bytes;
    merged.compaction_target_pack_bytes = tier1.compaction_target_pack_bytes;
    merged.compaction_max_members = tier1.compaction_max_members;
    merged.cf_proxy_max_concurrent_shards = tier1.cf_proxy_max_concurrent_shards.clone();
    merged.read_preference.clone_from(&tier1.read_preference);
    merged
}

#[expect(
    clippy::too_many_arguments,
    reason = "single atomic dataset_tunable_configs synchronization statement builder"
)]
fn build_dataset_tunable_sync_statement(
    database: &D1Database,
    dataset_id: &str,
    live: &LiveDatasetSyncState,
    next_tunable_rev: u64,
    tunables_json: &str,
    actor: &str,
    audit_reason: &str,
    now_ms: u64,
) -> Result<D1PreparedStatement> {
    if live.current_tunable_row_revision == 0 {
        database
            .prepare(
                "INSERT INTO dataset_tunable_configs (
                     dataset_id, activation_seq, allowed_envelope_digest_hex,
                     config_revision, tunables_json, updated_by, audit_reason, updated_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )
            .bind(&[
                value_string(dataset_id),
                value_u64(live.active_activation_seq)?,
                value_string(&live.active_allowed_envelope_digest_hex),
                value_u64(next_tunable_rev)?,
                value_string(tunables_json),
                value_string(actor),
                value_string(audit_reason),
                value_u64(now_ms)?,
            ])
    } else {
        // R3-H2: Match by primary key ONLY so Migration 0112's mandatory +1 trigger
        // (`NEW.config_revision != OLD.config_revision + 1`) UNCONDITIONALLY aborts the
        // entire D1 batch if a concurrent operator write advanced `config_revision`.
        database
            .prepare(
                "UPDATE dataset_tunable_configs
                    SET activation_seq = ?2,
                        allowed_envelope_digest_hex = ?3,
                        config_revision = ?4,
                        tunables_json = ?5,
                        updated_by = ?6,
                        audit_reason = ?7,
                        updated_at_ms = ?8
                  WHERE dataset_id = ?1",
            )
            .bind(&[
                value_string(dataset_id),
                value_u64(live.active_activation_seq)?,
                value_string(&live.active_allowed_envelope_digest_hex),
                value_u64(next_tunable_rev)?,
                value_string(tunables_json),
                value_string(actor),
                value_string(audit_reason),
                value_u64(now_ms)?,
            ])
    }
}

#[derive(Deserialize)]
struct ActivePolicySyncRow {
    dataset_id: String,
    active_activation_seq: u64,
    active_allowed_envelope_digest_hex: String,
    payload_json: String,
    tunable_activation_seq: Option<u64>,
    tunable_config_revision: Option<u64>,
    tunable_json: Option<String>,
}

fn parse_live_dataset_sync_row(pr: ActivePolicySyncRow) -> Result<LiveDatasetSyncState> {
    let dataset_id = pr.dataset_id.as_str();
    let effective: EffectiveDatasetPolicy =
        serde_json::from_str(&pr.payload_json).map_err(|err| {
            worker::Error::RustError(format!(
                "corrupt EffectiveDatasetPolicy JSON for dataset '{dataset_id}': {err}"
            ))
        })?;
    let max_plaintext_pack_bytes =
        carrenc1_max_plaintext_for_encoded_ceiling(effective.effective_max_encoded_pack_bytes)
            .map_err(|err| {
                worker::Error::RustError(format!(
                    "invalid effective_max_encoded_pack_bytes for dataset '{dataset_id}': {err}"
                ))
            })?;

    let current_tunable_row_revision = pr.tunable_config_revision.unwrap_or(0);
    let (live_synced_tunable_revision, live_applied) = match (
        pr.tunable_activation_seq,
        pr.tunable_config_revision,
        pr.tunable_json.as_deref(),
    ) {
        (Some(t_seq), Some(t_rev), Some(raw)) if t_seq == pr.active_activation_seq => {
            let parsed: AppliedTunableScalars = serde_json::from_str(raw).map_err(|err| {
                worker::Error::RustError(format!(
                    "corrupt dataset_tunable_configs JSON for dataset '{dataset_id}': {err}"
                ))
            })?;
            (t_rev, parsed)
        }
        _ => (0, empty_applied_tunables()),
    };

    let mut approved_cf_proxy_legs = BTreeSet::new();
    let mut default_cf_proxy_shards = BTreeMap::new();
    for leg in &effective.policy.scheduling.topology_legs {
        if let TopologyLegPolicy::CfProxy {
            leg_id,
            max_concurrent_shards,
            ..
        } = leg
        {
            approved_cf_proxy_legs.insert(leg_id.clone());
            default_cf_proxy_shards.insert(leg_id.clone(), *max_concurrent_shards);
        }
    }

    let mut approved_archive_sinks = BTreeSet::new();
    for principal in &effective.approved_sink_principals {
        approved_archive_sinks.insert(principal.sink_id.clone());
    }
    for mirror in &effective.policy.backup.async_mirrors {
        approved_archive_sinks.insert(mirror.clone());
    }

    let envelope_context = DatasetPolicyEnvelopeContext {
        activation_seq: pr.active_activation_seq,
        allowed_envelope_digest_hex: pr.active_allowed_envelope_digest_hex.clone(),
        bounds: effective.resolved_tunable_bounds.clone(),
        default_ingest_target_bytes: effective.policy.packing.ingest_flush.target_ingest_bytes,
        default_ingest_max_members: effective.policy.packing.ingest_flush.max_members,
        default_compaction_min_pack_bytes: effective
            .policy
            .packing
            .compaction_target
            .min_pack_bytes,
        default_compaction_target_pack_bytes: effective
            .policy
            .packing
            .compaction_target
            .target_pack_bytes,
        default_compaction_max_members: effective.policy.packing.compaction_target.max_members,
        default_cf_proxy_shards,
    };

    Ok(LiveDatasetSyncState {
        active_activation_seq: pr.active_activation_seq,
        active_allowed_envelope_digest_hex: pr.active_allowed_envelope_digest_hex,
        effective,
        current_tunable_row_revision,
        live_synced_tunable_revision,
        live_applied,
        max_plaintext_pack_bytes,
        approved_cf_proxy_legs,
        approved_archive_sinks,
        envelope_context,
    })
}

async fn load_live_dataset_sync_state(
    database: &D1Database,
    dataset_id: &str,
) -> Result<Option<LiveDatasetSyncState>> {
    let row: Option<ActivePolicySyncRow> = database
        .prepare(
            "SELECT dap.dataset_id,
                    dap.active_activation_seq,
                    dap.active_allowed_envelope_digest_hex,
                    rev.payload_json,
                    t.activation_seq AS tunable_activation_seq,
                    t.config_revision AS tunable_config_revision,
                    t.tunables_json AS tunable_json
               FROM dataset_active_policies dap
               JOIN policy_and_topology_revisions rev
                 ON rev.record_kind = 'effective_dataset_policy'
                AND rev.content_digest_hex = dap.active_policy_content_digest_hex
               LEFT JOIN dataset_tunable_configs t
                 ON t.dataset_id = dap.dataset_id
              WHERE dap.dataset_id = ?1",
        )
        .bind(&[value_string(dataset_id)])?
        .first(None)
        .await?;
    row.map(parse_live_dataset_sync_row).transpose()
}

/// Bulk-fetches live policy + tunable rows for a page of datasets in bounded
/// `<= 64`-ID chunks so a full 128-scope diagnostics page uses at most 2 D1
/// queries instead of exceeding the 50-query Free-plan budget (R4-M10).
async fn load_live_dataset_sync_states_bulk(
    database: &D1Database,
    dataset_ids: &[String],
) -> Result<BTreeMap<String, LiveDatasetSyncState>> {
    let unique: Vec<&str> = dataset_ids
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut out = BTreeMap::new();
    for chunk in unique.chunks(64) {
        let placeholders = (1..=chunk.len())
            .map(|i| format!("?{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT dap.dataset_id,
                    dap.active_activation_seq,
                    dap.active_allowed_envelope_digest_hex,
                    rev.payload_json,
                    t.activation_seq AS tunable_activation_seq,
                    t.config_revision AS tunable_config_revision,
                    t.tunables_json AS tunable_json
               FROM dataset_active_policies dap
               JOIN policy_and_topology_revisions rev
                 ON rev.record_kind = 'effective_dataset_policy'
                AND rev.content_digest_hex = dap.active_policy_content_digest_hex
               LEFT JOIN dataset_tunable_configs t
                 ON t.dataset_id = dap.dataset_id
              WHERE dap.dataset_id IN ({placeholders})"
        );
        let bindings: Vec<worker::wasm_bindgen::JsValue> =
            chunk.iter().map(|id| value_string(id)).collect();
        let rows: Vec<ActivePolicySyncRow> = database
            .prepare(&sql)
            .bind(&bindings)?
            .all()
            .await?
            .results()?;
        for row in rows {
            let ds_id = row.dataset_id.clone();
            out.insert(ds_id, parse_live_dataset_sync_row(row)?);
        }
    }
    Ok(out)
}

#[derive(Clone, Debug, Deserialize)]
struct SinkAccountCapRow {
    sink_id: String,
    account_id: String,
    status: String,
    tags_json: String,
}

/// Parses an authoritative sealed per-account concurrency ceiling from
/// `v2_archive_sink_inventory.tags_json["cf_account_max_concurrent_shards"]`,
/// requiring an exact canonical ASCII integer string in `"1".."8"` (`R14-H7`).
fn parse_sealed_account_shard_cap_tag(tags: &BTreeMap<String, String>) -> Option<u16> {
    match tags
        .get("cf_account_max_concurrent_shards")
        .map(String::as_str)
    {
        Some("1") => Some(1),
        Some("2") => Some(2),
        Some("3") => Some(3),
        Some("4") => Some(4),
        Some("5") => Some(5),
        Some("6") => Some(6),
        Some("7") => Some(7),
        Some("8") => Some(8),
        _ => None,
    }
}

/// Pure resolver computing authoritative sealed per-account `cf_proxy_max_concurrent_shards`
/// ceilings for each `CfProxy` leg in `effective` from inventory rows (`R14-H7`, `R15-L2`):
/// - Target sink MUST exist in `rows` with an eligible target status (`active`, or
///   `active`/`draining`/`quarantined` when `allow_non_active_for_reset == true`).
/// - EVERY non-retired sibling sink (`active`, `draining`, or `quarantined`) sharing that
///   `account_id` MUST declare a valid canonical `"1".."8"` `cf_account_max_concurrent_shards`
///   tag so in-flight draining/quarantined uploads on the same cloud account are never ignored;
///   otherwise the account fails closed and the leg is omitted.
/// - When all siblings are sealed, the effective cap for the leg is the minimum across siblings.
fn compute_cf_proxy_leg_account_caps_from_inventory(
    effective: &EffectiveDatasetPolicy,
    rows: &[SinkAccountCapRow],
    allow_non_active_for_reset: bool,
) -> BTreeMap<String, u16> {
    let mut sink_to_account: BTreeMap<&str, &str> = BTreeMap::new();
    let mut account_caps: BTreeMap<&str, Option<u16>> = BTreeMap::new();
    for row in rows {
        let is_live_sibling = matches!(row.status.as_str(), "active" | "draining" | "quarantined");
        if !is_live_sibling {
            continue;
        }
        if row.status == "active" || allow_non_active_for_reset {
            sink_to_account.insert(row.sink_id.as_str(), row.account_id.as_str());
        }
        let parsed_cap = serde_json::from_str::<BTreeMap<String, String>>(&row.tags_json)
            .ok()
            .and_then(|tags| parse_sealed_account_shard_cap_tag(&tags));
        account_caps
            .entry(row.account_id.as_str())
            .and_modify(|existing| {
                *existing = match (*existing, parsed_cap) {
                    (Some(cur), Some(next)) => Some(cur.min(next)),
                    _ => None,
                };
            })
            .or_insert(parsed_cap);
    }

    let mut leg_caps = BTreeMap::new();
    for leg in &effective.policy.scheduling.topology_legs {
        if let TopologyLegPolicy::CfProxy {
            leg_id,
            target_sink,
            ..
        } = leg
            && let Some(account_id) = sink_to_account.get(target_sink.as_str()).copied()
            && let Some(Some(cap)) = account_caps.get(account_id).copied()
        {
            leg_caps.insert(leg_id.clone(), cap);
        }
    }
    leg_caps
}

/// Loads sealed per-account `cf_proxy_max_concurrent_shards` ceilings for every `CfProxy` leg
/// in `effective` using a single D1 query (`R14-H7`, `R15-L2`).
/// - Target sink status filter: `allow_non_active_for_reset == false` (`preview`, `apply`,
///   `rollback`) requires target `status = 'active'`; `allow_non_active_for_reset == true`
///   (`reset_baseline`) allows target `status IN ('active', 'draining', 'quarantined')`.
/// - Sibling scan ALWAYS covers `status IN ('active', 'draining', 'quarantined')` sharing
///   `account_id` so draining or quarantined siblings with in-flight work still enforce the cap.
async fn load_cf_proxy_leg_account_caps(
    database: &D1Database,
    effective: &EffectiveDatasetPolicy,
    allow_non_active_for_reset: bool,
) -> Result<BTreeMap<String, u16>> {
    let target_sinks: Vec<&str> = effective
        .policy
        .scheduling
        .topology_legs
        .iter()
        .filter_map(|leg| match leg {
            TopologyLegPolicy::CfProxy { target_sink, .. } => Some(target_sink.as_str()),
            _ => None,
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if target_sinks.is_empty() {
        return Ok(BTreeMap::new());
    }
    let target_status_filter = if allow_non_active_for_reset {
        "IN ('active', 'draining', 'quarantined')"
    } else {
        "= 'active'"
    };
    let mut rows = Vec::new();
    for chunk in target_sinks.chunks(64) {
        let placeholders = (1..=chunk.len())
            .map(|i| format!("?{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT si2.sink_id, si2.account_id, si2.status, si2.tags_json
               FROM v2_archive_sink_inventory si2
              WHERE si2.status IN ('active', 'draining', 'quarantined')
                AND si2.account_id IN (
                    SELECT DISTINCT si.account_id
                      FROM v2_archive_sink_inventory si
                     WHERE si.sink_id IN ({placeholders})
                       AND si.status {target_status_filter}
                )"
        );
        let bindings: Vec<worker::wasm_bindgen::JsValue> =
            chunk.iter().map(|id| value_string(id)).collect();
        let mut batch: Vec<SinkAccountCapRow> = database
            .prepare(&sql)
            .bind(&bindings)?
            .all()
            .await?
            .results()?;
        rows.append(&mut batch);
    }
    Ok(compute_cf_proxy_leg_account_caps_from_inventory(
        effective,
        &rows,
        allow_non_active_for_reset,
    ))
}

fn parse_sink_provider_kind_from_tags(
    tags_json: &str,
) -> std::result::Result<Tier1SinkProviderKind, String> {
    let tags: BTreeMap<String, String> =
        serde_json::from_str(tags_json).map_err(|err| format!("invalid sink tags_json: {err}"))?;
    match tags.get("cf_provider_kind").map(String::as_str) {
        Some("aliyun_drive") => Ok(Tier1SinkProviderKind::AliyunDrive),
        Some("google_drive") => Ok(Tier1SinkProviderKind::GoogleDrive),
        Some(other) => Err(format!("unsupported cf_provider_kind '{other}'")),
        None => Err("sink lacks pinned cf_provider_kind tag".to_owned()),
    }
}

async fn verify_active_cloud_api_sink(
    database: &D1Database,
    sink_id: &str,
) -> Result<std::result::Result<Tier1SinkProviderKind, Response>> {
    #[derive(Deserialize)]
    struct SinkMetaRow {
        status: String,
        transport_class: String,
        tags_json: String,
    }
    let sink_row: Option<SinkMetaRow> = database
        .prepare(
            "SELECT status, transport_class, tags_json
               FROM v2_archive_sink_inventory
              WHERE sink_id = ?1
              LIMIT 1",
        )
        .bind(&[value_string(sink_id)])?
        .first(None)
        .await?;
    let Some(sink_meta) = sink_row else {
        return Ok(Err(error_response(
            "unregistered_scope",
            &format!("Sink '{sink_id}' is not registered in v2_archive_sink_inventory"),
            404,
        )?));
    };
    if sink_meta.status != "active" {
        return Ok(Err(error_response(
            "sink_not_active",
            &format!(
                "Sink '{sink_id}' has status '{}' and must be 'active' for Tier-1 tuning",
                sink_meta.status
            ),
            409,
        )?));
    }
    if sink_meta.transport_class != "cloud_api" {
        return Ok(Err(error_response(
            "sink_transport_unsupported",
            &format!(
                "Sink '{sink_id}' has transport_class '{}' (only 'cloud_api' sinks support Tier-1 data-plane tuning)",
                sink_meta.transport_class
            ),
            400,
        )?));
    }
    match parse_sink_provider_kind_from_tags(&sink_meta.tags_json) {
        Ok(pk) => Ok(Ok(pk)),
        Err(reason) => Ok(Err(error_response(
            "sink_provider_kind_unknown",
            &format!("Sink '{sink_id}' cannot be tuned: {reason}"),
            400,
        )?)),
    }
}

/// Validates a candidate dataset rollback target (LKG or empty fallback) against
/// BOTH the live `EffectiveDatasetPolicy` AND the full Tier-1 kernel/account-cap
/// intersection, comparing EFFECTIVE values so an unchanged grouped `ingest_flush`
/// sibling materialized at the policy default cannot synthesize a bogus reset and
/// disable emergency rollback (R3-H3, R3-M1, R4-H1).
#[expect(
    clippy::too_many_lines,
    reason = "computes exact effective Tier-1 delta patch (including null resets) and validates against live Tier-1 kernel, policy, and account-cap intersection"
)]
fn validate_dataset_target_against_live_tier1(
    dataset_id: &str,
    live: &LiveDatasetSyncState,
    candidate: &DatasetTier1Tunables,
    account_caps: &BTreeMap<String, u16>,
) -> Option<AppliedTunableScalars> {
    let live_current = dataset_tier1_from_applied(&live.live_applied, &live.effective);
    let default_flush = &live.effective.policy.packing.ingest_flush;
    let default_comp = &live.effective.policy.packing.compaction_target;
    let mut patch_map = serde_json::Map::new();

    let live_eff_ingest_target = live
        .live_applied
        .ingest_flush
        .as_ref()
        .map_or(default_flush.target_ingest_bytes, |f| f.target_ingest_bytes);
    let cand_eff_ingest_target = candidate
        .ingest_target_bytes
        .unwrap_or(default_flush.target_ingest_bytes);
    if cand_eff_ingest_target != live_eff_ingest_target || candidate.ingest_target_bytes.is_some() {
        patch_map.insert(
            "ingest_target_bytes".to_owned(),
            candidate
                .ingest_target_bytes
                .map_or(Value::Null, |v| json!(v)),
        );
    }

    let live_eff_ingest_members = live
        .live_applied
        .ingest_flush
        .as_ref()
        .map_or(default_flush.max_members, |f| f.max_members);
    let cand_eff_ingest_members = candidate
        .ingest_max_members
        .unwrap_or(default_flush.max_members);
    if cand_eff_ingest_members != live_eff_ingest_members || candidate.ingest_max_members.is_some()
    {
        patch_map.insert(
            "ingest_max_members".to_owned(),
            candidate
                .ingest_max_members
                .map_or(Value::Null, |v| json!(v)),
        );
    }

    let live_eff_comp_min = live
        .live_applied
        .compaction_min_pack_bytes
        .unwrap_or(default_comp.min_pack_bytes);
    let cand_eff_comp_min = candidate
        .compaction_min_pack_bytes
        .unwrap_or(default_comp.min_pack_bytes);
    if cand_eff_comp_min != live_eff_comp_min || candidate.compaction_min_pack_bytes.is_some() {
        patch_map.insert(
            "compaction_min_pack_bytes".to_owned(),
            candidate
                .compaction_min_pack_bytes
                .map_or(Value::Null, |v| json!(v)),
        );
    }

    let live_eff_comp_target = live
        .live_applied
        .compaction_target_pack_bytes
        .unwrap_or(default_comp.target_pack_bytes);
    let cand_eff_comp_target = candidate
        .compaction_target_pack_bytes
        .unwrap_or(default_comp.target_pack_bytes);
    if cand_eff_comp_target != live_eff_comp_target
        || candidate.compaction_target_pack_bytes.is_some()
    {
        patch_map.insert(
            "compaction_target_pack_bytes".to_owned(),
            candidate
                .compaction_target_pack_bytes
                .map_or(Value::Null, |v| json!(v)),
        );
    }

    let live_eff_comp_members = live
        .live_applied
        .compaction_max_members
        .unwrap_or(default_comp.max_members);
    let cand_eff_comp_members = candidate
        .compaction_max_members
        .unwrap_or(default_comp.max_members);
    if cand_eff_comp_members != live_eff_comp_members || candidate.compaction_max_members.is_some()
    {
        patch_map.insert(
            "compaction_max_members".to_owned(),
            candidate
                .compaction_max_members
                .map_or(Value::Null, |v| json!(v)),
        );
    }

    if candidate.cf_proxy_max_concurrent_shards != live_current.cf_proxy_max_concurrent_shards {
        let mut leg_patch = serde_json::Map::new();
        for leg in live_current.cf_proxy_max_concurrent_shards.keys() {
            if !candidate.cf_proxy_max_concurrent_shards.contains_key(leg) {
                leg_patch.insert(leg.clone(), Value::Null);
            }
        }
        for (leg, &v) in &candidate.cf_proxy_max_concurrent_shards {
            if live_current.cf_proxy_max_concurrent_shards.get(leg) != Some(&v) {
                leg_patch.insert(leg.clone(), json!(v));
            }
        }
        patch_map.insert(
            "cf_proxy_max_concurrent_shards".to_owned(),
            Value::Object(leg_patch),
        );
    }
    if candidate.read_preference != live_current.read_preference
        || candidate.read_preference.is_some()
    {
        patch_map.insert(
            "read_preference".to_owned(),
            candidate
                .read_preference
                .as_ref()
                .map_or(Value::Null, |v| json!(v)),
        );
    }

    let ctx = ScopeValidationContext {
        current: if live_current == DatasetTier1Tunables::default() {
            None
        } else {
            Some(Tier1ScopeConfig::Dataset(live_current))
        },
        current_revision: 1,
        last_applied_at_ms: None,
        approved_cf_proxy_legs: Some(live.approved_cf_proxy_legs.clone()),
        cf_proxy_leg_account_caps: Some(account_caps.clone()),
        approved_archive_sinks: Some(live.approved_archive_sinks.clone()),
        max_plaintext_pack_bytes: Some(live.max_plaintext_pack_bytes),
        dataset_policy: Some(live.envelope_context.clone()),
        sink_provider_kind: None,
        host_profile_bounds: None,
    };
    let mut contexts = BTreeMap::new();
    contexts.insert((Tier1ScopeKind::Dataset, dataset_id.to_owned()), ctx);

    if !patch_map.is_empty() {
        let synthetic_json = json!({
            "schema": TIER1_TUNING_BUNDLE_SCHEMA,
            "apply_request_id": "rollback-validation",
            "reason": "Validate dataset rollback target against live Tier-1 bounds",
            "scopes": [{
                "scope_kind": "dataset",
                "scope_id": dataset_id,
                "expected_revision": 1,
                "patch": Value::Object(patch_map),
            }]
        })
        .to_string();
        let parsed = parse_tier1_bundle_jsonc(&synthetic_json).ok()?;
        validate_tier1_bundle(&parsed, &contexts, 0, false, false, false).ok()?;
    }

    let merged = merge_tier1_dataset_into_applied(&live.live_applied, &live.effective, candidate);
    validate_applied_tunables_against_policy(&live.effective, &merged).ok()?;
    Some(merged)
}

/// Validates a dataset `reset_baseline` candidate (`baseline_ds` or empty fallback `{}`)
/// against the live `EffectiveDatasetPolicy` AND enforces sealed target-account concurrency
/// caps on any changed `cf_proxy_max_concurrent_shards` entries (matching ordinary rollback
/// while retaining operator exemption from Tier-1 autonomous step limits, `R11-H4`, `R12-M2`).
fn validate_dataset_reset_baseline_candidate(
    live: &LiveDatasetSyncState,
    candidate: &DatasetTier1Tunables,
    account_caps: Option<&BTreeMap<String, u16>>,
) -> std::result::Result<AppliedTunableScalars, (&'static str, String)> {
    let merged = merge_tier1_dataset_into_applied(&live.live_applied, &live.effective, candidate);
    validate_applied_tunables_against_policy(&live.effective, &merged).map_err(|err| {
        (
            "reset_baseline_violates_policy",
            format!("Reset target violates live effective dataset policy: {err}"),
        )
    })?;
    if merged.cf_proxy_max_concurrent_shards != live.live_applied.cf_proxy_max_concurrent_shards {
        let Some(caps) = account_caps else {
            return Err((
                "reset_baseline_shard_cap_unavailable",
                "Cannot mutate cf_proxy_max_concurrent_shards during reset_baseline without sealed target-account concurrency caps"
                    .to_owned(),
            ));
        };
        let mut touched_legs = BTreeSet::new();
        for k in live.live_applied.cf_proxy_max_concurrent_shards.keys() {
            touched_legs.insert(k.as_str());
        }
        for k in merged.cf_proxy_max_concurrent_shards.keys() {
            touched_legs.insert(k.as_str());
        }
        for leg_id in touched_legs {
            let live_val = live
                .live_applied
                .cf_proxy_max_concurrent_shards
                .get(leg_id)
                .copied();
            let next_val = merged.cf_proxy_max_concurrent_shards.get(leg_id).copied();
            if live_val == next_val {
                continue;
            }
            let Some(&acct_cap) = caps.get(leg_id) else {
                return Err((
                    "reset_baseline_shard_cap_unavailable",
                    format!(
                        "Sealed target-account concurrency cap is unavailable for CfProxy leg [{leg_id}]; refusing cf_proxy_max_concurrent_shards mutation during reset_baseline"
                    ),
                ));
            };
            let eff_shards = next_val.or_else(|| {
                live.envelope_context
                    .default_cf_proxy_shards
                    .get(leg_id)
                    .copied()
            });
            if let Some(v) = eff_shards
                && v > acct_cap
            {
                return Err((
                    "reset_baseline_exceeds_account_cap",
                    format!(
                        "Reset target cf_proxy_max_concurrent_shards.{leg_id}={v} exceeds sealed target-account cap {acct_cap}"
                    ),
                ));
            }
        }
    }
    Ok(merged)
}

struct PlannedDatasetTunableSync {
    synced_tunable_rev: u64,
    write: Option<(u64, String)>,
}

struct PlannedRollbackOrPromote {
    scope_kind: Tier1ScopeKind,
    scope_id: String,
    prev_rev: u64,
    new_rev: u64,
    prev_json: String,
    target_json: String,
    target_digest: String,
    next_lkg_rev: u64,
    next_lkg_json: String,
    next_lkg_digest: String,
    policy_activation_seq: Option<u64>,
    policy_envelope_digest_hex: Option<String>,
    next_lkg_policy_activation_seq: Option<u64>,
    next_lkg_policy_envelope_digest_hex: Option<String>,
    synced_tunable_revision: Option<u64>,
    reset_observation_clock: bool,
    dataset_sync_write: Option<(LiveDatasetSyncState, u64, String)>,
}

struct ExistingScopeLkg {
    config: Tier1ScopeConfig,
    policy_activation_seq: Option<u64>,
    policy_envelope_digest_hex: Option<String>,
}

struct LoadedScopeContexts {
    contexts: BTreeMap<(Tier1ScopeKind, String), ScopeValidationContext>,
    dataset_sync: BTreeMap<String, LiveDatasetSyncState>,
    dataset_account_caps: BTreeMap<String, BTreeMap<String, u16>>,
    existing_lkg: BTreeMap<(Tier1ScopeKind, String), ExistingScopeLkg>,
}

/// Pure helper enforcing deployed verifier v2 grant capability against the
/// RESULTING configuration of an apply or rollback (R5-H2):
/// - New enrollment (`prev_revision == 0`) of `data_plane` or `sink` requires v2 enabled.
/// - Clearing an already-enrolled `data_plane` or `sink` scope to empty `{}` is
///   ALWAYS permitted under v1 so operators can safely downgrade Workers.
/// - Applying OR rolling back to any non-empty `data_plane` or `sink` config while
///   the corresponding Worker v2 flag is disabled fails closed with 409.
fn check_v2_grant_capability_for_config(
    cfg: &Tier1ScopeConfig,
    prev_revision: u64,
    crypto_v2_enabled: bool,
    byte_mover_v2_enabled: bool,
) -> std::result::Result<(), (&'static str, &'static str)> {
    match cfg {
        Tier1ScopeConfig::DataPlane(dp) => {
            if !crypto_v2_enabled
                && (prev_revision == 0 || *dp != DataPlaneTier1Tunables::default())
            {
                return Err((
                    "crypto_grant_v2_disabled",
                    "Resulting data_plane configuration requires CARRACK_CF_CRYPTO_GRANT_V2_ENABLED=true; only clearing an enrolled scope to {} is permitted while Crypto Worker v2 is disabled",
                ));
            }
            Ok(())
        }
        Tier1ScopeConfig::Sink(sink) => {
            if !byte_mover_v2_enabled
                && (prev_revision == 0 || *sink != SinkTier1Tunables::default())
            {
                return Err((
                    "byte_mover_grant_v2_disabled",
                    "Resulting sink configuration requires CARRACK_CF_BYTE_MOVER_GRANT_V2_ENABLED=true; only clearing an enrolled scope to {} is permitted while Byte Mover Worker v2 is disabled",
                ));
            }
            Ok(())
        }
        Tier1ScopeConfig::Dataset(_) | Tier1ScopeConfig::ExecutorProfile(_) => Ok(()),
    }
}

#[derive(Clone, Copy, Debug)]
struct CapabilityFlagPair {
    env: bool,
    d1: bool,
}

impl CapabilityFlagPair {
    const fn effective(self) -> bool {
        self.env && self.d1
    }
}

#[derive(Clone, Copy, Debug)]
struct WorkerV2Capabilities {
    crypto: CapabilityFlagPair,
    byte_mover: CapabilityFlagPair,
}

/// Resolves the target configuration for a non-dataset `:rollback` or `:promote-lkg`
/// operation under BOTH Worker env capability flags AND authoritative D1 capability
/// flags (`R6-H2`, `R6-M2`, `R7-M6`):
/// - `promote_lkg`: fails closed with 409 if the active `data_plane`/`sink` config is
///   non-empty while effective v2 (`env && d1`) is disabled.
/// - `rollback`: restores `lkg_cfg` whenever effective v2 allows it; falls back to
///   canonical empty `{}` ONLY when D1 itself has recorded the v2 capability downgrade
///   (`d1 == false`) so a stale/skewed Control Worker env can never wipe a valid
///   non-empty LKG.
fn resolve_non_dataset_rollback_or_promote(
    scope_kind: Tier1ScopeKind,
    active_cfg: &Tier1ScopeConfig,
    lkg_cfg: &Tier1ScopeConfig,
    config_revision: u64,
    caps: WorkerV2Capabilities,
    promote_lkg: bool,
) -> std::result::Result<(Tier1ScopeConfig, bool), (&'static str, &'static str)> {
    let eff_crypto_v2 = caps.crypto.effective();
    let eff_byte_mover_v2 = caps.byte_mover.effective();
    if promote_lkg {
        check_v2_grant_capability_for_config(
            active_cfg,
            config_revision,
            eff_crypto_v2,
            eff_byte_mover_v2,
        )?;
        return Ok((active_cfg.clone(), false));
    }
    if check_v2_grant_capability_for_config(
        lkg_cfg,
        config_revision,
        eff_crypto_v2,
        eff_byte_mover_v2,
    )
    .is_ok()
    {
        return Ok((lkg_cfg.clone(), false));
    }
    if matches!(scope_kind, Tier1ScopeKind::DataPlane | Tier1ScopeKind::Sink) && config_revision > 0
    {
        let d1_downgraded = match scope_kind {
            Tier1ScopeKind::DataPlane => !caps.crypto.d1,
            Tier1ScopeKind::Sink => !caps.byte_mover.d1,
            _ => false,
        };
        if !d1_downgraded {
            return Err((
                "worker_capability_downgrade_not_recorded",
                "Record the v2 capability downgrade via /api/v1/tuning:set-worker-capabilities before rolling back a non-empty LKG to empty baseline",
            ));
        }
        return Ok((Tier1ScopeConfig::empty_for(scope_kind), true));
    }
    Err((
        "rollback_target_unsupported",
        "Non-dataset rollback target is incompatible with deployed Worker capabilities",
    ))
}

fn validate_rollback_or_promote_target(
    target: &RollbackScopeTarget,
) -> std::result::Result<(), (&'static str, &'static str, u16)> {
    if !valid_scope_id(&target.scope_id) {
        return Err(("invalid_request", "Invalid scope_id", 400));
    }
    // R7-L1: Match preview/apply by rejecting unenrolled `executor_profile` with HTTP 501
    // BEFORE D1 row lookup so rollback/promote never returns 404 or mutates stale rows.
    if target.scope_kind == Tier1ScopeKind::ExecutorProfile {
        return Err((
            "executor_profile_tuning_not_enrolled",
            "Live Control tuning for executor_profile is disabled until authoritative host-profile enrollment and heartbeat consumers are wired",
            501,
        ));
    }
    if target.scope_kind == Tier1ScopeKind::DataPlane && target.scope_id != "global" {
        return Err((
            "invalid_request",
            "data_plane scope_id must be 'global'",
            400,
        ));
    }
    if target.expected_revision == 0 {
        return Err((
            "invalid_request",
            "expected_revision must be >= 1 for rollback/promote_lkg",
            400,
        ));
    }
    Ok(())
}

enum ContextLoadOutcome {
    Ready(LoadedScopeContexts),
    Rejected(Response),
}

#[expect(
    clippy::too_many_lines,
    reason = "loads per-scope D1 rows, verifies active/LKG digests and policy bindings, and rebases unsynced dataset contexts"
)]
async fn load_scope_contexts(
    database: &D1Database,
    bundle: &ParsedTier1Bundle,
) -> Result<ContextLoadOutcome> {
    let mut contexts = BTreeMap::new();
    let mut dataset_sync = BTreeMap::new();
    let mut dataset_account_caps = BTreeMap::new();
    let mut existing_lkg = BTreeMap::new();

    for patch in &bundle.scopes {
        if patch.scope_kind == Tier1ScopeKind::ExecutorProfile {
            return Ok(ContextLoadOutcome::Rejected(error_response(
                "executor_profile_tuning_not_enrolled",
                "Live Control tuning for executor_profile is disabled until authoritative host-profile enrollment and heartbeat consumers are wired",
                501,
            )?));
        }

        let sink_provider_kind = if patch.scope_kind == Tier1ScopeKind::Sink {
            match verify_active_cloud_api_sink(database, &patch.scope_id).await? {
                Ok(pk) => Some(pk),
                Err(resp) => return Ok(ContextLoadOutcome::Rejected(resp)),
            }
        } else {
            None
        };

        let scope_sql = format!(
            "SELECT {SELECT_SCOPE_ROW_COLUMNS}
               FROM tier1_tuning_scopes
              WHERE scope_kind = ?1 AND scope_id = ?2"
        );
        let row: Option<ScopeRow> = database
            .prepare(&scope_sql)
            .bind(&[
                value_string(patch.scope_kind.as_str()),
                value_string(&patch.scope_id),
            ])?
            .first(None)
            .await?;

        let mut ctx = if let Some(ref r) = row {
            let parsed_cfg = decode_verified_scope_config(
                &r.active_tunables_json,
                patch.scope_kind,
                &r.active_digest_hex,
                &patch.scope_id,
            )?;
            let parsed_lkg = decode_verified_scope_config(
                &r.lkg_tunables_json,
                patch.scope_kind,
                &r.lkg_digest_hex,
                &patch.scope_id,
            )?;
            existing_lkg.insert(
                (patch.scope_kind, patch.scope_id.clone()),
                ExistingScopeLkg {
                    config: parsed_lkg,
                    policy_activation_seq: r.lkg_policy_activation_seq,
                    policy_envelope_digest_hex: r.lkg_policy_envelope_digest_hex.clone(),
                },
            );
            ScopeValidationContext {
                current: Some(parsed_cfg),
                current_revision: r.config_revision,
                last_applied_at_ms: Some(r.last_applied_at_ms),
                sink_provider_kind,
                ..Default::default()
            }
        } else {
            ScopeValidationContext {
                sink_provider_kind,
                ..Default::default()
            }
        };

        if patch.scope_kind == Tier1ScopeKind::Dataset {
            let Some(live) = load_live_dataset_sync_state(database, &patch.scope_id).await? else {
                return Ok(ContextLoadOutcome::Rejected(error_response(
                    "unregistered_scope",
                    &format!(
                        "Dataset '{}' does not have an active compiled dataset policy",
                        patch.scope_id
                    ),
                    404,
                )?));
            };

            // #4 + #5: If the persisted Tier-1 scope row was created under an older
            // policy activation or lags behind an out-of-band operator write to
            // `dataset_tunable_configs`, NEVER reactivate stale overrides from the
            // superseded row; instead rebase `ctx.current` strictly onto the live
            // `dataset_tunable_configs` state for the current `active_activation_seq`
            // (empty baseline on fresh activation) while preserving `current_revision`
            // and `last_applied_at_ms` for CAS & cooldown enforcement.
            let synchronized_with_live = row.as_ref().is_some_and(|r| {
                r.policy_activation_seq == Some(live.active_activation_seq)
                    && r.policy_envelope_digest_hex.as_deref()
                        == Some(live.active_allowed_envelope_digest_hex.as_str())
                    && r.synced_tunable_revision == Some(live.live_synced_tunable_revision)
            });
            if !synchronized_with_live {
                let live_tier1 = dataset_tier1_from_applied(&live.live_applied, &live.effective);
                ctx.current = if live_tier1 == DatasetTier1Tunables::default() {
                    None
                } else {
                    Some(Tier1ScopeConfig::Dataset(live_tier1))
                };
            }

            ctx.approved_cf_proxy_legs = Some(live.approved_cf_proxy_legs.clone());
            // R14-H7: Load authoritative sealed per-account concurrency ceilings from active
            // `v2_archive_sink_inventory` tags (`cf_account_max_concurrent_shards`), omitting
            // any unsealed account so shard mutations continue to fail closed unless sealed!
            let account_caps =
                load_cf_proxy_leg_account_caps(database, &live.effective, false).await?;
            ctx.cf_proxy_leg_account_caps = Some(account_caps.clone());
            ctx.approved_archive_sinks = Some(live.approved_archive_sinks.clone());
            ctx.max_plaintext_pack_bytes = Some(live.max_plaintext_pack_bytes);
            ctx.dataset_policy = Some(live.envelope_context.clone());

            dataset_account_caps.insert(patch.scope_id.clone(), account_caps);
            dataset_sync.insert(patch.scope_id.clone(), live);
        }

        contexts.insert((patch.scope_kind, patch.scope_id.clone()), ctx);
    }

    Ok(ContextLoadOutcome::Ready(LoadedScopeContexts {
        contexts,
        dataset_sync,
        dataset_account_caps,
        existing_lkg,
    }))
}

#[expect(
    clippy::too_many_lines,
    reason = "indexed pagination, fail-closed active/LKG verification, and diagnostics snapshot"
)]
async fn handle_diagnostics(
    request: &Request,
    database: &D1Database,
    now_ms: u64,
) -> Result<Response> {
    let url = request.url()?;
    let mut exact_kind: Option<String> = None;
    let mut exact_id: Option<String> = None;
    let mut after_kind: Option<String> = None;
    let mut after_id: Option<String> = None;
    let mut limit: u64 = DEFAULT_DIAGNOSTICS_SCOPE_LIMIT;

    for (k, v) in url.query_pairs() {
        match k.as_ref() {
            "scope_kind" => exact_kind = Some(v.into_owned()),
            "scope_id" => exact_id = Some(v.into_owned()),
            "after_scope_kind" => after_kind = Some(v.into_owned()),
            "after_scope_id" => after_id = Some(v.into_owned()),
            "limit" => {
                let Ok(parsed) = v.parse::<u64>() else {
                    return error_response(
                        "invalid_query",
                        "limit must be an integer between 1 and 128",
                        400,
                    );
                };
                if parsed == 0 || parsed > MAX_DIAGNOSTICS_SCOPE_LIMIT {
                    return error_response("invalid_query", "limit must be between 1 and 128", 400);
                }
                limit = parsed;
            }
            _ => {}
        }
    }

    let freeze = load_freeze_state(database).await?;

    let (scopes, next_cursor): (Vec<ScopeRow>, Option<Value>) = match (exact_kind, exact_id) {
        (Some(kind), Some(id)) => {
            let Some(scope_kind) = Tier1ScopeKind::parse(&kind).filter(|_| valid_scope_id(&id))
            else {
                return error_response(
                    "invalid_query",
                    "scope_kind and scope_id must be valid Tier-1 scope identifiers",
                    400,
                );
            };
            if let Some(rejection) =
                reject_legacy_shadow_targets(database, std::iter::once((scope_kind, id.as_str())))
                    .await?
            {
                return Ok(rejection);
            }
            let sql = format!(
                "SELECT {SELECT_SCOPE_ROW_COLUMNS}
                   FROM tier1_tuning_scopes
                  WHERE scope_kind = ?1 AND scope_id = ?2"
            );
            let row: Option<ScopeRow> = database
                .prepare(&sql)
                .bind(&[value_string(&kind), value_string(&id)])?
                .first(None)
                .await?;
            (row.into_iter().collect(), None)
        }
        (Some(_), None) | (None, Some(_)) => {
            return error_response(
                "invalid_query",
                "scope_kind and scope_id must both be provided for exact lookup",
                400,
            );
        }
        (None, None) => {
            let fetch_limit = limit.saturating_add(1);
            let mut rows: Vec<ScopeRow> = match (after_kind, after_id) {
                (Some(ak), Some(ai)) => {
                    if Tier1ScopeKind::parse(&ak).is_none() || !valid_scope_id(&ai) {
                        return error_response(
                            "invalid_query",
                            "after_scope_kind and after_scope_id must be valid Tier-1 scope identifiers",
                            400,
                        );
                    }
                    let sql = format!(
                        "SELECT {SELECT_SCOPE_ROW_COLUMNS}
                           FROM tier1_tuning_scopes
                          WHERE (scope_kind, scope_id) > (?1, ?2)
                          ORDER BY scope_kind, scope_id
                          LIMIT ?3"
                    );
                    database
                        .prepare(&sql)
                        .bind(&[
                            value_string(&ak),
                            value_string(&ai),
                            value_u64(fetch_limit)?,
                        ])?
                        .all()
                        .await?
                        .results()?
                }
                (Some(_), None) | (None, Some(_)) => {
                    return error_response(
                        "invalid_query",
                        "after_scope_kind and after_scope_id must both be provided for cursor pagination",
                        400,
                    );
                }
                (None, None) => {
                    let sql = format!(
                        "SELECT {SELECT_SCOPE_ROW_COLUMNS}
                           FROM tier1_tuning_scopes
                          ORDER BY scope_kind, scope_id
                          LIMIT ?1"
                    );
                    database
                        .prepare(&sql)
                        .bind(&[value_u64(fetch_limit)?])?
                        .all()
                        .await?
                        .results()?
                }
            };
            let has_more = u64::try_from(rows.len()).unwrap_or(u64::MAX) > limit;
            if has_more {
                rows.truncate(usize::try_from(limit).unwrap_or(128));
            }
            let cursor = if has_more {
                rows.last().map(|last| {
                    json!({
                        "after_scope_kind": last.scope_kind,
                        "after_scope_id": last.scope_id,
                    })
                })
            } else {
                None
            };
            (rows, cursor)
        }
    };

    // Indexed on `tier1_tuning_audit_events_created_idx (created_at_ms DESC, event_id DESC)`.
    let audit: Vec<AuditEventRow> = database
        .prepare(
            "SELECT event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                    prev_revision, new_revision, actor, reason, evidence_ref, freeze_epoch,
                    created_at_ms
               FROM tier1_tuning_audit_events
              ORDER BY created_at_ms DESC, event_id DESC
              LIMIT ?1",
        )
        .bind(&[value_u64(MAX_DIAGNOSTICS_AUDIT_ROWS)?])?
        .all()
        .await?
        .results()?;

    // Indexed per cadence on `v2_cf_cost_perf_rollups_cadence_window_idx (cadence, window_end_ms DESC)`.
    let mut rollups: Vec<LatestRollupSummary> = database
        .prepare(
            "SELECT rollup_id, cadence, window_end_ms, verified_bytes,
                    cpu_ms_per_mib, derived_usd_per_tib, rate_429_ratio, wasted_byte_ratio
               FROM v2_cf_cost_perf_rollups
              WHERE cadence = 'weekly'
              ORDER BY window_end_ms DESC
              LIMIT 2",
        )
        .all()
        .await?
        .results()?;
    let monthly_rollups: Vec<LatestRollupSummary> = database
        .prepare(
            "SELECT rollup_id, cadence, window_end_ms, verified_bytes,
                    cpu_ms_per_mib, derived_usd_per_tib, rate_429_ratio, wasted_byte_ratio
               FROM v2_cf_cost_perf_rollups
              WHERE cadence = 'monthly'
              ORDER BY window_end_ms DESC
              LIMIT 2",
        )
        .all()
        .await?
        .results()?;
    rollups.extend(monthly_rollups);
    rollups.sort_by_key(|b| std::cmp::Reverse(b.window_end_ms));

    // #21 + R3-M10 + R4-M8 + R4-M10: Bulk-fetch live dataset policies/tunables in
    // <= 2 D1 queries for the entire page (staying strictly below the 50-query budget),
    // verify EVERY scope row's active and LKG payloads against kind + digest, and
    // compute live active_digest_hex & policy binding from the live projection when unsynced.
    let dataset_scope_ids: Vec<String> = scopes
        .iter()
        .filter(|s| s.scope_kind == "dataset")
        .map(|s| s.scope_id.clone())
        .collect();
    let live_datasets = if dataset_scope_ids.is_empty() {
        BTreeMap::new()
    } else {
        load_live_dataset_sync_states_bulk(database, &dataset_scope_ids).await?
    };

    let mut scope_views = Vec::with_capacity(scopes.len());
    for s in scopes {
        let kind = Tier1ScopeKind::parse(&s.scope_kind).ok_or_else(|| {
            worker::Error::RustError(format!(
                "corrupt tier1_tuning_scopes scope_kind '{}' for {}",
                s.scope_kind, s.scope_id
            ))
        })?;
        let cached_active_cfg = decode_verified_scope_config(
            &s.active_tunables_json,
            kind,
            &s.active_digest_hex,
            &s.scope_id,
        )?;
        let lkg_cfg = decode_verified_scope_config(
            &s.lkg_tunables_json,
            kind,
            &s.lkg_digest_hex,
            &s.scope_id,
        )?;
        let baseline_cfg = decode_verified_scope_config(
            &s.baseline_tunables_json,
            kind,
            &s.baseline_digest_hex,
            &s.scope_id,
        )?;
        let (
            effective_active,
            effective_active_digest_hex,
            effective_policy_activation_seq,
            effective_policy_envelope_digest_hex,
            effective_synced_tunable_revision,
            synchronized_with_live,
            cached_snapshot_field,
        ) = if kind == Tier1ScopeKind::Dataset {
            if let Some(live) = live_datasets.get(&s.scope_id) {
                let is_synced = s.policy_activation_seq == Some(live.active_activation_seq)
                    && s.policy_envelope_digest_hex.as_deref()
                        == Some(live.active_allowed_envelope_digest_hex.as_str())
                    && s.synced_tunable_revision == Some(live.live_synced_tunable_revision);
                if is_synced {
                    (
                        serde_json::to_value(&cached_active_cfg)?,
                        s.active_digest_hex.clone(),
                        s.policy_activation_seq,
                        s.policy_envelope_digest_hex.clone(),
                        s.synced_tunable_revision,
                        true,
                        Value::Null,
                    )
                } else {
                    let live_proj = Tier1ScopeConfig::Dataset(dataset_tier1_from_applied(
                        &live.live_applied,
                        &live.effective,
                    ));
                    let (_, live_digest_hex) =
                        live_proj.canonical_json_and_digest().map_err(|err| {
                            worker::Error::RustError(format!(
                                "canonicalize live dataset projection failed: {err}"
                            ))
                        })?;
                    (
                        serde_json::to_value(&live_proj)?,
                        live_digest_hex,
                        Some(live.active_activation_seq),
                        Some(live.active_allowed_envelope_digest_hex.clone()),
                        Some(live.live_synced_tunable_revision),
                        false,
                        json!({
                            "config_revision": s.config_revision,
                            "active_digest_hex": s.active_digest_hex,
                            "policy_activation_seq": s.policy_activation_seq,
                            "policy_envelope_digest_hex": s.policy_envelope_digest_hex,
                            "synced_tunable_revision": s.synced_tunable_revision,
                            "tunables": serde_json::to_value(&cached_active_cfg)?,
                        }),
                    )
                }
            } else {
                let empty_proj = Tier1ScopeConfig::Dataset(DatasetTier1Tunables::default());
                let (_, empty_digest_hex) =
                    empty_proj.canonical_json_and_digest().map_err(|err| {
                        worker::Error::RustError(format!(
                            "canonicalize empty dataset projection failed: {err}"
                        ))
                    })?;
                (
                    serde_json::to_value(&empty_proj)?,
                    empty_digest_hex,
                    None,
                    None,
                    None,
                    false,
                    json!({
                        "config_revision": s.config_revision,
                        "active_digest_hex": s.active_digest_hex,
                        "policy_activation_seq": s.policy_activation_seq,
                        "policy_envelope_digest_hex": s.policy_envelope_digest_hex,
                        "synced_tunable_revision": s.synced_tunable_revision,
                        "tunables": serde_json::to_value(&cached_active_cfg)?,
                    }),
                )
            }
        } else {
            (
                serde_json::to_value(&cached_active_cfg)?,
                s.active_digest_hex.clone(),
                s.policy_activation_seq,
                s.policy_envelope_digest_hex.clone(),
                s.synced_tunable_revision,
                true,
                Value::Null,
            )
        };

        scope_views.push(json!({
            "scope_kind": s.scope_kind,
            "scope_id": s.scope_id,
            "config_revision": s.config_revision,
            "synchronized_with_live": synchronized_with_live,
            "active": effective_active,
            "active_digest_hex": effective_active_digest_hex,
            "cached_tier1_snapshot": cached_snapshot_field,
            "lkg_revision": s.lkg_revision,
            "lkg": serde_json::to_value(&lkg_cfg)?,
            "lkg_digest_hex": s.lkg_digest_hex,
            "baseline": serde_json::to_value(&baseline_cfg)?,
            "baseline_digest_hex": s.baseline_digest_hex,
            "policy_activation_seq": effective_policy_activation_seq,
            "policy_envelope_digest_hex": effective_policy_envelope_digest_hex,
            "lkg_policy_activation_seq": s.lkg_policy_activation_seq,
            "lkg_policy_envelope_digest_hex": s.lkg_policy_envelope_digest_hex,
            "synced_tunable_revision": effective_synced_tunable_revision,
            "observation_started_at_ms": s.observation_started_at_ms,
            "last_applied_at_ms": s.last_applied_at_ms,
            "last_applied_by": s.last_applied_by,
            "last_bundle_id": s.last_bundle_id,
            "updated_at_ms": s.updated_at_ms,
        }));
    }

    json_response(
        &json!({
            "schema": TIER1_TUNING_BUNDLE_SCHEMA,
            "observed_at_ms": now_ms,
            "freeze_state": {
                "frozen": freeze.frozen != 0,
                "freeze_epoch": freeze.freeze_epoch,
                "crypto_grant_v2_enabled": freeze.crypto_grant_v2_enabled != 0,
                "byte_mover_grant_v2_enabled": freeze.byte_mover_grant_v2_enabled != 0,
                "updated_by": freeze.updated_by,
                "audit_reason": freeze.audit_reason,
                "updated_at_ms": freeze.updated_at_ms,
            },
            "kernel_bounds": tier1_kernel_bounds_descriptor(),
            "scopes": scope_views,
            "next_cursor": next_cursor,
            "recent_audit_events": audit,
            "recent_cost_perf_rollups": rollups,
        }),
        200,
    )
}

#[expect(
    clippy::too_many_lines,
    reason = "single atomic all-or-nothing preview/apply pipeline sharing exact validation, idempotency, live dataset sync, and D1 batch commit"
)]
async fn handle_preview_or_apply(
    request: &mut Request,
    env: &worker::Env,
    database: &D1Database,
    actor: &str,
    commit: bool,
) -> Result<Response> {
    let raw_body = match read_bounded_utf8_body(request, MAX_TUNING_BUNDLE_JSONC_BYTES).await {
        Ok(s) => s,
        Err(resp) => return Ok(resp),
    };

    let bundle = match parse_tier1_bundle_jsonc(&raw_body) {
        Ok(b) => b,
        Err(report) => return json_response(&json!(report), 400),
    };

    let precheck_now_ms = current_wall_ms();
    // Pre-D1 stateless kernel & HARD_SEALED pre-check: reject malformed/hard-sealed/out-of-bounds
    // bundles with HTTP 400 at zero D1 read cost before checking scope registration or state.
    if let Err(err_report) = validate_tier1_bundle(
        &bundle,
        &BTreeMap::new(),
        precheck_now_ms,
        false,
        false,
        false,
    ) {
        return json_response(&json!(err_report), 400);
    }
    if let Some(rejection) = reject_legacy_shadow_targets(
        database,
        bundle
            .scopes
            .iter()
            .map(|scope| (scope.scope_kind, scope.scope_id.as_str())),
    )
    .await?
    {
        return Ok(rejection);
    }

    // R5-M4: Check canonical idempotency key BEFORE evaluating current deployment v2 flags
    // so retrying a previously committed apply after disabling v2 returns its stored receipt.
    let canonical_request_digest_hex = canonical_bundle_digest_hex(&bundle);
    if commit
        && let Some(replay_or_conflict) = check_idempotent_request(
            database,
            &bundle.apply_request_id,
            "apply",
            &canonical_request_digest_hex,
        )
        .await?
    {
        return Ok(replay_or_conflict);
    }

    let freeze = load_freeze_state(database).await?;
    if freeze.frozen != 0 {
        let err = error_response(
            "tuning_frozen",
            "Tier-1 autonomous tuning is currently frozen by operator kill switch",
            409,
        )?;
        return if commit {
            replay_or_error(
                database,
                &bundle.apply_request_id,
                "apply",
                &canonical_request_digest_hex,
                err,
            )
            .await
        } else {
            Ok(err)
        };
    }
    if let Some(expected_ep) = bundle.expected_freeze_epoch
        && expected_ep != freeze.freeze_epoch
    {
        let err = error_response(
            "freeze_epoch_mismatch",
            &format!(
                "expected_freeze_epoch {expected_ep} disagrees with live freeze_epoch {}",
                freeze.freeze_epoch
            ),
            409,
        )?;
        return if commit {
            replay_or_error(
                database,
                &bundle.apply_request_id,
                "apply",
                &canonical_request_digest_hex,
                err,
            )
            .await
        } else {
            Ok(err)
        };
    }

    let loaded = match load_scope_contexts(database, &bundle).await? {
        ContextLoadOutcome::Ready(c) => c,
        ContextLoadOutcome::Rejected(resp) => {
            return if commit {
                replay_or_error(
                    database,
                    &bundle.apply_request_id,
                    "apply",
                    &canonical_request_digest_hex,
                    resp,
                )
                .await
            } else {
                Ok(resp)
            };
        }
    };

    // #6: Sample fresh wall clock AFTER body streaming and D1 reads so cooldown checks
    // and D1 commit timestamps align tightly with D1's live `unixepoch('now','subsec')`.
    let commit_now_ms = current_wall_ms();

    // Enforce cooldown & step-change limits for EVERY apply regardless of actor.
    // Emergency recovery uses `:rollback` (which is exempt from cooldown/step limits).
    let (mutations, report) =
        match validate_tier1_bundle(&bundle, &loaded.contexts, commit_now_ms, true, true, true) {
            Ok(ok) => ok,
            Err(err_report) => {
                let status = if err_report.issues.iter().all(|i| {
                    matches!(
                        i.constraint_source,
                        carrack_backup_contract::ai_tuning::ConstraintSource::CasConflict
                    )
                }) {
                    409
                } else {
                    400
                };
                let resp = json_response(&json!(err_report), status)?;
                return if commit {
                    replay_or_error(
                        database,
                        &bundle.apply_request_id,
                        "apply",
                        &canonical_request_digest_hex,
                        resp,
                    )
                    .await
                } else {
                    Ok(resp)
                };
            }
        };

    // R5-H2 + R7-M6: Gate resulting DataPlane/Sink configuration on BOTH Worker env AND
    // authoritative D1 v2 capability flags AFTER idempotency & mutation computation.
    let crypto_v2_enabled = crate::cf_data_plane_ops_routes::crypto_grant_v2_enabled(env)
        && freeze.crypto_grant_v2_enabled != 0;
    let byte_mover_v2_enabled = crate::cf_data_plane_ops_routes::byte_mover_grant_v2_enabled(env)
        && freeze.byte_mover_grant_v2_enabled != 0;
    for m in &mutations {
        if let Err((code, msg)) = check_v2_grant_capability_for_config(
            &m.new_config,
            m.prev_revision,
            crypto_v2_enabled,
            byte_mover_v2_enabled,
        ) {
            let resp = error_response(code, msg, 409)?;
            return if commit {
                replay_or_error(
                    database,
                    &bundle.apply_request_id,
                    "apply",
                    &canonical_request_digest_hex,
                    resp,
                )
                .await
            } else {
                Ok(resp)
            };
        }
    }

    // #5: Pre-compute and validate the synchronized `dataset_tunable_configs` JSON for
    // every dataset scope BEFORE preview returns or commit writes a single row.
    let mut planned_dataset_sync: BTreeMap<String, PlannedDatasetTunableSync> = BTreeMap::new();
    for m in &mutations {
        if m.scope_kind == Tier1ScopeKind::Dataset {
            let live = loaded.dataset_sync.get(&m.scope_id).ok_or_else(|| {
                worker::Error::RustError(format!(
                    "missing live dataset sync state for '{}'",
                    m.scope_id
                ))
            })?;
            let Tier1ScopeConfig::Dataset(ref ds_cfg) = m.new_config else {
                return Err(worker::Error::RustError(format!(
                    "unexpected config variant for dataset:{}",
                    m.scope_id
                )));
            };
            let merged_applied =
                merge_tier1_dataset_into_applied(&live.live_applied, &live.effective, ds_cfg);
            if let Err(err) =
                validate_applied_tunables_against_policy(&live.effective, &merged_applied)
            {
                let resp = error_response(
                    "tunable_out_of_envelope",
                    &format!(
                        "Dataset '{}' merged tunables violate live EffectiveDatasetPolicy: {err}",
                        m.scope_id
                    ),
                    400,
                )?;
                return if commit {
                    replay_or_error(
                        database,
                        &bundle.apply_request_id,
                        "apply",
                        &canonical_request_digest_hex,
                        resp,
                    )
                    .await
                } else {
                    Ok(resp)
                };
            }
            // R4-H2 + R5-H3: Validate reverse rollback transition from the proposed state BEFORE
            // accepting enrollment or mutation, and accept empty fallback ONLY when D1's
            // policy-rotation fallback precondition is ALSO satisfied.
            let mut proposed_live = live.clone();
            proposed_live.live_applied = merged_applied.clone();
            let empty_caps = BTreeMap::new();
            let scope_account_caps = loaded
                .dataset_account_caps
                .get(&m.scope_id)
                .unwrap_or(&empty_caps);
            let rollback_restorable = if m.prev_revision == 0 {
                let Tier1ScopeConfig::Dataset(ref baseline_ds) = m.prev_config else {
                    return Err(worker::Error::RustError(format!(
                        "unexpected prev_config variant for dataset:{}",
                        m.scope_id
                    )));
                };
                validate_dataset_target_against_live_tier1(
                    &m.scope_id,
                    &proposed_live,
                    baseline_ds,
                    scope_account_caps,
                )
                .is_some()
            } else {
                let existing = loaded
                    .existing_lkg
                    .get(&(Tier1ScopeKind::Dataset, m.scope_id.clone()));
                let saved_lkg_restorable = existing
                    .and_then(|e| match &e.config {
                        Tier1ScopeConfig::Dataset(lkg_ds) => Some(lkg_ds),
                        _ => None,
                    })
                    .is_some_and(|lkg_ds| {
                        validate_dataset_target_against_live_tier1(
                            &m.scope_id,
                            &proposed_live,
                            lkg_ds,
                            scope_account_caps,
                        )
                        .is_some()
                    });
                let empty_fallback_allowed_by_d1 = existing.is_some_and(|e| {
                    e.policy_activation_seq != Some(live.active_activation_seq)
                        || e.policy_envelope_digest_hex.as_deref()
                            != Some(live.active_allowed_envelope_digest_hex.as_str())
                });
                saved_lkg_restorable
                    || (empty_fallback_allowed_by_d1
                        && validate_dataset_target_against_live_tier1(
                            &m.scope_id,
                            &proposed_live,
                            &DatasetTier1Tunables::default(),
                            scope_account_caps,
                        )
                        .is_some())
            };
            if !rollback_restorable {
                let resp = error_response(
                    "lkg_rollback_unrestorable",
                    &format!(
                        "Dataset '{}' proposed change cannot be safely rolled back to its saved LKG baseline under live Tier-1 bounds/caps",
                        m.scope_id
                    ),
                    400,
                )?;
                return if commit {
                    replay_or_error(
                        database,
                        &bundle.apply_request_id,
                        "apply",
                        &canonical_request_digest_hex,
                        resp,
                    )
                    .await
                } else {
                    Ok(resp)
                };
            }

            // R4-M7: Skip rewriting `dataset_tunable_configs` (and bumping global `policy_epoch`)
            // when the merged authoritative dataset scalars are already identical!
            let authoritative_unchanged = merged_applied == live.live_applied
                && (live.live_synced_tunable_revision > 0
                    || merged_applied == empty_applied_tunables());
            let planned_sync = if authoritative_unchanged {
                PlannedDatasetTunableSync {
                    synced_tunable_rev: live.live_synced_tunable_revision,
                    write: None,
                }
            } else {
                let tunables_json = serde_json::to_string(&merged_applied)?;
                let next_tunable_rev = live.current_tunable_row_revision.saturating_add(1);
                PlannedDatasetTunableSync {
                    synced_tunable_rev: next_tunable_rev,
                    write: Some((next_tunable_rev, tunables_json)),
                }
            };
            planned_dataset_sync.insert(m.scope_id.clone(), planned_sync);
        }
    }

    if !commit {
        return json_response(
            &json!({
                "valid": true,
                "freeze_epoch": freeze.freeze_epoch,
                "report": report,
                "scope_count": mutations.len(),
            }),
            200,
        );
    }

    let (bundle_id, event_prefix) =
        bounded_bundle_and_event_ids("apply", commit_now_ms, &bundle.apply_request_id);
    let audit_expires_at_ms = commit_now_ms.saturating_add(DEFAULT_AUDIT_RETENTION_MS);
    let req_expires_at_ms = commit_now_ms.saturating_add(DEFAULT_REQUEST_IDEMPOTENCY_RETENTION_MS);

    let applied_scopes: Vec<Value> = mutations
        .iter()
        .map(|m| {
            json!({
                "scope_kind": m.scope_kind.as_str(),
                "scope_id": m.scope_id,
                "prev_revision": m.prev_revision,
                "new_revision": m.new_revision,
                "digest_hex": m.new_digest_hex,
                "synced_tunable_revision": (m.scope_kind == Tier1ScopeKind::Dataset)
                    .then(|| planned_dataset_sync.get(&m.scope_id).map(|p| p.synced_tunable_rev))
                    .flatten(),
            })
        })
        .collect();

    // #20: Persist a compact bounded replay receipt (excluding verbose per-field `report`
    // diffs) so even 16-scope applies stay strictly below the 65,536-byte column cap.
    let stored_receipt = json!({
        "applied": true,
        "idempotent_replay": false,
        "bundle_id": bundle_id,
        "apply_request_id": bundle.apply_request_id,
        "freeze_epoch": freeze.freeze_epoch,
        "scopes": applied_scopes,
    });
    let stored_receipt_json = serde_json::to_string(&stored_receipt)?;

    let response_payload = json!({
        "applied": true,
        "idempotent_replay": false,
        "bundle_id": bundle_id,
        "apply_request_id": bundle.apply_request_id,
        "freeze_epoch": freeze.freeze_epoch,
        "scopes": applied_scopes,
        "report": report,
    });

    let mut statements = Vec::with_capacity(1 + mutations.len() * 3);

    // 1. Atomically claim `apply_request_id` FIRST inside the D1 batch so concurrent
    // duplicate/colliding requests (even across disjoint scopes) abort cleanly.
    statements.push(
        database
            .prepare(
                "INSERT INTO tier1_tuning_requests (
                     apply_request_id, action, canonical_request_digest_hex,
                     response_json, created_at_ms, expires_at_ms
                 ) VALUES (?1, 'apply', ?2, ?3, ?4, ?5)",
            )
            .bind(&[
                value_string(&bundle.apply_request_id),
                value_string(&canonical_request_digest_hex),
                value_string(&stored_receipt_json),
                value_u64(commit_now_ms)?,
                value_u64(req_expires_at_ms)?,
            ])?,
    );

    for (idx, m) in mutations.iter().enumerate() {
        let (prev_json, prev_digest_hex) =
            m.prev_config.canonical_json_and_digest().map_err(|err| {
                worker::Error::RustError(format!("canonicalize prev_config failed: {err}"))
            })?;
        let event_id = format!("{event_prefix}-{idx}");
        let policy_binding = loaded
            .contexts
            .get(&(m.scope_kind, m.scope_id.clone()))
            .and_then(|c| c.dataset_policy.as_ref());
        let policy_act_seq = policy_binding.map(|p| p.activation_seq);
        let policy_env_digest = policy_binding.map(|p| p.allowed_envelope_digest_hex.as_str());

        // 2. For dataset scopes, synchronize `dataset_tunable_configs` BEFORE updating
        // `tier1_tuning_scopes` so Migration 0122's `synced_tunable_revision` trigger
        // verifies the exact new revision inside the same atomic D1 batch (#5).
        let synced_tunable_rev_val = if m.scope_kind == Tier1ScopeKind::Dataset {
            let live = loaded.dataset_sync.get(&m.scope_id).ok_or_else(|| {
                worker::Error::RustError(format!("missing dataset sync for '{}'", m.scope_id))
            })?;
            let planned_sync = planned_dataset_sync.get(&m.scope_id).ok_or_else(|| {
                worker::Error::RustError(format!("missing planned sync for '{}'", m.scope_id))
            })?;
            if let Some((next_tunable_rev, ref tunables_json)) = planned_sync.write {
                statements.push(build_dataset_tunable_sync_statement(
                    database,
                    &m.scope_id,
                    live,
                    next_tunable_rev,
                    tunables_json,
                    actor,
                    &bundle.reason,
                    commit_now_ms,
                )?);
            }
            value_u64(planned_sync.synced_tunable_rev)?
        } else {
            worker::wasm_bindgen::JsValue::NULL
        };

        // 3. Unconditional INSERT fires BEFORE INSERT trigger asserting frozen=0,
        // exact freeze_epoch, live DB clock freshness, and exact CAS prev_revision.
        statements.push(
            database
                .prepare(
                    "INSERT INTO tier1_tuning_audit_events (
                         event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                         prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                         actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
                     ) VALUES (?1, ?2, ?3, 'apply', ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                )
                .bind(&[
                    value_string(&event_id),
                    value_string(&bundle_id),
                    value_string(&bundle.apply_request_id),
                    value_string(m.scope_kind.as_str()),
                    value_string(&m.scope_id),
                    value_u64(m.prev_revision)?,
                    value_u64(m.new_revision)?,
                    value_string(&prev_json),
                    value_string(&m.new_json),
                    value_string(actor),
                    value_string(&bundle.reason),
                    value_opt_string(bundle.evidence_ref.as_deref()),
                    value_u64(freeze.freeze_epoch)?,
                    value_u64(commit_now_ms)?,
                    value_u64(audit_expires_at_ms)?,
                ])?,
        );

        let policy_seq_val = match policy_act_seq {
            Some(v) => value_u64(v)?,
            None => worker::wasm_bindgen::JsValue::NULL,
        };

        if m.prev_revision == 0 {
            statements.push(
                database
                    .prepare(
                        "INSERT INTO tier1_tuning_scopes (
                             scope_kind, scope_id, config_revision,
                             active_tunables_json, active_digest_hex,
                             lkg_revision, lkg_tunables_json, lkg_digest_hex,
                             baseline_tunables_json, baseline_digest_hex,
                             policy_activation_seq, policy_envelope_digest_hex,
                             lkg_policy_activation_seq, lkg_policy_envelope_digest_hex,
                             baseline_policy_activation_seq, baseline_policy_envelope_digest_hex,
                             synced_tunable_revision, observation_started_at_ms,
                             last_applied_at_ms, last_applied_by, last_bundle_id, updated_at_ms
                         ) VALUES (
                             ?1, ?2, 1, ?3, ?4, 0, ?5, ?6, ?5, ?6, ?7, ?8, ?7, ?8, ?7, ?8, ?9,
                             CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                             ?10, ?11, ?12, ?10
                         )",
                    )
                    .bind(&[
                        value_string(m.scope_kind.as_str()),
                        value_string(&m.scope_id),
                        value_string(&m.new_json),
                        value_string(&m.new_digest_hex),
                        value_string(&prev_json),
                        value_string(&prev_digest_hex),
                        policy_seq_val,
                        value_opt_string(policy_env_digest),
                        synced_tunable_rev_val,
                        value_u64(commit_now_ms)?,
                        value_string(actor),
                        value_string(&bundle_id),
                    ])?,
            );
        } else {
            statements.push(
                database
                    .prepare(
                        "UPDATE tier1_tuning_scopes
                            SET config_revision = ?3,
                                active_tunables_json = ?4,
                                active_digest_hex = ?5,
                                policy_activation_seq = ?6,
                                policy_envelope_digest_hex = ?7,
                                synced_tunable_revision = ?8,
                                observation_started_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                                last_applied_at_ms = ?9,
                                last_applied_by = ?10,
                                last_bundle_id = ?11,
                                updated_at_ms = ?9
                          WHERE scope_kind = ?1
                            AND scope_id = ?2
                            AND config_revision = ?12",
                    )
                    .bind(&[
                        value_string(m.scope_kind.as_str()),
                        value_string(&m.scope_id),
                        value_u64(m.new_revision)?,
                        value_string(&m.new_json),
                        value_string(&m.new_digest_hex),
                        policy_seq_val,
                        value_opt_string(policy_env_digest),
                        synced_tunable_rev_val,
                        value_u64(commit_now_ms)?,
                        value_string(actor),
                        value_string(&bundle_id),
                        value_u64(m.prev_revision)?,
                    ])?,
            );
        }
    }

    if let Err(err) = database.batch(statements).await {
        let conflict = error_response(
            "tuning_apply_conflict",
            &format!(
                "Atomic Tier-1 apply aborted (CAS, freeze, policy sync, or idempotency): {err}"
            ),
            409,
        )?;
        return replay_or_error(
            database,
            &bundle.apply_request_id,
            "apply",
            &canonical_request_digest_hex,
            conflict,
        )
        .await;
    }

    json_response(&response_payload, 200)
}

#[expect(
    clippy::too_many_lines,
    reason = "atomic idempotent rollback/promote_lkg/reset_baseline with live dataset policy validation and D1 batch commit"
)]
async fn handle_rollback_or_promote(
    request: &mut Request,
    env: &worker::Env,
    database: &D1Database,
    actor: &str,
    mode: ScopeMutationMode,
) -> Result<Response> {
    let raw_body = match read_bounded_utf8_body(request, 16_384).await {
        Ok(s) => s,
        Err(resp) => return Ok(resp),
    };
    let parsed_val = match parse_strict_jsonc_value(&raw_body, 16_384) {
        Ok(v) => v,
        Err(err) => {
            return error_response(
                "invalid_request",
                &format!("Invalid strict JSONC request: {err}"),
                400,
            );
        }
    };
    let req: RollbackOrPromoteRequest = match serde_json::from_value(parsed_val) {
        Ok(r) => r,
        Err(err) => {
            return error_response(
                "invalid_request",
                &format!("Invalid rollback/promote/reset_baseline request schema: {err}"),
                400,
            );
        }
    };

    if !valid_request_id(&req.apply_request_id) {
        return error_response("invalid_request", "Invalid apply_request_id", 400);
    }
    if !valid_printable_ascii(&req.reason, 8, 512) {
        return error_response(
            "invalid_request",
            "reason must be printable ASCII between 8 and 512 characters",
            400,
        );
    }
    if let Some(ref ev) = req.evidence_ref
        && !valid_printable_ascii(ev, 1, 256)
    {
        return error_response(
            "invalid_request",
            "evidence_ref must be printable ASCII between 1 and 256 characters",
            400,
        );
    }
    if req.scopes.is_empty() || req.scopes.len() > 16 {
        return error_response(
            "invalid_request",
            "scopes must contain between 1 and 16 entries",
            400,
        );
    }

    let mut seen = BTreeSet::new();
    for t in &req.scopes {
        if let Err((code, msg, status)) = validate_rollback_or_promote_target(t) {
            return error_response(code, msg, status);
        }
        if !seen.insert((t.scope_kind, t.scope_id.clone())) {
            return error_response("invalid_request", "Duplicate scope in request", 400);
        }
    }
    if let Some(rejection) = reject_legacy_shadow_targets(
        database,
        req.scopes
            .iter()
            .map(|scope| (scope.scope_kind, scope.scope_id.as_str())),
    )
    .await?
    {
        return Ok(rejection);
    }

    let action = mode.action_str();
    let promote_lkg = mode == ScopeMutationMode::PromoteLkg;

    let mut sorted_scopes: Vec<Value> = req
        .scopes
        .iter()
        .map(|s| {
            json!({
                "scope_kind": s.scope_kind.as_str(),
                "scope_id": s.scope_id,
                "expected_revision": s.expected_revision,
            })
        })
        .collect();
    sorted_scopes.sort_by(|a, b| {
        (
            a["scope_kind"].as_str().unwrap_or(""),
            a["scope_id"].as_str().unwrap_or(""),
        )
            .cmp(&(
                b["scope_kind"].as_str().unwrap_or(""),
                b["scope_id"].as_str().unwrap_or(""),
            ))
    });
    let canonical_req = json!({
        "action": action,
        "apply_request_id": req.apply_request_id,
        "expected_freeze_epoch": req.expected_freeze_epoch,
        "reason": req.reason,
        "evidence_ref": req.evidence_ref,
        "scopes": sorted_scopes,
    });
    let canonical_request_digest_hex = sha256_hex_bytes(canonical_req.to_string().as_bytes());

    if let Some(replay_or_conflict) = check_idempotent_request(
        database,
        &req.apply_request_id,
        action,
        &canonical_request_digest_hex,
    )
    .await?
    {
        return Ok(replay_or_conflict);
    }

    let freeze = load_freeze_state(database).await?;
    if promote_lkg && freeze.frozen != 0 {
        let err = error_response(
            "tuning_frozen",
            "Cannot promote LKG while Tier-1 tuning is frozen",
            409,
        )?;
        return replay_or_error(
            database,
            &req.apply_request_id,
            action,
            &canonical_request_digest_hex,
            err,
        )
        .await;
    }
    if let Some(expected_ep) = req.expected_freeze_epoch
        && expected_ep != freeze.freeze_epoch
    {
        let err = error_response(
            "freeze_epoch_mismatch",
            &format!(
                "expected_freeze_epoch {expected_ep} disagrees with live freeze_epoch {}",
                freeze.freeze_epoch
            ),
            409,
        )?;
        return replay_or_error(
            database,
            &req.apply_request_id,
            action,
            &canonical_request_digest_hex,
            err,
        )
        .await;
    }

    // R3-M3 + R3-M8: Load ALL target rows, active cloud_api sink metadata, and live
    // dataset sync state FIRST, then sample `commit_now_ms` immediately before
    // observation checks and batch construction.
    let mut loaded_targets = Vec::with_capacity(req.scopes.len());
    for target in &req.scopes {
        // R12-M4: Allow operator emergency `reset_baseline` on an already-enrolled sink even when
        // the sink is inactive (`draining`, `quarantined`, `observed`, or `retired`), while keeping
        // the active cloud_api sink requirement for ordinary `rollback` / `promote_lkg`.
        if target.scope_kind == Tier1ScopeKind::Sink
            && mode != ScopeMutationMode::ResetBaseline
            && let Err(resp) = verify_active_cloud_api_sink(database, &target.scope_id).await?
        {
            return replay_or_error(
                database,
                &req.apply_request_id,
                action,
                &canonical_request_digest_hex,
                resp,
            )
            .await;
        }
        let sql = format!(
            "SELECT {SELECT_SCOPE_ROW_COLUMNS}
               FROM tier1_tuning_scopes
              WHERE scope_kind = ?1 AND scope_id = ?2"
        );
        let row: Option<ScopeRow> = database
            .prepare(&sql)
            .bind(&[
                value_string(target.scope_kind.as_str()),
                value_string(&target.scope_id),
            ])?
            .first(None)
            .await?;
        let Some(row) = row else {
            let err = error_response(
                "scope_not_found",
                &format!(
                    "Tier-1 scope {}:{} does not exist",
                    target.scope_kind.as_str(),
                    target.scope_id
                ),
                404,
            )?;
            return replay_or_error(
                database,
                &req.apply_request_id,
                action,
                &canonical_request_digest_hex,
                err,
            )
            .await;
        };
        if row.config_revision != target.expected_revision {
            let err = error_response(
                "cas_revision_mismatch",
                &format!(
                    "Scope {}:{} expected_revision {} != active {}",
                    target.scope_kind.as_str(),
                    target.scope_id,
                    target.expected_revision,
                    row.config_revision
                ),
                409,
            )?;
            return replay_or_error(
                database,
                &req.apply_request_id,
                action,
                &canonical_request_digest_hex,
                err,
            )
            .await;
        }
        let live_dataset = if target.scope_kind == Tier1ScopeKind::Dataset {
            let Some(live) = load_live_dataset_sync_state(database, &target.scope_id).await? else {
                let err = error_response(
                    "unregistered_scope",
                    &format!(
                        "Dataset '{}' does not have an active compiled dataset policy",
                        target.scope_id
                    ),
                    404,
                )?;
                return replay_or_error(
                    database,
                    &req.apply_request_id,
                    action,
                    &canonical_request_digest_hex,
                    err,
                )
                .await;
            };
            Some(live)
        } else {
            None
        };
        loaded_targets.push((target, row, live_dataset));
    }

    // R3-M3: Sample wall clock AFTER all D1 reads complete.
    let commit_now_ms = current_wall_ms();

    let mut planned = Vec::with_capacity(loaded_targets.len());
    let mut summary = Vec::with_capacity(loaded_targets.len());

    for (target, row, live_dataset) in loaded_targets {
        let active_cfg = decode_verified_scope_config(
            &row.active_tunables_json,
            target.scope_kind,
            &row.active_digest_hex,
            &target.scope_id,
        )?;
        let lkg_cfg = decode_verified_scope_config(
            &row.lkg_tunables_json,
            target.scope_kind,
            &row.lkg_digest_hex,
            &target.scope_id,
        )?;
        let baseline_cfg = decode_verified_scope_config(
            &row.baseline_tunables_json,
            target.scope_kind,
            &row.baseline_digest_hex,
            &target.scope_id,
        )?;

        if promote_lkg {
            // R3-H5: Measure observation window strictly from D1-generated `observation_started_at_ms`.
            let earliest_promote_ms = row
                .observation_started_at_ms
                .saturating_add(TIER1_AUTONOMOUS_COOLDOWN_MS);
            if row.observation_started_at_ms == 0 || commit_now_ms < earliest_promote_ms {
                let err = error_response(
                    "promote_lkg_observation_window_unmet",
                    &format!(
                        "Scope {}:{} must complete the 15-minute post-change observation window before LKG promotion (earliest {}ms)",
                        target.scope_kind.as_str(),
                        target.scope_id,
                        earliest_promote_ms
                    ),
                    409,
                )?;
                return replay_or_error(
                    database,
                    &req.apply_request_id,
                    action,
                    &canonical_request_digest_hex,
                    err,
                )
                .await;
            }
        }

        let new_rev = row.config_revision.saturating_add(1);
        let mut fallback_to_empty_baseline = false;

        let (
            prev_audit_json,
            target_json,
            target_digest,
            next_lkg_rev,
            next_lkg_json,
            next_lkg_digest,
            policy_activation_seq,
            policy_envelope_digest_hex,
            next_lkg_policy_activation_seq,
            next_lkg_policy_envelope_digest_hex,
            synced_tunable_revision,
            dataset_sync_write,
        ) = if target.scope_kind == Tier1ScopeKind::Dataset {
            let live = live_dataset.ok_or_else(|| {
                worker::Error::RustError(format!(
                    "missing live dataset state for {}",
                    target.scope_id
                ))
            })?;
            let is_synchronized = row.policy_activation_seq == Some(live.active_activation_seq)
                && row.policy_envelope_digest_hex.as_deref()
                    == Some(live.active_allowed_envelope_digest_hex.as_str())
                && row.synced_tunable_revision == Some(live.live_synced_tunable_revision);
            let live_prev_json = if is_synchronized {
                row.active_tunables_json.clone()
            } else {
                let live_cfg = Tier1ScopeConfig::Dataset(dataset_tier1_from_applied(
                    &live.live_applied,
                    &live.effective,
                ));
                let (j, _) = live_cfg.canonical_json_and_digest().map_err(|err| {
                    worker::Error::RustError(format!(
                        "canonicalize live dataset prev failed: {err}"
                    ))
                })?;
                j
            };

            if mode == ScopeMutationMode::ResetBaseline {
                // R11-H4 + R12-M2 + R12-M3: Operator-only untuned reset back to the immutable
                // pre-enrollment baseline (or empty `{}` ONLY when policy rotation invalidated
                // the enrollment baseline), enforcing sealed target-account concurrency caps on
                // any `cf_proxy_max_concurrent_shards` change while keeping operator exemption
                // from Tier-1 autonomous step limits and preserving unrelated operator settings!
                let Tier1ScopeConfig::Dataset(baseline_ds) = baseline_cfg else {
                    return Err(worker::Error::RustError(format!(
                        "corrupt dataset:{} baseline variant",
                        target.scope_id
                    )));
                };
                // R14-H7: Load authoritative sealed per-account concurrency ceilings from
                // non-retired/non-observed `v2_archive_sink_inventory` tags so valid
                // `reset_baseline` shard restorations succeed while unsealed/exceeded caps fail closed!
                let reset_account_caps =
                    load_cf_proxy_leg_account_caps(database, &live.effective, true).await?;
                let (chosen_cfg, chosen_applied) = match validate_dataset_reset_baseline_candidate(
                    &live,
                    &baseline_ds,
                    Some(&reset_account_caps),
                ) {
                    Ok(applied) => (Tier1ScopeConfig::Dataset(baseline_ds), applied),
                    Err((code, msg)) => {
                        let baseline_policy_rotated = row.baseline_policy_activation_seq
                            != Some(live.active_activation_seq)
                            || row.baseline_policy_envelope_digest_hex.as_deref()
                                != Some(live.active_allowed_envelope_digest_hex.as_str());
                        // R13-M3: ONLY fall back to empty `{}` when policy rotation genuinely
                        // invalidated the enrollment baseline (`reset_baseline_violates_policy`).
                        // Unavailable or exceeded sealed shard account caps MUST return 409 rather
                        // than erasing a valid enrollment baseline to `{}`!
                        if code != "reset_baseline_violates_policy" || !baseline_policy_rotated {
                            let err = error_response(code, &msg, 409)?;
                            return replay_or_error(
                                database,
                                &req.apply_request_id,
                                action,
                                &canonical_request_digest_hex,
                                err,
                            )
                            .await;
                        }
                        fallback_to_empty_baseline = true;
                        let empty_ds = DatasetTier1Tunables::default();
                        match validate_dataset_reset_baseline_candidate(
                            &live,
                            &empty_ds,
                            Some(&reset_account_caps),
                        ) {
                            Ok(empty_applied) => {
                                (Tier1ScopeConfig::Dataset(empty_ds), empty_applied)
                            }
                            Err((fallback_code, fallback_msg)) => {
                                let err = error_response(
                                    fallback_code,
                                    &format!(
                                        "Dataset '{}' pre-enrollment baseline ({msg}) and empty reset fallback ({fallback_msg}) both failed policy or sealed account concurrency checks",
                                        target.scope_id
                                    ),
                                    409,
                                )?;
                                return replay_or_error(
                                    database,
                                    &req.apply_request_id,
                                    action,
                                    &canonical_request_digest_hex,
                                    err,
                                )
                                .await;
                            }
                        }
                    }
                };

                let (chosen_json, chosen_digest) =
                    chosen_cfg.canonical_json_and_digest().map_err(|err| {
                        worker::Error::RustError(format!(
                            "canonicalize dataset reset_baseline config failed: {err}"
                        ))
                    })?;

                let authoritative_unchanged = chosen_applied == live.live_applied
                    && (live.live_synced_tunable_revision > 0
                        || chosen_applied == empty_applied_tunables());
                let (synced_rev, sync_write) = if authoritative_unchanged {
                    (live.live_synced_tunable_revision, None)
                } else {
                    let applied_json = serde_json::to_string(&chosen_applied)?;
                    let next_tunable_rev = live.current_tunable_row_revision.saturating_add(1);
                    (
                        next_tunable_rev,
                        Some((live.clone(), next_tunable_rev, applied_json)),
                    )
                };
                (
                    live_prev_json,
                    chosen_json.clone(),
                    chosen_digest.clone(),
                    new_rev,
                    chosen_json,
                    chosen_digest,
                    Some(live.active_activation_seq),
                    Some(live.active_allowed_envelope_digest_hex.clone()),
                    Some(live.active_activation_seq),
                    Some(live.active_allowed_envelope_digest_hex.clone()),
                    Some(synced_rev),
                    sync_write,
                )
            } else if promote_lkg {
                if !is_synchronized {
                    let err = error_response(
                        "dataset_policy_or_tunables_superseded",
                        &format!(
                            "Dataset '{}' active policy or dataset_tunable_configs changed since last Tier-1 apply; cannot promote superseded snapshot to LKG",
                            target.scope_id
                        ),
                        409,
                    )?;
                    return replay_or_error(
                        database,
                        &req.apply_request_id,
                        action,
                        &canonical_request_digest_hex,
                        err,
                    )
                    .await;
                }
                (
                    live_prev_json,
                    row.active_tunables_json.clone(),
                    row.active_digest_hex.clone(),
                    new_rev,
                    row.active_tunables_json.clone(),
                    row.active_digest_hex.clone(),
                    Some(live.active_activation_seq),
                    Some(live.active_allowed_envelope_digest_hex.clone()),
                    Some(live.active_activation_seq),
                    Some(live.active_allowed_envelope_digest_hex.clone()),
                    Some(live.live_synced_tunable_revision),
                    None,
                )
            } else {
                let Tier1ScopeConfig::Dataset(lkg_ds) = lkg_cfg else {
                    return Err(worker::Error::RustError(format!(
                        "corrupt dataset:{} LKG variant",
                        target.scope_id
                    )));
                };
                let rollback_account_caps =
                    load_cf_proxy_leg_account_caps(database, &live.effective, false).await?;
                let (chosen_cfg, chosen_applied) = if let Some(valid_lkg_applied) =
                    validate_dataset_target_against_live_tier1(
                        &target.scope_id,
                        &live,
                        &lkg_ds,
                        &rollback_account_caps,
                    ) {
                    (Tier1ScopeConfig::Dataset(lkg_ds), valid_lkg_applied)
                } else {
                    fallback_to_empty_baseline = true;
                    let empty_ds = DatasetTier1Tunables::default();
                    let Some(valid_empty_applied) = validate_dataset_target_against_live_tier1(
                        &target.scope_id,
                        &live,
                        &empty_ds,
                        &rollback_account_caps,
                    ) else {
                        let err = error_response(
                            "rollback_target_violates_tier1_bounds",
                            &format!(
                                "Dataset '{}' rollback target and empty fallback both violate live Tier-1 kernel/policy/account bounds",
                                target.scope_id
                            ),
                            409,
                        )?;
                        return replay_or_error(
                            database,
                            &req.apply_request_id,
                            action,
                            &canonical_request_digest_hex,
                            err,
                        )
                        .await;
                    };
                    (Tier1ScopeConfig::Dataset(empty_ds), valid_empty_applied)
                };

                let (chosen_json, chosen_digest) =
                    chosen_cfg.canonical_json_and_digest().map_err(|err| {
                        worker::Error::RustError(format!(
                            "canonicalize dataset rollback config failed: {err}"
                        ))
                    })?;

                // R3-M9: Avoid rewriting `dataset_tunable_configs` (and bumping global policy_epoch)
                // when the authoritative dataset settings are already identical!
                let authoritative_unchanged = chosen_applied == live.live_applied
                    && (live.live_synced_tunable_revision > 0
                        || chosen_applied == empty_applied_tunables());
                let (synced_rev, sync_write) = if authoritative_unchanged {
                    (live.live_synced_tunable_revision, None)
                } else {
                    let applied_json = serde_json::to_string(&chosen_applied)?;
                    let next_tunable_rev = live.current_tunable_row_revision.saturating_add(1);
                    (
                        next_tunable_rev,
                        Some((live.clone(), next_tunable_rev, applied_json)),
                    )
                };
                (
                    live_prev_json,
                    chosen_json,
                    chosen_digest,
                    row.lkg_revision,
                    row.lkg_tunables_json.clone(),
                    row.lkg_digest_hex.clone(),
                    Some(live.active_activation_seq),
                    Some(live.active_allowed_envelope_digest_hex.clone()),
                    row.lkg_policy_activation_seq,
                    row.lkg_policy_envelope_digest_hex.clone(),
                    Some(synced_rev),
                    sync_write,
                )
            }
        } else if mode == ScopeMutationMode::ResetBaseline {
            // R11-H4: Non-dataset scopes always enrolled from canonical empty baseline `{}`;
            // resetting both active AND LKG back to pre-enrollment baseline works while frozen
            // and regardless of Worker v2 capability flags.
            let (chosen_json, chosen_digest) =
                baseline_cfg.canonical_json_and_digest().map_err(|err| {
                    worker::Error::RustError(format!(
                        "canonicalize non-dataset reset_baseline failed: {err}"
                    ))
                })?;
            (
                row.active_tunables_json.clone(),
                chosen_json.clone(),
                chosen_digest.clone(),
                new_rev,
                chosen_json,
                chosen_digest,
                row.policy_activation_seq,
                row.policy_envelope_digest_hex.clone(),
                row.policy_activation_seq,
                row.policy_envelope_digest_hex.clone(),
                row.synced_tunable_revision,
                None,
            )
        } else {
            // R6-H2 + R6-M2 + R7-M6: Enforce BOTH deployed Worker env AND authoritative D1
            // v2 capability flags on non-dataset promotion and rollback.
            let caps = WorkerV2Capabilities {
                crypto: CapabilityFlagPair {
                    env: crate::cf_data_plane_ops_routes::crypto_grant_v2_enabled(env),
                    d1: freeze.crypto_grant_v2_enabled != 0,
                },
                byte_mover: CapabilityFlagPair {
                    env: crate::cf_data_plane_ops_routes::byte_mover_grant_v2_enabled(env),
                    d1: freeze.byte_mover_grant_v2_enabled != 0,
                },
            };
            let (chosen_cfg, used_empty_fallback) = match resolve_non_dataset_rollback_or_promote(
                target.scope_kind,
                &active_cfg,
                &lkg_cfg,
                row.config_revision,
                caps,
                promote_lkg,
            ) {
                Ok(v) => v,
                Err((code, msg)) => {
                    let err = error_response(code, msg, 409)?;
                    return replay_or_error(
                        database,
                        &req.apply_request_id,
                        action,
                        &canonical_request_digest_hex,
                        err,
                    )
                    .await;
                }
            };
            fallback_to_empty_baseline = used_empty_fallback;
            if promote_lkg {
                (
                    row.active_tunables_json.clone(),
                    row.active_tunables_json.clone(),
                    row.active_digest_hex.clone(),
                    new_rev,
                    row.active_tunables_json.clone(),
                    row.active_digest_hex.clone(),
                    row.policy_activation_seq,
                    row.policy_envelope_digest_hex.clone(),
                    row.policy_activation_seq,
                    row.policy_envelope_digest_hex.clone(),
                    row.synced_tunable_revision,
                    None,
                )
            } else {
                let (chosen_json, chosen_digest) =
                    chosen_cfg.canonical_json_and_digest().map_err(|err| {
                        worker::Error::RustError(format!(
                            "canonicalize non-dataset rollback failed: {err}"
                        ))
                    })?;
                (
                    row.active_tunables_json.clone(),
                    chosen_json,
                    chosen_digest,
                    row.lkg_revision,
                    row.lkg_tunables_json.clone(),
                    row.lkg_digest_hex.clone(),
                    row.policy_activation_seq,
                    row.policy_envelope_digest_hex.clone(),
                    row.lkg_policy_activation_seq,
                    row.lkg_policy_envelope_digest_hex.clone(),
                    row.synced_tunable_revision,
                    None,
                )
            }
        };

        let reset_observation_clock = !promote_lkg
            && (target_json != row.active_tunables_json
                || target_digest != row.active_digest_hex
                || policy_activation_seq != row.policy_activation_seq
                || policy_envelope_digest_hex != row.policy_envelope_digest_hex
                || synced_tunable_revision != row.synced_tunable_revision);

        summary.push(json!({
            "scope_kind": target.scope_kind.as_str(),
            "scope_id": target.scope_id,
            "prev_revision": row.config_revision,
            "new_revision": new_rev,
            "lkg_revision": next_lkg_rev,
            "active_digest_hex": target_digest,
            "synced_tunable_revision": synced_tunable_revision,
            "fallback_to_empty_baseline": fallback_to_empty_baseline,
        }));
        planned.push(PlannedRollbackOrPromote {
            scope_kind: target.scope_kind,
            scope_id: target.scope_id.clone(),
            prev_rev: row.config_revision,
            new_rev,
            prev_json: prev_audit_json,
            target_json,
            target_digest,
            next_lkg_rev,
            next_lkg_json,
            next_lkg_digest,
            policy_activation_seq,
            policy_envelope_digest_hex,
            next_lkg_policy_activation_seq,
            next_lkg_policy_envelope_digest_hex,
            synced_tunable_revision,
            reset_observation_clock,
            dataset_sync_write,
        });
    }

    let (bundle_id, event_prefix) =
        bounded_bundle_and_event_ids(action, commit_now_ms, &req.apply_request_id);
    let audit_expires_at_ms = commit_now_ms.saturating_add(DEFAULT_AUDIT_RETENTION_MS);
    let req_expires_at_ms = commit_now_ms.saturating_add(DEFAULT_REQUEST_IDEMPOTENCY_RETENTION_MS);

    let response_payload = json!({
        "action": action,
        "idempotent_replay": false,
        "apply_request_id": req.apply_request_id,
        "bundle_id": bundle_id,
        "freeze_epoch": freeze.freeze_epoch,
        "scopes": summary,
    });
    let response_json = serde_json::to_string(&response_payload)?;

    let mut statements = Vec::with_capacity(1 + planned.len() * 3);
    statements.push(
        database
            .prepare(
                "INSERT INTO tier1_tuning_requests (
                     apply_request_id, action, canonical_request_digest_hex,
                     response_json, created_at_ms, expires_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )
            .bind(&[
                value_string(&req.apply_request_id),
                value_string(action),
                value_string(&canonical_request_digest_hex),
                value_string(&response_json),
                value_u64(commit_now_ms)?,
                value_u64(req_expires_at_ms)?,
            ])?,
    );

    for (idx, p) in planned.iter().enumerate() {
        let event_id = format!("{event_prefix}-{idx}");
        // R5-H4 + R5-M2: Insert the audit event BEFORE mutating `dataset_tunable_configs`
        // so Migration 0122's BEFORE INSERT audit trigger authoritatively verifies
        // `prev_tunables_json` against the exact pre-write `dataset_tunable_configs` row
        // for the live activation!
        statements.push(
            database
                .prepare(
                    "INSERT INTO tier1_tuning_audit_events (
                         event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                         prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                         actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
                )
                .bind(&[
                    value_string(&event_id),
                    value_string(&bundle_id),
                    value_string(&req.apply_request_id),
                    value_string(action),
                    value_string(p.scope_kind.as_str()),
                    value_string(&p.scope_id),
                    value_u64(p.prev_rev)?,
                    value_u64(p.new_rev)?,
                    value_string(&p.prev_json),
                    value_string(&p.target_json),
                    value_string(actor),
                    value_string(&req.reason),
                    value_opt_string(req.evidence_ref.as_deref()),
                    value_u64(freeze.freeze_epoch)?,
                    value_u64(commit_now_ms)?,
                    value_u64(audit_expires_at_ms)?,
                ])?,
        );

        if let Some((ref live, next_tunable_rev, ref applied_json)) = p.dataset_sync_write {
            statements.push(build_dataset_tunable_sync_statement(
                database,
                &p.scope_id,
                live,
                next_tunable_rev,
                applied_json,
                actor,
                &req.reason,
                commit_now_ms,
            )?);
        }

        let policy_seq_val = match p.policy_activation_seq {
            Some(v) => value_u64(v)?,
            None => worker::wasm_bindgen::JsValue::NULL,
        };
        let lkg_policy_seq_val = match p.next_lkg_policy_activation_seq {
            Some(v) => value_u64(v)?,
            None => worker::wasm_bindgen::JsValue::NULL,
        };
        let synced_rev_val = match p.synced_tunable_revision {
            Some(v) => value_u64(v)?,
            None => worker::wasm_bindgen::JsValue::NULL,
        };

        let update_scope_sql = if p.reset_observation_clock {
            "UPDATE tier1_tuning_scopes
                SET config_revision = ?3,
                    active_tunables_json = ?4,
                    active_digest_hex = ?5,
                    lkg_revision = ?6,
                    lkg_tunables_json = ?7,
                    lkg_digest_hex = ?8,
                    policy_activation_seq = ?9,
                    policy_envelope_digest_hex = ?10,
                    lkg_policy_activation_seq = ?11,
                    lkg_policy_envelope_digest_hex = ?12,
                    synced_tunable_revision = ?13,
                    observation_started_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                    last_applied_by = ?14,
                    last_bundle_id = ?15,
                    updated_at_ms = ?16
              WHERE scope_kind = ?1
                AND scope_id = ?2
                AND config_revision = ?17"
        } else {
            "UPDATE tier1_tuning_scopes
                SET config_revision = ?3,
                    active_tunables_json = ?4,
                    active_digest_hex = ?5,
                    lkg_revision = ?6,
                    lkg_tunables_json = ?7,
                    lkg_digest_hex = ?8,
                    policy_activation_seq = ?9,
                    policy_envelope_digest_hex = ?10,
                    lkg_policy_activation_seq = ?11,
                    lkg_policy_envelope_digest_hex = ?12,
                    synced_tunable_revision = ?13,
                    last_applied_by = ?14,
                    last_bundle_id = ?15,
                    updated_at_ms = ?16
              WHERE scope_kind = ?1
                AND scope_id = ?2
                AND config_revision = ?17"
        };
        statements.push(database.prepare(update_scope_sql).bind(&[
            value_string(p.scope_kind.as_str()),
            value_string(&p.scope_id),
            value_u64(p.new_rev)?,
            value_string(&p.target_json),
            value_string(&p.target_digest),
            value_u64(p.next_lkg_rev)?,
            value_string(&p.next_lkg_json),
            value_string(&p.next_lkg_digest),
            policy_seq_val,
            value_opt_string(p.policy_envelope_digest_hex.as_deref()),
            lkg_policy_seq_val,
            value_opt_string(p.next_lkg_policy_envelope_digest_hex.as_deref()),
            synced_rev_val,
            value_string(actor),
            value_string(&bundle_id),
            value_u64(commit_now_ms)?,
            value_u64(p.prev_rev)?,
        ])?);
    }

    if let Err(err) = database.batch(statements).await {
        let conflict = error_response(
            "tuning_mutation_conflict",
            &format!("Atomic Tier-1 {action} aborted: {err}"),
            409,
        )?;
        return replay_or_error(
            database,
            &req.apply_request_id,
            action,
            &canonical_request_digest_hex,
            conflict,
        )
        .await;
    }

    json_response(&response_payload, 200)
}

#[expect(
    clippy::too_many_lines,
    reason = "atomic freeze/unfreeze audit-first CAS trigger assertion and epoch update batch"
)]
async fn handle_freeze_toggle(
    request: &mut Request,
    database: &D1Database,
    actor: &str,
    freeze_target: bool,
) -> Result<Response> {
    let raw_body = match read_bounded_utf8_body(request, 4096).await {
        Ok(s) => s,
        Err(resp) => return Ok(resp),
    };
    let parsed_val = match parse_strict_jsonc_value(&raw_body, 4096) {
        Ok(v) => v,
        Err(err) => {
            return error_response(
                "invalid_request",
                &format!("Invalid strict JSONC freeze payload: {err}"),
                400,
            );
        }
    };
    let req: FreezeMutationRequest = match serde_json::from_value(parsed_val) {
        Ok(r) => r,
        Err(err) => {
            return error_response(
                "invalid_request",
                &format!("Invalid freeze payload: {err}"),
                400,
            );
        }
    };
    if !valid_printable_ascii(&req.reason, 8, 512) {
        return error_response(
            "invalid_request",
            "reason must be printable ASCII between 8 and 512 characters",
            400,
        );
    }

    let current = load_freeze_state(database).await?;
    if current.freeze_epoch != req.expected_freeze_epoch {
        return error_response(
            "freeze_epoch_mismatch",
            &format!(
                "expected_freeze_epoch {} != live {}",
                req.expected_freeze_epoch, current.freeze_epoch
            ),
            409,
        );
    }

    // #6: Fresh wall clock immediately before batch commit.
    let commit_now_ms = current_wall_ms();
    let next_epoch = current.freeze_epoch.saturating_add(1);
    let frozen_int: u64 = u64::from(freeze_target);
    let action = if freeze_target { "freeze" } else { "unfreeze" };
    let event_id = format!("evt-{action}-{commit_now_ms}-{next_epoch}");
    let bundle_id = format!("bnd-{action}-{next_epoch}");
    let req_id = format!("req-{action}-{next_epoch}");
    let expires_at_ms = commit_now_ms.saturating_add(DEFAULT_AUDIT_RETENTION_MS);

    let state_json = json!({ "frozen": freeze_target, "freeze_epoch": next_epoch }).to_string();
    let prev_json =
        json!({ "frozen": current.frozen != 0, "freeze_epoch": current.freeze_epoch }).to_string();

    // Insert audit row FIRST so `tier1_tuning_audit_guard_freeze` BEFORE INSERT trigger
    // asserts `tier1_tuning_freeze_state.freeze_epoch = current.freeze_epoch` inside
    // the atomic D1 batch before running the UPDATE (and `tier1_tuning_freeze_state_monotonic_update`
    // enforces that matching audit row exists, #22).
    let stmts = vec![
        database
            .prepare(
                "INSERT INTO tier1_tuning_audit_events (
                     event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                     prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                     actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, 'system', 'freeze', ?5, ?6, ?7, ?8, ?9, ?10, NULL, ?6, ?11, ?12)",
            )
            .bind(&[
                value_string(&event_id),
                value_string(&bundle_id),
                value_string(&req_id),
                value_string(action),
                value_u64(current.freeze_epoch)?,
                value_u64(next_epoch)?,
                value_string(&prev_json),
                value_string(&state_json),
                value_string(actor),
                value_string(&req.reason),
                value_u64(commit_now_ms)?,
                value_u64(expires_at_ms)?,
            ])?,
        database
            .prepare(
                "UPDATE tier1_tuning_freeze_state
                    SET frozen = ?1,
                        freeze_epoch = ?2,
                        updated_by = ?3,
                        audit_reason = ?4,
                        updated_at_ms = ?5
                  WHERE singleton = 1 AND freeze_epoch = ?6",
            )
            .bind(&[
                value_u64(frozen_int)?,
                value_u64(next_epoch)?,
                value_string(actor),
                value_string(&req.reason),
                value_u64(commit_now_ms)?,
                value_u64(current.freeze_epoch)?,
            ])?,
    ];

    if let Err(err) = database.batch(stmts).await {
        return error_response(
            "freeze_conflict",
            &format!("Freeze state update aborted: {err}"),
            409,
        );
    }

    json_response(
        &json!({
            "frozen": freeze_target,
            "freeze_epoch": next_epoch,
            "updated_by": actor,
            "updated_at_ms": commit_now_ms,
        }),
        200,
    )
}

/// Validates requested D1 worker v2 capability transitions against current D1 state
/// and Control Worker env bindings (`R8-M6`).
///
/// The env prerequisite (`CARRACK_CF_*_GRANT_V2_ENABLED=true`) applies ONLY to
/// `false -> true` enablement transitions so environment skew on one Worker can
/// never block an operator from independently downgrading the other Worker while
/// preserving the first Worker's recorded D1 state.
fn validate_worker_capability_transition(
    current: WorkerV2Capabilities,
    requested_crypto: bool,
    requested_byte_mover: bool,
) -> std::result::Result<(), (&'static str, &'static str)> {
    if requested_crypto && !current.crypto.d1 && !current.crypto.env {
        return Err((
            "worker_v2_env_disabled",
            "Cannot enable D1 crypto_grant_v2_enabled while CARRACK_CF_CRYPTO_GRANT_V2_ENABLED is false on Control Worker",
        ));
    }
    if requested_byte_mover && !current.byte_mover.d1 && !current.byte_mover.env {
        return Err((
            "worker_v2_env_disabled",
            "Cannot enable D1 byte_mover_grant_v2_enabled while CARRACK_CF_BYTE_MOVER_GRANT_V2_ENABLED is false on Control Worker",
        ));
    }
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "atomic operator-audited worker v2 capability transition updating tier1_tuning_freeze_state with CAS freeze_epoch"
)]
async fn handle_set_worker_capabilities(
    request: &mut Request,
    env: &worker::Env,
    database: &D1Database,
    actor: &str,
) -> Result<Response> {
    let raw_body = match read_bounded_utf8_body(request, 4096).await {
        Ok(s) => s,
        Err(resp) => return Ok(resp),
    };
    let parsed_val = match parse_strict_jsonc_value(&raw_body, 4096) {
        Ok(v) => v,
        Err(err) => {
            return error_response(
                "invalid_request",
                &format!("Invalid strict JSONC worker capabilities payload: {err}"),
                400,
            );
        }
    };
    let req: SetWorkerCapabilitiesRequest = match serde_json::from_value(parsed_val) {
        Ok(r) => r,
        Err(err) => {
            return error_response(
                "invalid_request",
                &format!("Invalid worker capabilities payload: {err}"),
                400,
            );
        }
    };
    if !valid_printable_ascii(&req.reason, 8, 512) {
        return error_response(
            "invalid_request",
            "reason must be printable ASCII between 8 and 512 characters",
            400,
        );
    }

    let current = load_freeze_state(database).await?;
    if current.freeze_epoch != req.expected_freeze_epoch {
        return error_response(
            "freeze_epoch_mismatch",
            &format!(
                "expected_freeze_epoch {} != live {}",
                req.expected_freeze_epoch, current.freeze_epoch
            ),
            409,
        );
    }
    let current_caps = WorkerV2Capabilities {
        crypto: CapabilityFlagPair {
            env: crate::cf_data_plane_ops_routes::crypto_grant_v2_enabled(env),
            d1: current.crypto_grant_v2_enabled != 0,
        },
        byte_mover: CapabilityFlagPair {
            env: crate::cf_data_plane_ops_routes::byte_mover_grant_v2_enabled(env),
            d1: current.byte_mover_grant_v2_enabled != 0,
        },
    };
    if let Err((code, msg)) = validate_worker_capability_transition(
        current_caps,
        req.crypto_grant_v2_enabled,
        req.byte_mover_grant_v2_enabled,
    ) {
        return error_response(code, msg, 409);
    }

    let commit_now_ms = current_wall_ms();
    let next_epoch = current.freeze_epoch.saturating_add(1);
    let crypto_int = u64::from(req.crypto_grant_v2_enabled);
    let mover_int = u64::from(req.byte_mover_grant_v2_enabled);
    let event_id = format!("evt-cap-{commit_now_ms}-{next_epoch}");
    let bundle_id = format!("bnd-cap-{next_epoch}");
    let req_id = format!("req-cap-{next_epoch}");
    let expires_at_ms = commit_now_ms.saturating_add(DEFAULT_AUDIT_RETENTION_MS);

    let prev_json = json!({
        "crypto_grant_v2_enabled": current.crypto_grant_v2_enabled != 0,
        "byte_mover_grant_v2_enabled": current.byte_mover_grant_v2_enabled != 0,
        "freeze_epoch": current.freeze_epoch,
    })
    .to_string();
    let next_json = json!({
        "crypto_grant_v2_enabled": req.crypto_grant_v2_enabled,
        "byte_mover_grant_v2_enabled": req.byte_mover_grant_v2_enabled,
        "freeze_epoch": next_epoch,
    })
    .to_string();

    let stmts = vec![
        database
            .prepare(
                "INSERT INTO tier1_tuning_audit_events (
                     event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                     prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                     actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
                 ) VALUES (?1, ?2, ?3, 'set_worker_capabilities', 'system', 'capabilities',
                           ?4, ?5, ?6, ?7, ?8, ?9, NULL, ?5, ?10, ?11)",
            )
            .bind(&[
                value_string(&event_id),
                value_string(&bundle_id),
                value_string(&req_id),
                value_u64(current.freeze_epoch)?,
                value_u64(next_epoch)?,
                value_string(&prev_json),
                value_string(&next_json),
                value_string(actor),
                value_string(&req.reason),
                value_u64(commit_now_ms)?,
                value_u64(expires_at_ms)?,
            ])?,
        database
            .prepare(
                "UPDATE tier1_tuning_freeze_state
                    SET freeze_epoch = ?1,
                        crypto_grant_v2_enabled = ?2,
                        byte_mover_grant_v2_enabled = ?3,
                        updated_by = ?4,
                        audit_reason = ?5,
                        updated_at_ms = ?6
                  WHERE singleton = 1 AND freeze_epoch = ?7",
            )
            .bind(&[
                value_u64(next_epoch)?,
                value_u64(crypto_int)?,
                value_u64(mover_int)?,
                value_string(actor),
                value_string(&req.reason),
                value_u64(commit_now_ms)?,
                value_u64(current.freeze_epoch)?,
            ])?,
    ];

    if let Err(err) = database.batch(stmts).await {
        return error_response(
            "worker_capabilities_conflict",
            &format!("Worker capabilities update aborted: {err}"),
            409,
        );
    }

    json_response(
        &json!({
            "frozen": current.frozen != 0,
            "freeze_epoch": next_epoch,
            "crypto_grant_v2_enabled": req.crypto_grant_v2_enabled,
            "byte_mover_grant_v2_enabled": req.byte_mover_grant_v2_enabled,
            "updated_by": actor,
            "updated_at_ms": commit_now_ms,
        }),
        200,
    )
}

/// Pure helper verifying that `TUNER_API_TOKEN` is >= 32 visible header-safe ASCII
/// bytes and distinct from every other privileged bearer secret on Control Worker.
#[must_use]
pub fn validate_distinct_tuner_secret(
    tuner_secret: &str,
    other_privileged_secrets: &[&str],
) -> bool {
    if !crate::http::valid_http_bearer_secret(tuner_secret) {
        return false;
    }
    for other in other_privileged_secrets {
        if !other.is_empty()
            && carrack_cf_data_plane::auth::bearer_secrets_collide_normalized(tuner_secret, other)
        {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;
    use std::time::{SystemTime, UNIX_EPOCH};

    use rusqlite::{Connection, params};

    use super::*;

    #[test]
    fn legacy_tuning_rejects_any_shadow_dataset_in_bundle_without_affecting_v1() {
        let db = legacy_shadow_guard_db();
        assert!(!targets_shadow(&db, r#"["source-v1"]"#, "[]"));
        assert!(targets_shadow(&db, r#"["shadow-alpha"]"#, "[]"));
        assert!(targets_shadow(&db, r#"["source-v1","shadow-alpha"]"#, "[]"));

        let now = RATE_WINDOW_MS;
        for _ in 0..MAX_WRITE_PER_MIN {
            assert!(SHADOW_TUNING_RATE_BUCKET.with(|cell| {
                cell.borrow_mut()
                    .admit(now, shadow_rate_bucket(ShadowTuningAction::Apply, false))
            }));
        }
        assert!(!SHADOW_TUNING_RATE_BUCKET.with(|cell| {
            cell.borrow_mut()
                .admit(now, shadow_rate_bucket(ShadowTuningAction::Apply, false))
        }));
        assert!(SHADOW_TUNING_RATE_BUCKET.with(|cell| {
            cell.borrow_mut()
                .admit(now, shadow_rate_bucket(ShadowTuningAction::Rollback, true))
        }));
        assert!(check_pre_d1_rate_limit(now, RateBucketKind::TuningWrite));
    }

    fn legacy_shadow_guard_db() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE v2_shadow_enrollments(dataset_id TEXT PRIMARY KEY);
             INSERT INTO v2_shadow_enrollments VALUES('shadow-alpha');
             CREATE TABLE v2_shadow_policy_activations(sink_id TEXT,physical_destination_key TEXT);
             INSERT INTO v2_shadow_policy_activations VALUES('shadow-sink','physical-shadow');
             CREATE TABLE v2_archive_sink_inventory(sink_id TEXT PRIMARY KEY,physical_destination_key TEXT);
             INSERT INTO v2_archive_sink_inventory VALUES
                 ('legacy-alias','physical-shadow'),('ordinary-sink','physical-ordinary');",
        )
        .unwrap();
        db
    }

    fn targets_shadow(db: &Connection, datasets: &str, sinks: &str) -> bool {
        db.query_row(LEGACY_SHADOW_TARGET_GUARD_SQL, [datasets, sinks], |row| {
            row.get(0)
        })
        .unwrap()
    }

    #[test]
    fn legacy_tuning_rejects_shadow_sink_and_physical_alias_with_conflict() {
        let db = legacy_shadow_guard_db();
        for sinks in [r#"["shadow-sink"]"#, r#"["ordinary-sink","legacy-alias"]"#] {
            let shadow = targets_shadow(&db, "[]", sinks);
            let (code, _, status) = legacy_shadow_rejection(Some(u8::from(shadow)))
                .unwrap()
                .unwrap();
            assert_eq!(
                (code, status),
                ("shadow_identity_requires_isolated_tuning", 409)
            );
        }
        assert!(!targets_shadow(&db, "[]", r#"["ordinary-sink"]"#));
    }

    fn migrated_db() -> Connection {
        let db = Connection::open_in_memory().expect("in-memory sqlite");
        let migrations_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
        let mut files: Vec<_> = fs::read_dir(&migrations_dir)
            .expect("read migrations dir")
            .map(|entry| entry.expect("entry").path())
            .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("sql"))
            .collect();
        files.sort();
        for file in files {
            db.execute_batch(&fs::read_to_string(&file).expect("read migration"))
                .unwrap_or_else(|error| panic!("migration {} failed: {error}", file.display()));
        }
        db
    }

    fn sqlite_live_now_ms() -> i64 {
        i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system clock")
                .as_millis(),
        )
        .expect("now_ms fits i64")
    }

    #[test]
    fn tuner_secret_must_be_distinct_from_all_other_privileged_tokens() {
        let tuner = "tuner_secret_token_with_at_least_32_characters_01";
        let op = "operator_secret_token_with_at_least_32_characters";
        let interlock = "interlock_secret_token_with_at_least_32_characters";
        let approval = "approval_secret_token_with_at_least_32_characters";
        let crypto = "crypto_secret_token_with_at_least_32_characters_01";
        let mover = "mover_secret_token_with_at_least_32_characters_001";

        assert!(validate_distinct_tuner_secret(
            tuner,
            &[op, interlock, approval, crypto, mover]
        ));
        assert!(!validate_distinct_tuner_secret("too-short", &[op]));
        assert!(!validate_distinct_tuner_secret(
            tuner,
            &[op, interlock, approval, tuner, mover]
        ));
        assert!(!validate_distinct_tuner_secret(
            tuner,
            &[op, interlock, approval, crypto, tuner]
        ));
        let trailing_newline = format!("{tuner}\n");
        assert!(!validate_distinct_tuner_secret(
            tuner,
            &[op, interlock, approval, trailing_newline.as_str(), mover]
        ));
        assert!(!validate_distinct_tuner_secret(
            trailing_newline.as_str(),
            &[op, interlock, approval, crypto, mover]
        ));
    }

    #[test]
    fn operator_rollback_and_freeze_share_emergency_rate_bucket_isolated_from_tuner_writes() {
        assert_eq!(
            rate_bucket_for_route(Tier1TuningRoute::Rollback, false),
            RateBucketKind::OperatorEmergency
        );
        assert_eq!(
            rate_bucket_for_route(Tier1TuningRoute::Rollback, true),
            RateBucketKind::TuningWrite
        );
        assert_eq!(
            rate_bucket_for_route(Tier1TuningRoute::Freeze, false),
            RateBucketKind::OperatorEmergency
        );

        let mut bucket = IsolateRateBucket::default();
        for _ in 0..MAX_WRITE_PER_MIN {
            assert!(bucket.admit(1_000, RateBucketKind::TuningWrite));
        }
        assert!(!bucket.admit(1_000, RateBucketKind::TuningWrite));
        // Operator emergency freeze & rollback MUST still be admitted even when tuner bucket is full!
        assert!(bucket.admit(1_000, RateBucketKind::OperatorEmergency));
    }

    #[test]
    fn sink_provider_kind_tag_parser_fails_closed() {
        assert_eq!(
            parse_sink_provider_kind_from_tags(r#"{"cf_provider_kind":"aliyun_drive"}"#).unwrap(),
            Tier1SinkProviderKind::AliyunDrive
        );
        assert_eq!(
            parse_sink_provider_kind_from_tags(r#"{"cf_provider_kind":"google_drive"}"#).unwrap(),
            Tier1SinkProviderKind::GoogleDrive
        );
        assert!(parse_sink_provider_kind_from_tags("{}").is_err());
        assert!(parse_sink_provider_kind_from_tags(r#"{"cf_provider_kind":"s3"}"#).is_err());
        assert!(parse_sink_provider_kind_from_tags("not-json").is_err());
    }

    #[test]
    fn bounded_ids_stay_within_db_128_char_limit_even_for_128_char_request_id() {
        let max_req_id = "r".repeat(128);
        let (bundle_id, event_prefix) =
            bounded_bundle_and_event_ids("promote_lkg", 1_770_000_000_000, &max_req_id);
        let event_id = format!("{event_prefix}-15");
        assert!(bundle_id.len() <= 128, "bundle_id too long: {bundle_id}");
        assert!(event_id.len() <= 128, "event_id too long: {event_id}");
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end SQLite trigger, live-clock, audit-backing, and EXPLAIN QUERY PLAN verification for Migration 0122"
    )]
    fn migration_0122_triggers_enforce_live_clock_audit_backing_freeze_cas_and_indexed_diagnostics()
    {
        let db = migrated_db();
        let now_ms = sqlite_live_now_ms();
        let exp_ms = now_ms + 86_400_000;
        let baseline_cfg = Tier1ScopeConfig::empty_for(Tier1ScopeKind::DataPlane);
        let (baseline_json, baseline_digest) = baseline_cfg.canonical_json_and_digest().unwrap();
        let tuned_cfg = Tier1ScopeConfig::DataPlane(DataPlaneTier1Tunables {
            crypto_ciphertext_part_bytes: Some(16 * 1024 * 1024),
        });
        let (tuned_json, tuned_digest) = tuned_cfg.canonical_json_and_digest().unwrap();

        // #22: Direct insert into `tier1_tuning_scopes` WITHOUT a matching `apply` audit row MUST abort!
        assert!(
            db.execute(
                "INSERT INTO tier1_tuning_scopes (
                     scope_kind, scope_id, config_revision,
                     active_tunables_json, active_digest_hex,
                     lkg_revision, lkg_tunables_json, lkg_digest_hex,
                     baseline_tunables_json, baseline_digest_hex,
                     observation_started_at_ms, last_applied_at_ms, last_applied_by, last_bundle_id, updated_at_ms
                 ) VALUES ('data_plane', 'global', 1, ?1, ?2, 0, ?3, ?4, ?3, ?4, ?5, ?5, 't', 'b1', ?5)",
                params![
                    tuned_json,
                    tuned_digest,
                    baseline_json,
                    baseline_digest,
                    now_ms
                ],
            )
            .is_err(),
            "direct insert without audit row must abort"
        );

        // #6: Stale created_at_ms (>30s off live DB clock) on apply audit insert MUST abort!
        assert!(
            db.execute(
                "INSERT INTO tier1_tuning_audit_events (
                     event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                     prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                     actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
                 ) VALUES ('evt-stale', 'b-stale', 'req-stale', 'apply', 'data_plane', 'global',
                           0, 1, ?1, ?2, 't', 'stale clock apply', NULL, 0, ?3, ?4)",
                params![baseline_json, tuned_json, now_ms - 120_000, exp_ms],
            )
            .is_err(),
            "stale clock apply must abort"
        );

        // R7-M6: Before operator enables D1 `crypto_grant_v2_enabled`, enrolling a non-empty
        // `data_plane` config MUST abort in D1; enable it via audited `set_worker_capabilities`
        // (freeze_epoch 0 -> 1) first!
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-cap-en', 'bnd-cap-1', 'req-cap-1', 'set_worker_capabilities', 'system', 'capabilities',
                       0, 1, '{\"crypto_grant_v2_enabled\":false,\"byte_mover_grant_v2_enabled\":false}',
                       '{\"crypto_grant_v2_enabled\":true,\"byte_mover_grant_v2_enabled\":true}',
                       'op', 'enable v2 grants for test', NULL, 1, ?1, ?2)",
            params![now_ms, exp_ms],
        )
        .expect("capabilities audit insert succeeds");
        db.execute(
            "UPDATE tier1_tuning_freeze_state
                SET freeze_epoch = 1,
                    crypto_grant_v2_enabled = 1,
                    byte_mover_grant_v2_enabled = 1,
                    updated_by = 'op',
                    audit_reason = 'enable v2 grants for test',
                    updated_at_ms = ?1
              WHERE singleton = 1 AND freeze_epoch = 0",
            params![now_ms],
        )
        .expect("audit-backed capabilities update succeeds");

        // Insert valid live-clock apply audit row first, then matching scope row.
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-a1', 'b1', 'req-a1', 'apply', 'data_plane', 'global',
                       0, 1, ?1, ?2, 't', 'initial tier1 apply', NULL, 1, ?3, ?4)",
            params![baseline_json, tuned_json, now_ms, exp_ms],
        )
        .expect("live-clock apply audit insert succeeds");

        // Initial insert with lkg_revision = 1 (instead of 0) MUST abort!
        assert!(
            db.execute(
                "INSERT INTO tier1_tuning_scopes (
                     scope_kind, scope_id, config_revision,
                     active_tunables_json, active_digest_hex,
                     lkg_revision, lkg_tunables_json, lkg_digest_hex,
                     baseline_tunables_json, baseline_digest_hex,
                     observation_started_at_ms, last_applied_at_ms, last_applied_by, last_bundle_id, updated_at_ms
                 ) VALUES ('data_plane', 'global', 1, ?1, ?2, 1, ?1, ?2, ?1, ?2, ?3, ?3, 't', 'b1', ?3)",
                params![tuned_json, tuned_digest, now_ms],
            )
            .is_err()
        );
        // R4-L1: Backdating observation_started_at_ms by even 1 second MUST abort!
        assert!(
            db.execute(
                "INSERT INTO tier1_tuning_scopes (
                     scope_kind, scope_id, config_revision,
                     active_tunables_json, active_digest_hex,
                     lkg_revision, lkg_tunables_json, lkg_digest_hex,
                     baseline_tunables_json, baseline_digest_hex,
                     observation_started_at_ms, last_applied_at_ms, last_applied_by, last_bundle_id, updated_at_ms
                 ) VALUES ('data_plane', 'global', 1, ?1, ?2, 0, ?3, ?4, ?3, ?4, CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER) - 1000, ?5, 't', 'b1', ?5)",
                params![
                    tuned_json,
                    tuned_digest,
                    baseline_json,
                    baseline_digest,
                    now_ms
                ],
            )
            .is_err(),
            "backdating observation_started_at_ms must abort"
        );
        db.execute(
            "INSERT INTO tier1_tuning_scopes (
                 scope_kind, scope_id, config_revision,
                 active_tunables_json, active_digest_hex,
                 lkg_revision, lkg_tunables_json, lkg_digest_hex,
                 baseline_tunables_json, baseline_digest_hex,
                 observation_started_at_ms, last_applied_at_ms, last_applied_by, last_bundle_id, updated_at_ms
             ) VALUES ('data_plane', 'global', 1, ?1, ?2, 0, ?3, ?4, ?3, ?4, CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER), ?5, 't', 'b1', ?5)",
            params![
                tuned_json,
                tuned_digest,
                baseline_json,
                baseline_digest,
                now_ms
            ],
        )
        .expect("initial insert backed by apply audit and exact D1 clock succeeds");

        // #6: Immediate promote_lkg MUST abort even if caller spoofs future created_at_ms,
        // because SQLite trigger checks live `unixepoch('now','subsec')*1000`!
        assert!(
            db.execute(
                "INSERT INTO tier1_tuning_audit_events (
                     event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                     prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                     actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
                 ) VALUES ('evt-p-spoof', 'bnd-p1', 'req-p1', 'promote_lkg', 'data_plane', 'global',
                           1, 2, ?1, ?1, 't', 'spoofed promote window', NULL, 1, ?2, ?3)",
                params![tuned_json, now_ms + 1_000_000, exp_ms + 1_000_000],
            )
            .is_err(),
            "spoofed future timestamp must not bypass live observation window"
        );

        // #22: Direct update to `tier1_tuning_freeze_state` WITHOUT matching audit row MUST abort!
        assert!(
            db.execute(
                "UPDATE tier1_tuning_freeze_state
                    SET frozen = 1, freeze_epoch = 2, updated_by = 'op',
                        audit_reason = 'direct bypass attempt', updated_at_ms = ?1
                  WHERE singleton = 1",
                params![now_ms],
            )
            .is_err(),
            "direct freeze update without audit row must abort"
        );

        // Stale-epoch freeze audit insert MUST abort!
        assert!(
            db.execute(
                "INSERT INTO tier1_tuning_audit_events (
                     event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                     prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                     actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
                 ) VALUES ('evt-f-stale', 'bnd-f', 'req-f-stale', 'freeze', 'system', 'freeze',
                           5, 6, '{}', '{}', 'op', 'stale freeze attempt', NULL, 6, ?1, ?2)",
                params![now_ms, exp_ms],
            )
            .is_err()
        );

        // Audit-backed freeze succeeds (freeze_epoch 1 -> 2, preserving capabilities)!
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-f1', 'bnd-f1', 'req-f1', 'freeze', 'system', 'freeze',
                       1, 2, '{}', '{}', 'op', 'operator emergency freeze', NULL, 2, ?1, ?2)",
            params![now_ms, exp_ms],
        )
        .expect("freeze audit succeeds");
        db.execute(
            "UPDATE tier1_tuning_freeze_state
                SET frozen = 1, freeze_epoch = 2, updated_by = 'op',
                    audit_reason = 'operator emergency freeze', updated_at_ms = ?1
              WHERE singleton = 1 AND freeze_epoch = 1",
            params![now_ms],
        )
        .expect("audit-backed freeze update succeeds");

        // #23: `tier1_tuning_audit_events` is WITHOUT ROWID and rejects duplicate event_id.
        assert!(
            db.execute(
                "INSERT OR REPLACE INTO tier1_tuning_audit_events (
                     event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                     prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                     actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
                 ) VALUES ('evt-a1', 'b1', 'req-a1', 'apply', 'data_plane', 'global',
                           0, 1, ?1, ?2, 't', 'duplicate collision test', NULL, 1, ?3, ?4)",
                params![baseline_json, tuned_json, now_ms, exp_ms],
            )
            .is_err()
        );

        // `tier1_tuning_requests` rejects collision and updates.
        db.execute(
            "INSERT INTO tier1_tuning_requests (
                 apply_request_id, action, canonical_request_digest_hex,
                 response_json, created_at_ms, expires_at_ms
             ) VALUES ('req-id-1', 'apply', ?1, '{\"applied\":true}', ?2, ?3)",
            params![tuned_digest, now_ms, exp_ms],
        )
        .expect("first request claim");
        assert!(
            db.execute(
                "INSERT OR REPLACE INTO tier1_tuning_requests (
                     apply_request_id, action, canonical_request_digest_hex,
                     response_json, created_at_ms, expires_at_ms
                 ) VALUES ('req-id-1', 'rollback', ?1, '{}', ?2, ?3)",
                params![baseline_digest, now_ms, exp_ms],
            )
            .is_err()
        );

        // R3-H4: Empty dataset canonical JSON & digest MUST match Migration 0122's exact constant!
        let (empty_ds_json, empty_ds_digest) = Tier1ScopeConfig::empty_for(Tier1ScopeKind::Dataset)
            .canonical_json_and_digest()
            .unwrap();
        assert_eq!(empty_ds_json, r#"{"scope_kind":"dataset","values":{}}"#);
        assert_eq!(
            empty_ds_digest,
            "cd36b37e7a295a303f785eea47ba719c97afdcc3189820773b12f20516eba5b9"
        );

        // R3-H4: Arbitrary payload labeled as `rollback` while frozen MUST abort in trigger!
        let rogue_cfg = Tier1ScopeConfig::DataPlane(DataPlaneTier1Tunables {
            crypto_ciphertext_part_bytes: Some(32 * 1024 * 1024),
        });
        let (rogue_json, rogue_digest) = rogue_cfg.canonical_json_and_digest().unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-rb-rogue', 'bnd-rb-rogue', 'req-rb-rogue', 'rollback', 'data_plane', 'global',
                       1, 2, ?1, ?2, 't', 'rogue rollback attempt', NULL, 2, ?3, ?4)",
            params![tuned_json, rogue_json, now_ms, exp_ms],
        )
        .expect("audit insert");
        assert!(
            db.execute(
                "UPDATE tier1_tuning_scopes
                    SET config_revision = 2,
                        active_tunables_json = ?1,
                        active_digest_hex = ?2,
                        observation_started_at_ms = ?3,
                        last_bundle_id = 'bnd-rb-rogue',
                        updated_at_ms = ?3
                  WHERE scope_kind = 'data_plane' AND scope_id = 'global'",
                params![rogue_json, rogue_digest, now_ms],
            )
            .is_err(),
            "arbitrary non-LKG payload labeled rollback must abort in Class A trigger"
        );

        // R3-M2: A previously committed pre-freeze `apply` audit event (freeze_epoch=0)
        // MUST NOT authorize a scope update after freeze (live freeze_epoch=1, frozen=1)!
        assert!(
            db.execute(
                "UPDATE tier1_tuning_scopes
                    SET config_revision = 2,
                        active_tunables_json = ?1,
                        active_digest_hex = ?2,
                        observation_started_at_ms = ?3,
                        last_applied_at_ms = ?3,
                        last_bundle_id = 'b1',
                        updated_at_ms = ?3
                  WHERE scope_kind = 'data_plane' AND scope_id = 'global'",
                params![tuned_json, tuned_digest, now_ms],
            )
            .is_err(),
            "stale pre-freeze audit event must not authorize post-freeze scope mutation"
        );

        // Verify diagnostics audit and rollup queries use dedicated indexes with zero TEMP B-TREE.
        let mut stmt = db
            .prepare(
                "EXPLAIN QUERY PLAN
                 SELECT event_id FROM tier1_tuning_audit_events
                  ORDER BY created_at_ms DESC, event_id DESC
                  LIMIT 20",
            )
            .unwrap();
        let plan_lines: Vec<String> = stmt
            .query_map([], |row| row.get::<_, String>(3))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        let joined = plan_lines.join(" | ");
        assert!(
            joined.contains("tier1_tuning_audit_events_created_idx")
                && !joined.contains("TEMP B-TREE"),
            "unexpected audit diagnostics plan: {joined}"
        );

        let mut stmt2 = db
            .prepare(
                "EXPLAIN QUERY PLAN
                 SELECT rollup_id FROM v2_cf_cost_perf_rollups
                  WHERE cadence = 'weekly'
                  ORDER BY window_end_ms DESC
                  LIMIT 2",
            )
            .unwrap();
        let plan_lines2: Vec<String> = stmt2
            .query_map([], |row| row.get::<_, String>(3))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        let joined2 = plan_lines2.join(" | ");
        assert!(
            joined2.contains("v2_cf_cost_perf_rollups_cadence_window_idx")
                && !joined2.contains("TEMP B-TREE"),
            "unexpected rollups diagnostics plan: {joined2}"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end SQLite & contract proof for R4-H1, R4-H2, R4-M1, R4-M2, and R4-M13"
    )]
    fn r4_dataset_ingest_rollback_enrollment_and_d1_scalar_fallback_guards() {
        use carrack_backup_contract::dataset_policy::{
            ArchiveLifecycleMode, BackupPlacementPolicy, CompactionTargetPolicy,
            CostGuardrailsPolicy, CostOverBudgetAction, DATASET_POLICY_PRESET_SCHEMA,
            DATASET_SPEC_SCHEMA, DatasetPolicyOverrides, DatasetPolicyPreset,
            DatasetPolicyTemplate, DatasetSpec, EncryptionMode, FreshnessAlertTier,
            FreshnessSloPolicy, IngestFlushPolicy, IngestMode, PackFormat, PackingPolicy,
            PinnedPresetRef, PriorityClass, QuotaSharePolicy, Replayability, SchedulingPolicy,
            ScrubPolicy, SinkAuthorityClass, SinkInventoryEntry, SinkTransportClass, SloCostPolicy,
            StagingRetentionPolicy, compile_effective_dataset_policy, compile_preset_digest,
        };
        use rusqlite::{Connection, params};

        // Build a real compiled EffectiveDatasetPolicy whose packing defaults are
        // 64 MiB ingest_target_bytes and 4096 ingest_max_members.
        let sinks = vec![
            SinkInventoryEntry {
                sink_id: "sink-a".to_owned(),
                account_id: "acct-a".to_owned(),
                physical_destination_key: "google-drive:acct-a:root".to_owned(),
                endpoint_generation: "eg-1".to_owned(),
                capability_revision: "a".repeat(64),
                authority_class: SinkAuthorityClass::AuthoritativeBackup,
                transport_class: SinkTransportClass::CloudApi,
                failure_domain: "google".to_owned(),
                is_non_deletable_or_local: false,
                uses_managed_third_party_issuer: false,
                carrenc1_supported: true,
                max_encoded_pack_bytes: 512 * 1024 * 1024,
                tags: BTreeMap::new(),
                active: true,
            },
            SinkInventoryEntry {
                sink_id: "sink-b".to_owned(),
                account_id: "acct-b".to_owned(),
                physical_destination_key: "aliyun-drive:acct-b:root".to_owned(),
                endpoint_generation: "eg-1".to_owned(),
                capability_revision: "b".repeat(64),
                authority_class: SinkAuthorityClass::AuthoritativeBackup,
                transport_class: SinkTransportClass::CloudApi,
                failure_domain: "aliyun".to_owned(),
                is_non_deletable_or_local: false,
                uses_managed_third_party_issuer: false,
                carrenc1_supported: true,
                max_encoded_pack_bytes: 512 * 1024 * 1024,
                tags: BTreeMap::new(),
                active: true,
            },
        ];
        let preset = DatasetPolicyPreset {
            schema: DATASET_POLICY_PRESET_SCHEMA.to_owned(),
            preset_id: "preset-r4".to_owned(),
            preset_revision: 1,
            template: DatasetPolicyTemplate {
                replayability: Replayability::ReplayableUpstream,
                ingest_mode: IngestMode::StreamCollector,
                layout_spec_ref: "layout:r4:v1".to_owned(),
                packing: PackingPolicy {
                    pack_format: PackFormat::Carrpkv2,
                    member_zstd_level: None,
                    extent_bytes: None,
                    compaction_enabled: true,
                    ingest_flush: IngestFlushPolicy {
                        max_flush_age_ms: 300_000,
                        target_ingest_bytes: 64 * 1024 * 1024,
                        max_members: 4_096,
                    },
                    compaction_target: CompactionTargetPolicy {
                        min_pack_bytes: 64 * 1024 * 1024,
                        target_pack_bytes: 128 * 1024 * 1024,
                        max_encoded_pack_bytes: 256 * 1024 * 1024,
                        max_flush_age_ms: 1_800_000,
                        max_members: 2_048,
                    },
                },
                encryption_mode: EncryptionMode::Carrenc1Required,
                backup: BackupPlacementPolicy {
                    required_sinks: vec!["sink-a".to_owned(), "sink-b".to_owned()],
                    candidate_selector: None,
                    min_authoritative_replicas: 2,
                    min_distinct_failure_domains: 2,
                    min_non_deletable_or_local_domains: 0,
                    allow_managed_third_party_issuer: false,
                    drive_checksum_plus_envelope_verify: false,
                    discard_policy: None,
                    single_sink_recovery: None,
                    async_mirrors: Vec::new(),
                    read_preference: Vec::new(),
                },
                scheduling: SchedulingPolicy {
                    topology_legs: Vec::new(),
                    executor_pool_id: "default".to_owned(),
                    priority_class: PriorityClass::Normal,
                    quota_share: QuotaSharePolicy {
                        weight: 100,
                        max_daily_file_creates: None,
                        max_daily_upload_bytes: None,
                    },
                },
                delivery_subscriptions: Vec::new(),
                retention: StagingRetentionPolicy {
                    safety_delay_ms: 3_600_000,
                    warm_cache_ttl_ms: 3_600_000,
                    max_staging_bytes: 10 * 1024 * 1024 * 1024,
                    archive_lifecycle: ArchiveLifecycleMode::Permanent,
                    deletion_protection: false,
                },
                scrub: ScrubPolicy {
                    inventory_cadence_days: 7,
                    full_scrub_cycle_days: 30,
                },
                slo_cost: SloCostPolicy {
                    freshness_alert_tier: FreshnessAlertTier::L2Digest,
                    freshness_slo: FreshnessSloPolicy {
                        max_ingest_lag_ms: 600_000,
                        max_backup_rpo_lag_ms: 3_600_000,
                        max_consumer_lag_ms: 3_600_000,
                    },
                    cost_guardrails: CostGuardrailsPolicy {
                        monthly_staging_budget_cents: 500,
                        monthly_transfer_budget_cents: 500,
                        over_budget_action: CostOverBudgetAction::AlertOnly,
                    },
                },
                tunable_bounds: None,
            },
        };
        let preset_digest = compile_preset_digest(&preset).expect("preset digest");
        let spec = DatasetSpec {
            schema: DATASET_SPEC_SCHEMA.to_owned(),
            dataset_id: "ds-r4".to_owned(),
            archive_id: "arch-r4".to_owned(),
            physical_root_slug: "ds-r4".to_owned(),
            catalog_ids: vec!["cat-r4".to_owned()],
            pinned_preset: PinnedPresetRef {
                preset_id: preset.preset_id.clone(),
                preset_revision: preset.preset_revision,
                preset_digest_hex: preset_digest,
            },
            overrides: DatasetPolicyOverrides::default(),
        };
        let effective = compile_effective_dataset_policy(&spec, &preset, &sinks)
            .expect("compile effective policy");
        let max_plaintext =
            carrenc1_max_plaintext_for_encoded_ceiling(effective.effective_max_encoded_pack_bytes)
                .expect("max plaintext");

        let make_live = |applied: AppliedTunableScalars| LiveDatasetSyncState {
            active_activation_seq: 1,
            active_allowed_envelope_digest_hex: effective.allowed_envelope_digest_hex.clone(),
            effective: effective.clone(),
            current_tunable_row_revision: 1,
            live_synced_tunable_revision: 1,
            live_applied: applied,
            max_plaintext_pack_bytes: max_plaintext,
            approved_cf_proxy_legs: BTreeSet::new(),
            approved_archive_sinks: BTreeSet::from(["sink-a".to_owned()]),
            envelope_context: DatasetPolicyEnvelopeContext {
                activation_seq: 1,
                allowed_envelope_digest_hex: effective.allowed_envelope_digest_hex.clone(),
                bounds: effective.resolved_tunable_bounds.clone(),
                default_ingest_target_bytes: effective
                    .policy
                    .packing
                    .ingest_flush
                    .target_ingest_bytes,
                default_ingest_max_members: effective.policy.packing.ingest_flush.max_members,
                default_compaction_min_pack_bytes: effective
                    .policy
                    .packing
                    .compaction_target
                    .min_pack_bytes,
                default_compaction_target_pack_bytes: effective
                    .policy
                    .packing
                    .compaction_target
                    .target_pack_bytes,
                default_compaction_max_members: effective
                    .policy
                    .packing
                    .compaction_target
                    .max_members,
                default_cf_proxy_shards: BTreeMap::new(),
            },
        };

        // R4-H1: Applying ONLY ingest_target_bytes = 32 MiB materializes the unchanged
        // 4096-member default in ingest_flush, yet emergency rollback to empty LKG `{}`
        // MUST SUCCEED and collapse ingest_flush cleanly back to None!
        let only_32m = DatasetTier1Tunables {
            ingest_target_bytes: Some(32 * 1024 * 1024),
            ..Default::default()
        };
        let applied_32m =
            merge_tier1_dataset_into_applied(&empty_applied_tunables(), &effective, &only_32m);
        assert_eq!(
            applied_32m.ingest_flush.as_ref().map(|f| f.max_members),
            Some(4_096)
        );
        let live_32m = make_live(applied_32m);
        let empty_caps = BTreeMap::new();
        let rolled_back = validate_dataset_target_against_live_tier1(
            "ds-r4",
            &live_32m,
            &DatasetTier1Tunables::default(),
            &empty_caps,
        )
        .expect(
            "R4-H1: rollback of 32 MiB ingest target must not be blocked by unchanged 4096 sibling",
        );
        assert_eq!(rolled_back.ingest_flush, None);

        // A rollback to 4096 members is valid in the expanded envelope.
        let smaller = DatasetTier1Tunables {
            ingest_max_members: Some(2_048),
            ..Default::default()
        };
        let applied_smaller =
            merge_tier1_dataset_into_applied(&empty_applied_tunables(), &effective, &smaller);
        let live_smaller = make_live(applied_smaller);
        let rolled_back = validate_dataset_target_against_live_tier1(
            "ds-r4",
            &live_smaller,
            &DatasetTier1Tunables::default(),
            &empty_caps,
        )
        .expect("rollback to the supported 4096-member policy default");
        assert_eq!(rolled_back.ingest_flush, None);
        let outside_policy = DatasetTier1Tunables {
            ingest_max_members: Some(65_537),
            ..Default::default()
        };
        assert!(
            validate_dataset_target_against_live_tier1(
                "ds-r4",
                &live_smaller,
                &outside_policy,
                &empty_caps,
            )
            .is_none(),
            "rollback must still reject a member count outside the current envelope"
        );

        // R4-M1, R4-M2, R4-M13: Verify D1 0122 triggers in real SQLite!
        let db = Connection::open_in_memory().expect("in-memory sqlite");
        db.execute_batch(
            "CREATE TABLE control_retention_policies (
                 record_kind TEXT PRIMARY KEY,
                 disposition TEXT NOT NULL,
                 retain_detail_ms INTEGER NOT NULL,
                 retain_summary_ms INTEGER,
                 requires_rollup INTEGER NOT NULL,
                 requires_no_references INTEGER NOT NULL,
                 cleanup_batch_size INTEGER NOT NULL,
                 enabled INTEGER NOT NULL,
                 policy_revision INTEGER NOT NULL,
                 updated_at_ms INTEGER NOT NULL
             );
             CREATE TABLE control_cleanup_cursors (record_kind TEXT PRIMARY KEY);
             CREATE TABLE policy_and_topology_revisions (
                 record_kind TEXT NOT NULL,
                 content_digest_hex TEXT NOT NULL,
                 payload_json TEXT NOT NULL,
                 PRIMARY KEY (record_kind, content_digest_hex)
             );
             CREATE TABLE dataset_active_policies (
                 dataset_id TEXT PRIMARY KEY,
                 active_activation_seq INTEGER NOT NULL,
                 active_policy_content_digest_hex TEXT NOT NULL,
                 active_allowed_envelope_digest_hex TEXT NOT NULL
             );
             CREATE TABLE dataset_tunable_configs (
                 dataset_id TEXT PRIMARY KEY,
                 activation_seq INTEGER NOT NULL,
                 allowed_envelope_digest_hex TEXT NOT NULL,
                 config_revision INTEGER NOT NULL,
                 tunables_json TEXT NOT NULL
             );
             CREATE TABLE v2_archive_sink_inventory (
                 sink_id TEXT PRIMARY KEY,
                 account_id TEXT NOT NULL DEFAULT 'acct-stub',
                 status TEXT NOT NULL,
                 transport_class TEXT NOT NULL,
                 tags_json TEXT NOT NULL
             );
             CREATE TABLE v2_write_attempts (
                 attempt_id TEXT PRIMARY KEY,
                 attempt_kind TEXT NOT NULL,
                 dataset_id TEXT NOT NULL DEFAULT '',
                 task_id TEXT,
                 artifact_id TEXT,
                 artifact_copy_id TEXT,
                 generation_seq INTEGER NOT NULL DEFAULT 1,
                 winner_scope_id TEXT NOT NULL DEFAULT '',
                 logical_object_id TEXT NOT NULL DEFAULT '',
                 repair_seq INTEGER NOT NULL DEFAULT 0,
                 plan_binding_digest_hex TEXT NOT NULL DEFAULT '',
                 bucket TEXT NOT NULL DEFAULT '',
                 physical_key TEXT NOT NULL DEFAULT '',
                 incarnation_id TEXT NOT NULL DEFAULT '',
                 state TEXT NOT NULL,
                 created_at_ms INTEGER NOT NULL DEFAULT 1,
                 upload_deadline_ms INTEGER NOT NULL,
                 publication_deadline_ms INTEGER NOT NULL,
                 late_write_window_ends_at_ms INTEGER NOT NULL,
                 uploaded_at_ms INTEGER,
                 published_at_ms INTEGER,
                 dead_at_ms INTEGER,
                 dead_reason TEXT
             );
             CREATE TABLE v2_publication_winners (
                 dataset_id TEXT NOT NULL DEFAULT '',
                 generation_seq INTEGER NOT NULL DEFAULT 0,
                 winner_scope_id TEXT NOT NULL DEFAULT '',
                 logical_object_id TEXT NOT NULL DEFAULT '',
                 repair_seq INTEGER NOT NULL DEFAULT 0,
                 winning_attempt_id TEXT PRIMARY KEY
             );
             CREATE TABLE dataset_policy_activations (
                 dataset_id TEXT NOT NULL,
                 activation_seq INTEGER NOT NULL,
                 predecessor_seq INTEGER NOT NULL,
                 policy_content_digest_hex TEXT NOT NULL,
                 approval_ref TEXT,
                 PRIMARY KEY (dataset_id, activation_seq)
             );
             CREATE TABLE crypto_keyring_cutover_state (
                 singleton INTEGER PRIMARY KEY,
                 mode TEXT NOT NULL,
                 cutover_epoch INTEGER NOT NULL,
                 attestation_issuer_pubkey_hex TEXT,
                 updated_at_ms INTEGER NOT NULL
             );
             CREATE TABLE crypto_attested_archive_keys (
                 archive_id TEXT NOT NULL,
                 key_id TEXT NOT NULL,
                 issuer_pubkey_hex TEXT NOT NULL,
                 status TEXT NOT NULL
             );
             CREATE TABLE archive_encryption_keys (
                 archive_id TEXT NOT NULL,
                 key_id TEXT NOT NULL,
                 status TEXT NOT NULL
             );
             CREATE TABLE control_alerts (
                 alert_kind TEXT NOT NULL,
                 state TEXT NOT NULL,
                 dedupe_key TEXT NOT NULL,
                 detail_json TEXT NOT NULL
             );",
        )
        .expect("stub tables");
        db.execute_batch(include_str!(
            "../migrations/0122_v2_ai_safe_tier1_tunables.sql"
        ))
        .expect("apply 0122");

        let effective_json = serde_json::to_string(&effective).unwrap();
        db.execute(
            "INSERT INTO policy_and_topology_revisions VALUES ('effective_dataset_policy', ?1, ?2)",
            params![effective.policy_content_digest_hex, effective_json],
        )
        .unwrap();
        db.execute(
            "INSERT INTO dataset_active_policies VALUES ('ds-r4', 1, ?1, ?2)",
            params![
                effective.policy_content_digest_hex,
                effective.allowed_envelope_digest_hex
            ],
        )
        .unwrap();

        let now_ms: i64 = db
            .query_row(
                "SELECT CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let exp_ms = now_ms + 86_400_000;

        let empty_cfg = Tier1ScopeConfig::empty_for(Tier1ScopeKind::Dataset);
        let (empty_json, empty_digest) = empty_cfg.canonical_json_and_digest().unwrap();
        let ds_32m_cfg = Tier1ScopeConfig::Dataset(only_32m.clone());
        let (ds_32m_json, ds_32m_digest) = ds_32m_cfg.canonical_json_and_digest().unwrap();
        let wrong_applied_json = serde_json::to_string(&merge_tier1_dataset_into_applied(
            &empty_applied_tunables(),
            &effective,
            &DatasetTier1Tunables {
                ingest_target_bytes: Some(48 * 1024 * 1024),
                ..Default::default()
            },
        ))
        .unwrap();
        let exact_applied_json = serde_json::to_string(&live_32m.live_applied).unwrap();

        db.execute(
            "INSERT INTO dataset_tunable_configs VALUES ('ds-r4', 1, ?1, 1, ?2)",
            params![effective.allowed_envelope_digest_hex, wrong_applied_json],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-ds1', 'b-ds1', 'req-ds1', 'apply', 'dataset', 'ds-r4',
                       0, 1, ?1, ?2, 't', 'apply 32m', NULL, 0, ?3, ?4)",
            params![empty_json, ds_32m_json, now_ms, exp_ms],
        )
        .unwrap();

        // R4-M1: Scope insert MUST abort when dataset_tunable_configs holds 48 MiB instead of 32 MiB!
        assert!(
            db.execute(
                "INSERT INTO tier1_tuning_scopes (
                     scope_kind, scope_id, config_revision,
                     active_tunables_json, active_digest_hex,
                     lkg_revision, lkg_tunables_json, lkg_digest_hex,
                     baseline_tunables_json, baseline_digest_hex,
                     policy_activation_seq, policy_envelope_digest_hex,
                     lkg_policy_activation_seq, lkg_policy_envelope_digest_hex,
                     baseline_policy_activation_seq, baseline_policy_envelope_digest_hex,
                     synced_tunable_revision, observation_started_at_ms,
                     last_applied_at_ms, last_applied_by, last_bundle_id, updated_at_ms
                 ) VALUES ('dataset', 'ds-r4', 1, ?1, ?2, 0, ?3, ?4, ?3, ?4, 1, ?5, 1, ?5, 1, ?5, 1,
                           CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                           ?6, 't', 'b-ds1', ?6)",
                params![
                    ds_32m_json,
                    ds_32m_digest,
                    empty_json,
                    empty_digest,
                    effective.allowed_envelope_digest_hex,
                    now_ms
                ],
            )
            .is_err(),
            "R4-M1: mismatched dataset_tunable_configs scalars must abort"
        );

        // Fix dataset_tunable_configs to exact 32 MiB -> insert succeeds!
        db.execute(
            "UPDATE dataset_tunable_configs SET tunables_json = ?1 WHERE dataset_id = 'ds-r4'",
            params![exact_applied_json],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_scopes (
                 scope_kind, scope_id, config_revision,
                 active_tunables_json, active_digest_hex,
                 lkg_revision, lkg_tunables_json, lkg_digest_hex,
                 baseline_tunables_json, baseline_digest_hex,
                 policy_activation_seq, policy_envelope_digest_hex,
                 lkg_policy_activation_seq, lkg_policy_envelope_digest_hex,
                 baseline_policy_activation_seq, baseline_policy_envelope_digest_hex,
                 synced_tunable_revision, observation_started_at_ms,
                 last_applied_at_ms, last_applied_by, last_bundle_id, updated_at_ms
             ) VALUES ('dataset', 'ds-r4', 1, ?1, ?2, 0, ?3, ?4, ?3, ?4, 1, ?5, 1, ?5, 1, ?5, 1,
                       CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                       ?6, 't', 'b-ds1', ?6)",
            params![
                ds_32m_json,
                ds_32m_digest,
                empty_json,
                empty_digest,
                effective.allowed_envelope_digest_hex,
                now_ms
            ],
        )
        .expect("matching dataset scalars insert succeeds");

        // R4-M13: Seed an aged scope row (observation_started_at_ms > 15 min ago) in a
        // scratch in-memory DB with all `0122` UPDATE triggers intact so the promote_lkg
        // audit insert passes the observation window, then prove altering `last_applied_at_ms`
        // aborts while preserving `last_applied_at_ms` succeeds!
        db.execute("DROP TRIGGER tier1_tuning_scopes_guard_insert", [])
            .unwrap();
        db.execute(
            "INSERT INTO dataset_active_policies VALUES ('ds-r4-aged', 1, ?1, ?2)",
            params![
                effective.policy_content_digest_hex,
                effective.allowed_envelope_digest_hex
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO dataset_tunable_configs VALUES ('ds-r4-aged', 1, ?1, 1, ?2)",
            params![effective.allowed_envelope_digest_hex, exact_applied_json],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_scopes (
                 scope_kind, scope_id, config_revision,
                 active_tunables_json, active_digest_hex,
                 lkg_revision, lkg_tunables_json, lkg_digest_hex,
                 baseline_tunables_json, baseline_digest_hex,
                 policy_activation_seq, policy_envelope_digest_hex,
                 lkg_policy_activation_seq, lkg_policy_envelope_digest_hex,
                 baseline_policy_activation_seq, baseline_policy_envelope_digest_hex,
                 synced_tunable_revision, observation_started_at_ms,
                 last_applied_at_ms, last_applied_by, last_bundle_id, updated_at_ms
             ) VALUES ('dataset', 'ds-r4-aged', 1, ?1, ?2, 0, ?3, ?4, ?3, ?4, 1, ?5, 1, ?5, 1, ?5, 1,
                       ?6, ?6, 't', 'b-ds1', ?6)",
            params![
                ds_32m_json,
                ds_32m_digest,
                empty_json,
                empty_digest,
                effective.allowed_envelope_digest_hex,
                now_ms - 1_000_000
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-p-aged', 'b-p-aged', 'req-p-aged', 'promote_lkg', 'dataset', 'ds-r4-aged',
                       1, 2, ?1, ?1, 't', 'promote lkg', NULL, 0, ?2, ?3)",
            params![ds_32m_json, now_ms, exp_ms],
        )
        .expect("aged promote_lkg audit insert succeeds");
        assert!(
            db.execute(
                "UPDATE tier1_tuning_scopes
                    SET config_revision = 2,
                        lkg_revision = 2,
                        lkg_tunables_json = active_tunables_json,
                        lkg_digest_hex = active_digest_hex,
                        last_applied_at_ms = last_applied_at_ms + 999999999,
                        last_bundle_id = 'b-p-aged',
                        updated_at_ms = ?1
                  WHERE scope_kind = 'dataset' AND scope_id = 'ds-r4-aged'",
                params![now_ms],
            )
            .is_err(),
            "R4-M13: promote_lkg altering last_applied_at_ms must abort"
        );
        db.execute(
            "UPDATE tier1_tuning_scopes
                SET config_revision = 2,
                    lkg_revision = 2,
                    lkg_tunables_json = active_tunables_json,
                    lkg_digest_hex = active_digest_hex,
                    last_bundle_id = 'b-p-aged',
                    updated_at_ms = ?1
              WHERE scope_kind = 'dataset' AND scope_id = 'ds-r4-aged'",
            params![now_ms],
        )
        .expect("R4-M13: promote_lkg preserving last_applied_at_ms succeeds");

        // R4-M2: Create a dataset row whose LKG is non-empty (32 MiB) on the SAME policy (seq=1),
        // then attempt a rollback to canonical empty `{}` -> MUST abort because LKG is valid!
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-ds2', 'b-ds2', 'req-ds2', 'apply', 'dataset', 'ds-r4-nonempty',
                       0, 1, ?1, ?1, 't', 'enroll with nonempty lkg', NULL, 0, ?2, ?3)",
            params![ds_32m_json, now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO dataset_active_policies VALUES ('ds-r4-nonempty', 1, ?1, ?2)",
            params![
                effective.policy_content_digest_hex,
                effective.allowed_envelope_digest_hex
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO dataset_tunable_configs VALUES ('ds-r4-nonempty', 1, ?1, 1, ?2)",
            params![effective.allowed_envelope_digest_hex, exact_applied_json],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_scopes (
                 scope_kind, scope_id, config_revision,
                 active_tunables_json, active_digest_hex,
                 lkg_revision, lkg_tunables_json, lkg_digest_hex,
                 baseline_tunables_json, baseline_digest_hex,
                 policy_activation_seq, policy_envelope_digest_hex,
                 lkg_policy_activation_seq, lkg_policy_envelope_digest_hex,
                 baseline_policy_activation_seq, baseline_policy_envelope_digest_hex,
                 synced_tunable_revision, observation_started_at_ms,
                 last_applied_at_ms, last_applied_by, last_bundle_id, updated_at_ms
             ) VALUES ('dataset', 'ds-r4-nonempty', 1, ?1, ?2, 0, ?1, ?2, ?1, ?2, 1, ?3, 1, ?3, 1, ?3, 1,
                       CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                       ?4, 't', 'b-ds2', ?4)",
            params![
                ds_32m_json,
                ds_32m_digest,
                effective.allowed_envelope_digest_hex,
                now_ms
            ],
        )
        .expect("insert nonempty LKG dataset scope");
        // Insert rollback audit BEFORE updating `dataset_tunable_configs` (matching production batch order).
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-ds2-rb', 'b-ds2-rb', 'req-ds2-rb', 'rollback', 'dataset', 'ds-r4-nonempty',
                       1, 2, ?1, ?2, 't', 'clear valid lkg', NULL, 0, ?3, ?4)",
            params![ds_32m_json, empty_json, now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "UPDATE dataset_tunable_configs SET config_revision = 2, tunables_json = ?1 WHERE dataset_id = 'ds-r4-nonempty'",
            params![serde_json::to_string(&empty_applied_tunables()).unwrap()],
        )
        .unwrap();
        assert!(
            db.execute(
                "UPDATE tier1_tuning_scopes
                    SET config_revision = 2,
                        active_tunables_json = ?1,
                        active_digest_hex = ?2,
                        synced_tunable_revision = 2,
                        observation_started_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                        last_bundle_id = 'b-ds2-rb',
                        updated_at_ms = ?3
                  WHERE scope_kind = 'dataset' AND scope_id = 'ds-r4-nonempty'",
                params![empty_json, empty_digest, now_ms],
            )
            .is_err(),
            "R4-M2: clearing a valid non-empty LKG to empty fallback on unchanged policy must abort"
        );

        // R5-H2: Verify resulting-config v2 capability check allows clearing an enrolled scope
        // to `{}` under v1 while rejecting new enrollment or restoring a non-empty LKG!
        let empty_dp = Tier1ScopeConfig::DataPlane(DataPlaneTier1Tunables::default());
        let tuned_dp = Tier1ScopeConfig::DataPlane(DataPlaneTier1Tunables {
            crypto_ciphertext_part_bytes: Some(16 * 1024 * 1024),
        });
        assert!(check_v2_grant_capability_for_config(&empty_dp, 1, false, false).is_ok());
        assert!(check_v2_grant_capability_for_config(&empty_dp, 0, false, false).is_err());
        assert!(check_v2_grant_capability_for_config(&tuned_dp, 1, false, false).is_err());
        assert!(check_v2_grant_capability_for_config(&tuned_dp, 1, true, false).is_ok());
        let empty_sink = Tier1ScopeConfig::Sink(SinkTier1Tunables::default());
        let tuned_sink = Tier1ScopeConfig::Sink(SinkTier1Tunables {
            aliyun_part_bytes: Some(32 * 1024 * 1024),
            ..Default::default()
        });
        assert!(check_v2_grant_capability_for_config(&empty_sink, 1, false, false).is_ok());
        assert!(check_v2_grant_capability_for_config(&empty_sink, 0, false, false).is_err());
        assert!(check_v2_grant_capability_for_config(&tuned_sink, 1, false, false).is_err());
        assert!(check_v2_grant_capability_for_config(&tuned_sink, 1, false, true).is_ok());

        // R5-H4: Policy rotates from seq 1 (LKG had read_preference=["sink-removed"], OLD.active
        // cached ingest_max_members=2048) to seq 2 (default ingest_max_members=4096, no tunable
        // row for seq 2, "sink-removed" removed). Emergency empty rollback MUST SUCCEED because
        // live seq 2 already uses 4096 (verified via pre-write audit prev_tunables_json = `{}`)!
        let lkg_removed_sink = Tier1ScopeConfig::Dataset(DatasetTier1Tunables {
            read_preference: Some(vec!["sink-removed".to_owned()]),
            ..Default::default()
        });
        let (lkg_rem_json, lkg_rem_digest) = lkg_removed_sink.canonical_json_and_digest().unwrap();
        let active_2048 = Tier1ScopeConfig::Dataset(DatasetTier1Tunables {
            ingest_max_members: Some(2_048),
            ..Default::default()
        });
        let (act_2048_json, act_2048_digest) = active_2048.canonical_json_and_digest().unwrap();
        // Seed seq 1 cleanly, then rotate `dataset_active_policies` to seq 2!
        let old_env = "1".repeat(64);
        let mut applied_2048_test = empty_applied_tunables();
        applied_2048_test.ingest_flush = Some(IngestFlushPolicy {
            max_flush_age_ms: effective.policy.packing.ingest_flush.max_flush_age_ms,
            target_ingest_bytes: effective.policy.packing.ingest_flush.target_ingest_bytes,
            max_members: 2_048,
        });
        db.execute(
            "INSERT INTO dataset_active_policies VALUES ('ds-r5-h4', 1, ?1, ?2)",
            params![effective.policy_content_digest_hex, old_env],
        )
        .unwrap();
        db.execute(
            "INSERT INTO dataset_tunable_configs VALUES ('ds-r5-h4', 1, ?1, 1, ?2)",
            params![old_env, serde_json::to_string(&applied_2048_test).unwrap()],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_scopes (
                 scope_kind, scope_id, config_revision,
                 active_tunables_json, active_digest_hex,
                 lkg_revision, lkg_tunables_json, lkg_digest_hex,
                 baseline_tunables_json, baseline_digest_hex,
                 policy_activation_seq, policy_envelope_digest_hex,
                 lkg_policy_activation_seq, lkg_policy_envelope_digest_hex,
                 baseline_policy_activation_seq, baseline_policy_envelope_digest_hex,
                 synced_tunable_revision, observation_started_at_ms,
                 last_applied_at_ms, last_applied_by, last_bundle_id, updated_at_ms
             ) VALUES ('dataset', 'ds-r5-h4', 1, ?1, ?2, 0, ?3, ?4, ?3, ?4, 1, ?5, 1, ?5, 1, ?5, 1,
                       ?6, ?6, 't', 'b-old', ?6)",
            params![
                act_2048_json,
                act_2048_digest,
                lkg_rem_json,
                lkg_rem_digest,
                old_env,
                now_ms
            ],
        )
        .unwrap();
        // Now rotate dataset policy to seq 2 (no tunable row exists for seq 2!).
        db.execute(
            "UPDATE dataset_active_policies
                SET active_activation_seq = 2,
                    active_allowed_envelope_digest_hex = ?1
              WHERE dataset_id = 'ds-r5-h4'",
            params![effective.allowed_envelope_digest_hex],
        )
        .unwrap();
        // Forging prev_tunables_json != `{}` when seq 2 has no tunable row MUST abort!
        assert!(
            db.execute(
                "INSERT INTO tier1_tuning_audit_events (
                     event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                     prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                     actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
                 ) VALUES ('evt-r5h4-bad', 'b-r5h4-bad', 'req-r5h4-bad', 'rollback', 'dataset', 'ds-r5-h4',
                           1, 2, ?1, ?2, 't', 'forged prev', NULL, 0, ?3, ?4)",
                params![act_2048_json, empty_json, now_ms, exp_ms],
            )
            .is_err(),
            "R5-H4: rollback audit prev_tunables_json must match live activation pre-write state"
        );
        // Honest pre-write prev_tunables_json = `{}` succeeds and allows emergency empty fallback!
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r5h4-ok', 'b-r5h4-ok', 'req-r5h4-ok', 'rollback', 'dataset', 'ds-r5-h4',
                       1, 2, ?1, ?1, 't', 'rotated emergency fallback', NULL, 0, ?2, ?3)",
            params![empty_json, now_ms, exp_ms],
        )
        .expect("R5-H4: live pre-write empty rollback audit succeeds");
        db.execute(
            "UPDATE tier1_tuning_scopes
                SET config_revision = 2,
                    active_tunables_json = ?1,
                    active_digest_hex = ?2,
                    policy_activation_seq = 2,
                    policy_envelope_digest_hex = ?3,
                    synced_tunable_revision = 0,
                    observation_started_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                    last_bundle_id = 'b-r5h4-ok',
                    updated_at_ms = ?4
              WHERE scope_kind = 'dataset' AND scope_id = 'ds-r5-h4'",
            params![
                empty_json,
                empty_digest,
                effective.allowed_envelope_digest_hex,
                now_ms
            ],
        )
        .expect("R5-H4: superseded seq-1 ingest override must not block seq-2 emergency rollback");

        // R5-M2: Rotated policy still authorizes CfProxy leg `leg-cf` with 4 shards AND live
        // pre-write `dataset_tunable_configs` matches `{"leg-cf": 4}` -> empty fallback MUST abort!
        let mut preset_cf = preset.clone();
        preset_cf.preset_revision = 2;
        preset_cf
            .template
            .scheduling
            .topology_legs
            .push(TopologyLegPolicy::CfProxy {
                leg_id: "leg-cf".to_owned(),
                source_pool: "r2_staging".to_owned(),
                target_sink: "sink-a".to_owned(),
                direction: carrack_backup_contract::dataset_policy::LegDirection::Upload,
                topology_revision_digest_hex: "c".repeat(64),
                chunk_alignment_bytes: 256 * 1024,
                max_concurrent_shards: 4,
            });
        let preset_cf_digest = compile_preset_digest(&preset_cf).expect("cf preset digest");
        let spec_cf = DatasetSpec {
            schema: DATASET_SPEC_SCHEMA.to_owned(),
            dataset_id: "ds-r5-m2".to_owned(),
            archive_id: "arch-r5-m2".to_owned(),
            physical_root_slug: "ds-r5-m2".to_owned(),
            catalog_ids: vec!["cat-r5-m2".to_owned()],
            pinned_preset: PinnedPresetRef {
                preset_id: preset_cf.preset_id.clone(),
                preset_revision: preset_cf.preset_revision,
                preset_digest_hex: preset_cf_digest,
            },
            overrides: DatasetPolicyOverrides::default(),
        };
        let eff_cf = compile_effective_dataset_policy(&spec_cf, &preset_cf, &sinks)
            .expect("compile cf policy");
        let eff_cf_json = serde_json::to_string(&eff_cf).unwrap();
        let shard_lkg = Tier1ScopeConfig::Dataset(DatasetTier1Tunables {
            cf_proxy_max_concurrent_shards: BTreeMap::from([("leg-cf".to_owned(), 4_u16)]),
            ..Default::default()
        });
        let (shard_json, shard_digest) = shard_lkg.canonical_json_and_digest().unwrap();
        let mut shard_applied = empty_applied_tunables();
        shard_applied
            .cf_proxy_max_concurrent_shards
            .insert("leg-cf".to_owned(), 4);
        let shard_applied_json = serde_json::to_string(&shard_applied).unwrap();
        db.execute(
            "INSERT INTO policy_and_topology_revisions VALUES ('effective_dataset_policy', ?1, ?2)",
            params![eff_cf.policy_content_digest_hex, eff_cf_json],
        )
        .unwrap();
        db.execute(
            "INSERT INTO dataset_active_policies VALUES ('ds-r5-m2', 1, ?1, ?2)",
            params![eff_cf.policy_content_digest_hex, old_env],
        )
        .unwrap();
        db.execute(
            "INSERT INTO dataset_tunable_configs VALUES ('ds-r5-m2', 1, ?1, 1, ?2)",
            params![old_env, shard_applied_json],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_scopes (
                 scope_kind, scope_id, config_revision,
                 active_tunables_json, active_digest_hex,
                 lkg_revision, lkg_tunables_json, lkg_digest_hex,
                 baseline_tunables_json, baseline_digest_hex,
                 policy_activation_seq, policy_envelope_digest_hex,
                 lkg_policy_activation_seq, lkg_policy_envelope_digest_hex,
                 baseline_policy_activation_seq, baseline_policy_envelope_digest_hex,
                 synced_tunable_revision, observation_started_at_ms,
                 last_applied_at_ms, last_applied_by, last_bundle_id, updated_at_ms
             ) VALUES ('dataset', 'ds-r5-m2', 1, ?1, ?2, 0, ?1, ?2, ?1, ?2, 1, ?3, 1, ?3, 1, ?3, 1,
                       ?4, ?4, 't', 'b-old', ?4)",
            params![shard_json, shard_digest, old_env, now_ms],
        )
        .unwrap();
        // Now rotate dataset policy to seq 2 (still authorizing leg-cf=4) and keep matching live row at seq 2.
        db.execute(
            "UPDATE dataset_active_policies
                SET active_activation_seq = 2,
                    active_allowed_envelope_digest_hex = ?1
              WHERE dataset_id = 'ds-r5-m2'",
            params![eff_cf.allowed_envelope_digest_hex],
        )
        .unwrap();
        db.execute(
            "UPDATE dataset_tunable_configs
                SET activation_seq = 2,
                    allowed_envelope_digest_hex = ?1
              WHERE dataset_id = 'ds-r5-m2'",
            params![eff_cf.allowed_envelope_digest_hex],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r5m2-rb', 'b-r5m2-rb', 'req-r5m2-rb', 'rollback', 'dataset', 'ds-r5-m2',
                       1, 2, ?1, ?2, 't', 'clear valid shard lkg', NULL, 0, ?3, ?4)",
            params![shard_json, empty_json, now_ms, exp_ms],
        )
        .expect("R5-M2: pre-write shard rollback audit succeeds");
        db.execute(
            "UPDATE dataset_tunable_configs SET config_revision = 2, tunables_json = ?1 WHERE dataset_id = 'ds-r5-m2'",
            params![serde_json::to_string(&empty_applied_tunables()).unwrap()],
        )
        .unwrap();
        assert!(
            db.execute(
                "UPDATE tier1_tuning_scopes
                    SET config_revision = 2,
                        active_tunables_json = ?1,
                        active_digest_hex = ?2,
                        policy_activation_seq = 2,
                        policy_envelope_digest_hex = ?3,
                        synced_tunable_revision = 2,
                        observation_started_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                        last_bundle_id = 'b-r5m2-rb',
                        updated_at_ms = ?4
                  WHERE scope_kind = 'dataset' AND scope_id = 'ds-r5-m2'",
                params![
                    empty_json,
                    empty_digest,
                    eff_cf.allowed_envelope_digest_hex,
                    now_ms
                ],
            )
            .is_err(),
            "R5-M2: empty fallback must abort when rotated policy still authorizes the matching shard LKG"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end R6-H2 downgrade rollback + grant issuer + R6-M2 promote guard + R6-M1 exact-empty-LKG D1 reset protection test"
    )]
    fn r6_downgrade_rollback_promote_guard_and_exact_empty_lkg_d1_resets() {
        use carrack_backup_contract::ai_tuning::{
            DataPlaneTier1Tunables, DatasetTier1Tunables, SinkTier1Tunables, Tier1ScopeConfig,
            Tier1ScopeKind,
        };
        use carrack_cf_data_plane::sink_byte_movers::SinkProviderKind;
        use rusqlite::{Connection, params};

        // 1. R6-H2 + R6-M2: Enrolled Aliyun sink promoted at 64 MiB (4x away from 16 MiB default),
        // then Byte Mover v2 disabled.
        let sink_64m_val = SinkTier1Tunables {
            aliyun_part_bytes: Some(64 * 1024 * 1024),
            ..Default::default()
        };
        let sink_64m = Tier1ScopeConfig::Sink(sink_64m_val.clone());
        let empty_sink = Tier1ScopeConfig::empty_for(Tier1ScopeKind::Sink);
        // Grant issuer rejects active 64 MiB when v2 is disabled.
        assert!(
            crate::cf_data_plane_ops_routes::resolve_sink_copy_frozen_tunables(
                SinkProviderKind::AliyunDrive,
                Some(&sink_64m_val),
                false,
            )
            .is_err()
        );
        let off = CapabilityFlagPair {
            env: false,
            d1: false,
        };
        let d1_only = CapabilityFlagPair {
            env: false,
            d1: true,
        };
        let both_on = CapabilityFlagPair {
            env: true,
            d1: true,
        };
        let caps_all_off = WorkerV2Capabilities {
            crypto: off,
            byte_mover: off,
        };
        let caps_mover_d1_only = WorkerV2Capabilities {
            crypto: off,
            byte_mover: d1_only,
        };
        let caps_mover_both = WorkerV2Capabilities {
            crypto: off,
            byte_mover: both_on,
        };
        let caps_crypto_d1_only = WorkerV2Capabilities {
            crypto: d1_only,
            byte_mover: off,
        };
        // R6-M2 + R7-M6: Promoting non-empty active config when v2 is disabled MUST fail closed so
        // an empty LKG cannot be overwritten during downgrade!
        assert!(
            resolve_non_dataset_rollback_or_promote(
                Tier1ScopeKind::Sink,
                &sink_64m,
                &empty_sink,
                2,
                caps_all_off,
                true,
            )
            .is_err()
        );
        // R7-M6: Env-only skew (`env=false, d1=true`) MUST NOT wipe a valid non-empty LKG
        // until D1 itself records the capability downgrade!
        assert_eq!(
            resolve_non_dataset_rollback_or_promote(
                Tier1ScopeKind::Sink,
                &sink_64m,
                &sink_64m,
                2,
                caps_mover_d1_only,
                false,
            )
            .unwrap_err()
            .0,
            "worker_capability_downgrade_not_recorded"
        );
        // R6-H2 + R7-M6: Rollback of enrolled sink with non-empty 64 MiB LKG once D1 records
        // downgrade (`d1_byte_mover_v2 = false`) falls back to canonical empty `{}`.
        let (rb_sink_cfg, rb_sink_fb) = resolve_non_dataset_rollback_or_promote(
            Tier1ScopeKind::Sink,
            &sink_64m,
            &sink_64m,
            2,
            caps_all_off,
            false,
        )
        .expect("downgrade rollback to empty sink must succeed");
        assert!(rb_sink_fb);
        assert_eq!(rb_sink_cfg, empty_sink);
        // Once rolled back to empty `{}`: grant issuer cleanly resumes v1 grants!
        let Tier1ScopeConfig::Sink(ref cleared_sink) = rb_sink_cfg else {
            panic!("expected sink");
        };
        assert_eq!(
            crate::cf_data_plane_ops_routes::resolve_sink_copy_frozen_tunables(
                SinkProviderKind::AliyunDrive,
                Some(cleared_sink),
                false,
            )
            .expect("v1 grant must succeed after downgrade rollback"),
            crate::cf_data_plane_ops_routes::ResolvedSinkGrantTunables::default()
        );
        // With BOTH env and D1 v2 enabled, rollback restores the exact non-empty LKG (`fallback = false`).
        let (rb_v2_cfg, rb_v2_fb) = resolve_non_dataset_rollback_or_promote(
            Tier1ScopeKind::Sink,
            &empty_sink,
            &sink_64m,
            3,
            caps_mover_both,
            false,
        )
        .expect("v2 rollback restores non-empty LKG");
        assert!(!rb_v2_fb);
        assert_eq!(rb_v2_cfg, sink_64m);
        // After downgrade rollback + 15m observation, promoting empty `{}` while v2 is disabled succeeds!
        let (prom_empty_cfg, prom_empty_fb) = resolve_non_dataset_rollback_or_promote(
            Tier1ScopeKind::Sink,
            &empty_sink,
            &sink_64m,
            3,
            caps_all_off,
            true,
        )
        .expect("promoting empty active to clear stale non-empty LKG under v1 must succeed");
        assert!(!prom_empty_fb);
        assert_eq!(prom_empty_cfg, empty_sink);

        // R7-L2: Use a valid kernel-bounded DataPlane value (`16 MiB`, within 8..=16 MiB)!
        let dp_16m_val = DataPlaneTier1Tunables {
            crypto_ciphertext_part_bytes: Some(16 * 1024 * 1024),
        };
        let dp_16m = Tier1ScopeConfig::DataPlane(dp_16m_val.clone());
        let empty_dp = Tier1ScopeConfig::empty_for(Tier1ScopeKind::DataPlane);
        assert!(
            crate::cf_data_plane_ops_routes::resolve_crypto_seal_frozen_part_bytes(
                Some(&dp_16m_val),
                false,
            )
            .is_err()
        );
        assert!(
            resolve_non_dataset_rollback_or_promote(
                Tier1ScopeKind::DataPlane,
                &dp_16m,
                &empty_dp,
                2,
                caps_all_off,
                true,
            )
            .is_err()
        );
        assert_eq!(
            resolve_non_dataset_rollback_or_promote(
                Tier1ScopeKind::DataPlane,
                &dp_16m,
                &dp_16m,
                2,
                caps_crypto_d1_only,
                false,
            )
            .unwrap_err()
            .0,
            "worker_capability_downgrade_not_recorded"
        );
        let (rb_dp_cfg, rb_dp_fb) = resolve_non_dataset_rollback_or_promote(
            Tier1ScopeKind::DataPlane,
            &dp_16m,
            &dp_16m,
            2,
            caps_all_off,
            false,
        )
        .expect("downgrade rollback to empty data_plane must succeed");
        assert!(rb_dp_fb);
        assert_eq!(rb_dp_cfg, empty_dp);
        let Tier1ScopeConfig::DataPlane(ref cleared_dp) = rb_dp_cfg else {
            panic!("expected data_plane");
        };
        assert_eq!(
            crate::cf_data_plane_ops_routes::resolve_crypto_seal_frozen_part_bytes(
                Some(cleared_dp),
                false,
            )
            .expect("v1 crypto seal grant must succeed after downgrade rollback"),
            None
        );

        // 2. Real SQLite Migration 0122 verification for R6-H2 (sink/data_plane audited downgrade rollback)
        //    AND R6-M1 (exact empty LKG cannot skip D1 default-reset / shard-cap guards).
        let db = Connection::open_in_memory().expect("sqlite");
        db.execute_batch(
            "CREATE TABLE policy_and_topology_revisions (
                 record_kind TEXT NOT NULL,
                 content_digest_hex TEXT NOT NULL,
                 payload_json TEXT NOT NULL
             );
             CREATE TABLE dataset_active_policies (
                 dataset_id TEXT PRIMARY KEY,
                 active_activation_seq INTEGER NOT NULL,
                 active_policy_content_digest_hex TEXT NOT NULL,
                 active_allowed_envelope_digest_hex TEXT NOT NULL
             );
             CREATE TABLE dataset_tunable_configs (
                 dataset_id TEXT PRIMARY KEY,
                 activation_seq INTEGER NOT NULL,
                 allowed_envelope_digest_hex TEXT NOT NULL,
                 config_revision INTEGER NOT NULL,
                 tunables_json TEXT NOT NULL
             );
             CREATE TABLE v2_archive_sink_inventory (
                 sink_id TEXT PRIMARY KEY,
                 account_id TEXT NOT NULL DEFAULT 'acct-stub',
                 status TEXT NOT NULL,
                 transport_class TEXT NOT NULL,
                 tags_json TEXT NOT NULL
             );
             CREATE TABLE control_retention_policies (
                 record_kind TEXT PRIMARY KEY,
                 disposition TEXT NOT NULL,
                 retain_detail_ms INTEGER NOT NULL,
                 retain_summary_ms INTEGER,
                 requires_rollup INTEGER NOT NULL,
                 requires_no_references INTEGER NOT NULL,
                 cleanup_batch_size INTEGER NOT NULL,
                 enabled INTEGER NOT NULL,
                 policy_revision INTEGER NOT NULL,
                 updated_at_ms INTEGER NOT NULL
             );
             CREATE TABLE control_cleanup_cursors (
                 record_kind TEXT PRIMARY KEY
             );
             CREATE TABLE v2_write_attempts (
                 attempt_id TEXT PRIMARY KEY,
                 attempt_kind TEXT NOT NULL,
                 dataset_id TEXT NOT NULL DEFAULT '',
                 task_id TEXT,
                 artifact_id TEXT,
                 artifact_copy_id TEXT,
                 generation_seq INTEGER NOT NULL DEFAULT 1,
                 winner_scope_id TEXT NOT NULL DEFAULT '',
                 logical_object_id TEXT NOT NULL DEFAULT '',
                 repair_seq INTEGER NOT NULL DEFAULT 0,
                 plan_binding_digest_hex TEXT NOT NULL DEFAULT '',
                 bucket TEXT NOT NULL DEFAULT '',
                 physical_key TEXT NOT NULL DEFAULT '',
                 incarnation_id TEXT NOT NULL DEFAULT '',
                 state TEXT NOT NULL,
                 created_at_ms INTEGER NOT NULL DEFAULT 1,
                 upload_deadline_ms INTEGER NOT NULL,
                 publication_deadline_ms INTEGER NOT NULL,
                 late_write_window_ends_at_ms INTEGER NOT NULL,
                 uploaded_at_ms INTEGER,
                 published_at_ms INTEGER,
                 dead_at_ms INTEGER,
                 dead_reason TEXT
             );
             CREATE TABLE v2_publication_winners (
                 dataset_id TEXT NOT NULL DEFAULT '',
                 generation_seq INTEGER NOT NULL DEFAULT 0,
                 winner_scope_id TEXT NOT NULL DEFAULT '',
                 logical_object_id TEXT NOT NULL DEFAULT '',
                 repair_seq INTEGER NOT NULL DEFAULT 0,
                 winning_attempt_id TEXT PRIMARY KEY
             );
             CREATE TABLE dataset_policy_activations (
                 dataset_id TEXT NOT NULL,
                 activation_seq INTEGER NOT NULL,
                 predecessor_seq INTEGER NOT NULL,
                 policy_content_digest_hex TEXT NOT NULL,
                 approval_ref TEXT,
                 PRIMARY KEY (dataset_id, activation_seq)
             );
             CREATE TABLE crypto_keyring_cutover_state (
                 singleton INTEGER PRIMARY KEY,
                 mode TEXT NOT NULL,
                 cutover_epoch INTEGER NOT NULL,
                 attestation_issuer_pubkey_hex TEXT,
                 updated_at_ms INTEGER NOT NULL
             );
             CREATE TABLE crypto_attested_archive_keys (
                 archive_id TEXT NOT NULL,
                 key_id TEXT NOT NULL,
                 issuer_pubkey_hex TEXT NOT NULL,
                 status TEXT NOT NULL
             );
             CREATE TABLE archive_encryption_keys (
                 archive_id TEXT NOT NULL,
                 key_id TEXT NOT NULL,
                 status TEXT NOT NULL
             );
             CREATE TABLE control_alerts (
                 alert_kind TEXT NOT NULL,
                 state TEXT NOT NULL,
                 dedupe_key TEXT NOT NULL,
                 detail_json TEXT NOT NULL
             );",
        )
        .unwrap();
        db.execute_batch(include_str!(
            "../migrations/0122_v2_ai_safe_tier1_tunables.sql"
        ))
        .expect("apply 0122");

        let now_ms: i64 = db
            .query_row(
                "SELECT CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let exp_ms = now_ms + 86_400_000;

        // Seed active Aliyun sink cleanly via real D1 triggers:
        // First prove enrolling a non-empty sink while `byte_mover_grant_v2_enabled = 0` ABORTS!
        db.execute(
            "INSERT INTO v2_archive_sink_inventory (sink_id, status, transport_class, tags_json) VALUES ('aliyun-r6', 'active', 'cloud_api', '{\"cf_provider_kind\":\"aliyun_drive\"}')",
            [],
        )
        .unwrap();
        let (sink_64m_json, sink_64m_digest) = sink_64m.canonical_json_and_digest().unwrap();
        let (empty_sink_json, empty_sink_digest) = empty_sink.canonical_json_and_digest().unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r6-s0', 'b-r6-s0', 'req-r6-s0', 'apply', 'sink', 'aliyun-r6',
                       0, 1, ?1, ?2, 't', 'enroll before v2 enabled', NULL, 0, ?3, ?4)",
            params![empty_sink_json, sink_64m_json, now_ms, exp_ms],
        )
        .unwrap();
        assert!(
            db.execute(
                "INSERT INTO tier1_tuning_scopes (
                     scope_kind, scope_id, config_revision,
                     active_tunables_json, active_digest_hex,
                     lkg_revision, lkg_tunables_json, lkg_digest_hex,
                     baseline_tunables_json, baseline_digest_hex,
                     observation_started_at_ms, last_applied_at_ms, last_applied_by,
                     last_bundle_id, updated_at_ms
                 ) VALUES ('sink', 'aliyun-r6', 1, ?1, ?2, 0, ?3, ?4, ?3, ?4,
                           CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                           ?5, 't', 'b-r6-s0', ?5)",
                params![
                    sink_64m_json,
                    sink_64m_digest,
                    empty_sink_json,
                    empty_sink_digest,
                    now_ms
                ],
            )
            .is_err(),
            "R7-M6: enrolling non-empty sink before D1 byte_mover_grant_v2_enabled=1 must abort"
        );
        // Operator enables D1 byte_mover_grant_v2_enabled=1 (freeze_epoch 0 -> 1).
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r6-cap1', 'b-r6-cap1', 'req-r6-cap1', 'set_worker_capabilities', 'system', 'capabilities',
                       0, 1, '{\"crypto_grant_v2_enabled\":false,\"byte_mover_grant_v2_enabled\":false}',
                       '{\"crypto_grant_v2_enabled\":false,\"byte_mover_grant_v2_enabled\":true}',
                       'op', 'enable byte mover v2', NULL, 1, ?1, ?2)",
            params![now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "UPDATE tier1_tuning_freeze_state
                SET freeze_epoch = 1, byte_mover_grant_v2_enabled = 1,
                    updated_by = 'op', audit_reason = 'enable byte mover v2', updated_at_ms = ?1
              WHERE singleton = 1 AND freeze_epoch = 0",
            params![now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r6-s1', 'b-r6-s1', 'req-r6-s1', 'apply', 'sink', 'aliyun-r6',
                       0, 1, ?1, ?2, 't', 'enroll 64m sink', NULL, 1, ?3, ?4)",
            params![empty_sink_json, sink_64m_json, now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_scopes (
                 scope_kind, scope_id, config_revision,
                 active_tunables_json, active_digest_hex,
                 lkg_revision, lkg_tunables_json, lkg_digest_hex,
                 baseline_tunables_json, baseline_digest_hex,
                 observation_started_at_ms, last_applied_at_ms, last_applied_by,
                 last_bundle_id, updated_at_ms
             ) VALUES ('sink', 'aliyun-r6', 1, ?1, ?2, 0, ?3, ?4, ?3, ?4,
                       CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                       ?5, 't', 'b-r6-s1', ?5)",
            params![
                sink_64m_json,
                sink_64m_digest,
                empty_sink_json,
                empty_sink_digest,
                now_ms
            ],
        )
        .unwrap();
        // Temporarily drop guard trigger only to simulate 15m elapsed observation window, then promote LKG to 64 MiB!
        let old_obs = now_ms - 1_000_000;
        db.execute_batch("DROP TRIGGER tier1_tuning_scopes_guard_update;")
            .unwrap();
        db.execute(
            "UPDATE tier1_tuning_scopes SET observation_started_at_ms = ?1 WHERE scope_kind = 'sink' AND scope_id = 'aliyun-r6'",
            params![old_obs],
        )
        .unwrap();
        // Recreate full 0122 triggers cleanly on a fresh DB? Even simpler: promote rev 2 right here, then re-verify!
        // Instead of dropping triggers, seed a fresh DB with pre-existing promoted row BEFORE applying 0122?
        // No: we want ALL 0122 triggers active during the rollback AND R6-M1 checks! Let's re-apply the update trigger?
        // Actually, re-creating via sqlite_master is cleaner — better yet, let's test the promoted sink on its own
        // fresh DB or just restore the single trigger by applying `0122` after seeding? Wait: 0122 creates the table!
        // Even simpler: in rev 1 `lkg` is empty, so let's update `lkg` while trigger is dropped ONLY for test fixture setup,
        // then run the REAL `0122` rollback check on a second in-memory DB OR let's restore `tier1_tuning_scopes_guard_update`!
        let guard_update_sql: String = Connection::open_in_memory()
            .and_then(|tmp| {
                tmp.execute_batch(
                    "CREATE TABLE policy_and_topology_revisions (record_kind TEXT, content_digest_hex TEXT, payload_json TEXT);
                     CREATE TABLE dataset_active_policies (dataset_id TEXT PRIMARY KEY, active_activation_seq INTEGER, active_policy_content_digest_hex TEXT, active_allowed_envelope_digest_hex TEXT);
                     CREATE TABLE dataset_tunable_configs (dataset_id TEXT PRIMARY KEY, activation_seq INTEGER, allowed_envelope_digest_hex TEXT, config_revision INTEGER, tunables_json TEXT);
                     CREATE TABLE v2_archive_sink_inventory (sink_id TEXT PRIMARY KEY, account_id TEXT DEFAULT 'acct-stub', status TEXT, transport_class TEXT, tags_json TEXT);
                     CREATE TABLE control_retention_policies (record_kind TEXT PRIMARY KEY, disposition TEXT, retain_detail_ms INTEGER, retain_summary_ms INTEGER, requires_rollup INTEGER, requires_no_references INTEGER, cleanup_batch_size INTEGER, enabled INTEGER, policy_revision INTEGER, updated_at_ms INTEGER);
                     CREATE TABLE control_cleanup_cursors (record_kind TEXT PRIMARY KEY);
                     CREATE TABLE v2_write_attempts (attempt_id TEXT PRIMARY KEY, attempt_kind TEXT NOT NULL, dataset_id TEXT NOT NULL DEFAULT '', task_id TEXT, artifact_id TEXT, artifact_copy_id TEXT, generation_seq INTEGER NOT NULL DEFAULT 1, winner_scope_id TEXT NOT NULL DEFAULT '', logical_object_id TEXT NOT NULL DEFAULT '', repair_seq INTEGER NOT NULL DEFAULT 0, plan_binding_digest_hex TEXT NOT NULL DEFAULT '', bucket TEXT NOT NULL DEFAULT '', physical_key TEXT NOT NULL DEFAULT '', incarnation_id TEXT NOT NULL DEFAULT '', state TEXT NOT NULL, created_at_ms INTEGER NOT NULL DEFAULT 1, upload_deadline_ms INTEGER NOT NULL, publication_deadline_ms INTEGER NOT NULL, late_write_window_ends_at_ms INTEGER NOT NULL, uploaded_at_ms INTEGER, published_at_ms INTEGER, dead_at_ms INTEGER, dead_reason TEXT);
                     CREATE TABLE v2_publication_winners (dataset_id TEXT NOT NULL DEFAULT '', generation_seq INTEGER NOT NULL DEFAULT 0, winner_scope_id TEXT NOT NULL DEFAULT '', logical_object_id TEXT NOT NULL DEFAULT '', repair_seq INTEGER NOT NULL DEFAULT 0, winning_attempt_id TEXT PRIMARY KEY);
                     CREATE TABLE dataset_policy_activations (dataset_id TEXT NOT NULL, activation_seq INTEGER NOT NULL, predecessor_seq INTEGER NOT NULL, policy_content_digest_hex TEXT NOT NULL, approval_ref TEXT, PRIMARY KEY (dataset_id, activation_seq));
                     CREATE TABLE crypto_keyring_cutover_state (singleton INTEGER PRIMARY KEY, mode TEXT NOT NULL, cutover_epoch INTEGER NOT NULL, attestation_issuer_pubkey_hex TEXT, updated_at_ms INTEGER NOT NULL);
                     CREATE TABLE crypto_attested_archive_keys (archive_id TEXT NOT NULL, key_id TEXT NOT NULL, issuer_pubkey_hex TEXT NOT NULL, status TEXT NOT NULL);
                     CREATE TABLE archive_encryption_keys (archive_id TEXT NOT NULL, key_id TEXT NOT NULL, status TEXT NOT NULL);
                     CREATE TABLE control_alerts (alert_kind TEXT NOT NULL, state TEXT NOT NULL, dedupe_key TEXT NOT NULL, detail_json TEXT NOT NULL);",
                )?;
                tmp.execute_batch(include_str!("../migrations/0122_v2_ai_safe_tier1_tunables.sql"))?;
                tmp.query_row(
                    "SELECT sql FROM sqlite_master WHERE type='trigger' AND name='tier1_tuning_scopes_guard_update'",
                    [],
                    |r| r.get(0),
                )
            })
            .unwrap();
        db.execute_batch(&guard_update_sql).unwrap();
        // Now promote rev 1 -> rev 2 (LKG becomes 64 MiB) under the REAL trigger (freeze_epoch = 1)!
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r6-s2', 'b-r6-s2', 'req-r6-s2', 'promote_lkg', 'sink', 'aliyun-r6',
                       1, 2, ?1, ?1, 't', 'promote 64m sink', NULL, 1, ?2, ?3)",
            params![sink_64m_json, now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "UPDATE tier1_tuning_scopes
                SET config_revision = 2,
                    lkg_revision = 2,
                    lkg_tunables_json = ?1,
                    lkg_digest_hex = ?2,
                    last_bundle_id = 'b-r6-s2',
                    updated_at_ms = ?3
              WHERE scope_kind = 'sink' AND scope_id = 'aliyun-r6'",
            params![sink_64m_json, sink_64m_digest, now_ms],
        )
        .expect("promote 64m sink to LKG");
        // R7-M6: While `byte_mover_grant_v2_enabled = 1`, committing an empty `{}` rollback
        // over the valid 64 MiB LKG MUST ABORT in D1!
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r7-premature-empty', 'b-r7-prem', 'req-r7-prem', 'rollback', 'sink', 'aliyun-r6',
                       2, 3, ?1, ?2, 't', 'premature empty fallback while v2 enabled', NULL, 1, ?3, ?4)",
            params![sink_64m_json, empty_sink_json, now_ms, exp_ms],
        )
        .unwrap();
        assert!(
            db.execute(
                "UPDATE tier1_tuning_scopes
                    SET config_revision = 3,
                        active_tunables_json = ?1,
                        active_digest_hex = ?2,
                        observation_started_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                        last_bundle_id = 'b-r7-prem',
                        updated_at_ms = ?3
                  WHERE scope_kind = 'sink' AND scope_id = 'aliyun-r6'",
                params![empty_sink_json, empty_sink_digest, now_ms],
            )
            .is_err(),
            "R7-M6: D1 MUST reject empty sink rollback while byte_mover_grant_v2_enabled=1"
        );
        // Operator records v2 capability downgrade in D1 (freeze_epoch 1 -> 2, byte_mover_grant_v2_enabled = 0),
        // then audited downgrade rollback rev 2 -> rev 3 to canonical empty `{}` succeeds!
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r6-cap2', 'b-r6-cap2', 'req-r6-cap2', 'set_worker_capabilities', 'system', 'capabilities',
                       1, 2, '{\"crypto_grant_v2_enabled\":false,\"byte_mover_grant_v2_enabled\":true}',
                       '{\"crypto_grant_v2_enabled\":false,\"byte_mover_grant_v2_enabled\":false}',
                       'op', 'downgrade byte mover to v1', NULL, 2, ?1, ?2)",
            params![now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "UPDATE tier1_tuning_freeze_state
                SET freeze_epoch = 2, byte_mover_grant_v2_enabled = 0,
                    updated_by = 'op', audit_reason = 'downgrade byte mover to v1', updated_at_ms = ?1
              WHERE singleton = 1 AND freeze_epoch = 1",
            params![now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r6-sink', 'b-r6-sink', 'req-r6-sink', 'rollback', 'sink', 'aliyun-r6',
                       2, 3, ?1, ?2, 'control-api-token', 'v2 downgrade rollback to v1', NULL, 2, ?3, ?4)",
            params![sink_64m_json, empty_sink_json, now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "UPDATE tier1_tuning_scopes
                SET config_revision = 3,
                    active_tunables_json = ?1,
                    active_digest_hex = ?2,
                    observation_started_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                    last_bundle_id = 'b-r6-sink',
                    updated_at_ms = ?3
              WHERE scope_kind = 'sink' AND scope_id = 'aliyun-r6'",
            params![empty_sink_json, empty_sink_digest, now_ms],
        )
        .expect("R6-H2 + R7-M6: D1 accepts audited empty downgrade rollback once v2 capability is disabled");

        // R6-M1 (Case A): Exact EMPTY LKG on dataset with live compaction_max_members=2048
        // and rotated policy default compaction_target.max_members=4096 MUST ABORT in D1!
        let pol_digest_4096 = "a".repeat(64);
        let env_digest_4096 = "b".repeat(64);
        let eff_4096_json = serde_json::json!({
            "effective_max_encoded_pack_bytes": 256_u64 * 1024 * 1024,
            "policy": {
                "packing": {
                    "ingest_flush": {
                        "target_ingest_bytes": 64_u64 * 1024 * 1024,
                        "max_members": 1_024
                    },
                    "compaction_target": {
                        "min_pack_bytes": 64_u64 * 1024 * 1024,
                        "target_pack_bytes": 128_u64 * 1024 * 1024,
                        "max_members": 4_096
                    }
                },
                "scheduling": { "topology_legs": [{ "leg_id": "leg-cf", "mode": "cf_proxy", "target_sink": "aliyun-r6", "max_concurrent_shards": 2 }] },
                "backup": { "async_mirrors": [] }
            },
            "approved_sink_principals": [],
            "resolved_tunable_bounds": {
                "ingest_target_bytes": { "min": 16_u64 * 1024 * 1024, "max": 128_u64 * 1024 * 1024 },
                "ingest_max_members": { "min": 64, "max": 2_048 },
                "compaction_min_pack_bytes": { "min": 16_u64 * 1024 * 1024, "max": 256_u64 * 1024 * 1024 },
                "compaction_target_pack_bytes": { "min": 16_u64 * 1024 * 1024, "max": 256_u64 * 1024 * 1024 },
                "compaction_max_members": { "min": 64, "max": 2_048 },
                "cf_proxy_max_concurrent_shards": { "min": 1, "max": 8 }
            }
        })
        .to_string();
        let (empty_ds_json, empty_ds_digest) = Tier1ScopeConfig::empty_for(Tier1ScopeKind::Dataset)
            .canonical_json_and_digest()
            .unwrap();
        let act_2048 = Tier1ScopeConfig::Dataset(DatasetTier1Tunables {
            compaction_max_members: Some(2_048),
            ..Default::default()
        });
        let (act_2048_json, act_2048_digest) = act_2048.canonical_json_and_digest().unwrap();
        let mut applied_2048 = empty_applied_tunables();
        applied_2048.compaction_max_members = Some(2_048);
        db.execute(
            "INSERT INTO policy_and_topology_revisions VALUES ('effective_dataset_policy', ?1, ?2)",
            params![pol_digest_4096, eff_4096_json],
        )
        .unwrap();
        db.execute(
            "INSERT INTO dataset_active_policies VALUES ('ds-r6-m1', 1, ?1, ?2)",
            params![pol_digest_4096, env_digest_4096],
        )
        .unwrap();
        db.execute(
            "INSERT INTO dataset_tunable_configs VALUES ('ds-r6-m1', 1, ?1, 1, ?2)",
            params![
                env_digest_4096,
                serde_json::to_string(&applied_2048).unwrap()
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-m1-old', 'b-m1-old', 'req-m1-old', 'apply', 'dataset', 'ds-r6-m1',
                       0, 1, ?1, ?2, 't', 'seed 2048 override', NULL, 2, ?3, ?4)",
            params![empty_ds_json, act_2048_json, now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_scopes (
                 scope_kind, scope_id, config_revision,
                 active_tunables_json, active_digest_hex,
                 lkg_revision, lkg_tunables_json, lkg_digest_hex,
                 baseline_tunables_json, baseline_digest_hex,
                 policy_activation_seq, policy_envelope_digest_hex,
                 lkg_policy_activation_seq, lkg_policy_envelope_digest_hex,
                 baseline_policy_activation_seq, baseline_policy_envelope_digest_hex,
                 synced_tunable_revision, observation_started_at_ms,
                 last_applied_at_ms, last_applied_by, last_bundle_id, updated_at_ms
             ) VALUES ('dataset', 'ds-r6-m1', 1, ?1, ?2, 0, ?3, ?4, ?3, ?4, 1, ?5, 1, ?5, 1, ?5, 1,
                       CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                       ?6, 't', 'b-m1-old', ?6)",
            params![
                act_2048_json,
                act_2048_digest,
                empty_ds_json,
                empty_ds_digest,
                env_digest_4096,
                now_ms
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r6m1-a', 'b-r6m1-a', 'req-r6m1-a', 'rollback', 'dataset', 'ds-r6-m1',
                       1, 2, ?1, ?2, 't', 'unsafe reset to 4096 default', NULL, 2, ?3, ?4)",
            params![act_2048_json, empty_ds_json, now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "UPDATE dataset_tunable_configs SET config_revision = 2, tunables_json = ?1 WHERE dataset_id = 'ds-r6-m1'",
            params![serde_json::to_string(&empty_applied_tunables()).unwrap()],
        )
        .unwrap();
        assert!(
            db.execute(
                "UPDATE tier1_tuning_scopes
                    SET config_revision = 2,
                        active_tunables_json = ?1,
                        active_digest_hex = ?2,
                        synced_tunable_revision = 2,
                        observation_started_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                        last_bundle_id = 'b-r6m1-a',
                        updated_at_ms = ?3
                  WHERE scope_kind = 'dataset' AND scope_id = 'ds-r6-m1'",
                params![empty_ds_json, empty_ds_digest, now_ms],
            )
            .is_err(),
            "R6-M1: exact empty LKG rollback MUST abort when clearing 2048 override to out-of-bounds 4096 default"
        );
        // Case B: exact empty LKG clearing a live shard override MUST ABORT!
        let mut shard_map = std::collections::BTreeMap::new();
        shard_map.insert("leg-cf".to_owned(), 2_u16);
        let act_shard = Tier1ScopeConfig::Dataset(DatasetTier1Tunables {
            cf_proxy_max_concurrent_shards: shard_map,
            ..Default::default()
        });
        let (act_shard_json, act_shard_digest) = act_shard.canonical_json_and_digest().unwrap();
        let mut applied_shard = empty_applied_tunables();
        applied_shard
            .cf_proxy_max_concurrent_shards
            .insert("leg-cf".to_owned(), 2);
        db.execute(
            "INSERT INTO dataset_active_policies VALUES ('ds-r6-m1-shard', 1, ?1, ?2)",
            params![pol_digest_4096, env_digest_4096],
        )
        .unwrap();
        db.execute(
            "INSERT INTO dataset_tunable_configs VALUES ('ds-r6-m1-shard', 1, ?1, 1, ?2)",
            params![
                env_digest_4096,
                serde_json::to_string(&applied_shard).unwrap()
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-m1s-old', 'b-m1s-old', 'req-m1s-old', 'apply', 'dataset', 'ds-r6-m1-shard',
                       0, 1, ?1, ?2, 't', 'seed shard override', NULL, 2, ?3, ?4)",
            params![empty_ds_json, act_shard_json, now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "UPDATE v2_archive_sink_inventory
                SET tags_json = '{\"cf_provider_kind\":\"aliyun_drive\",\"cf_account_max_concurrent_shards\":\"4\"}'
              WHERE sink_id = 'aliyun-r6'",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_scopes (
                 scope_kind, scope_id, config_revision,
                 active_tunables_json, active_digest_hex,
                 lkg_revision, lkg_tunables_json, lkg_digest_hex,
                 baseline_tunables_json, baseline_digest_hex,
                 policy_activation_seq, policy_envelope_digest_hex,
                 lkg_policy_activation_seq, lkg_policy_envelope_digest_hex,
                 baseline_policy_activation_seq, baseline_policy_envelope_digest_hex,
                 synced_tunable_revision, observation_started_at_ms,
                 last_applied_at_ms, last_applied_by, last_bundle_id, updated_at_ms
             ) VALUES ('dataset', 'ds-r6-m1-shard', 1, ?1, ?2, 0, ?3, ?4, ?3, ?4, 1, ?5, 1, ?5, 1, ?5, 1,
                       CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                       ?6, 't', 'b-m1s-old', ?6)",
            params![
                act_shard_json,
                act_shard_digest,
                empty_ds_json,
                empty_ds_digest,
                env_digest_4096,
                now_ms
            ],
        )
        .unwrap();
        db.execute(
            "UPDATE v2_archive_sink_inventory
                SET tags_json = '{\"cf_provider_kind\":\"aliyun_drive\"}'
              WHERE sink_id = 'aliyun-r6'",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r6m1-b', 'b-r6m1-b', 'req-r6m1-b', 'rollback', 'dataset', 'ds-r6-m1-shard',
                       1, 2, ?1, ?2, 't', 'clear live shard override via empty LKG', NULL, 2, ?3, ?4)",
            params![act_shard_json, empty_ds_json, now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "UPDATE dataset_tunable_configs SET config_revision = 2, tunables_json = ?1 WHERE dataset_id = 'ds-r6-m1-shard'",
            params![serde_json::to_string(&empty_applied_tunables()).unwrap()],
        )
        .unwrap();
        assert!(
            db.execute(
                "UPDATE tier1_tuning_scopes
                    SET config_revision = 2,
                        active_tunables_json = ?1,
                        active_digest_hex = ?2,
                        synced_tunable_revision = 2,
                        observation_started_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                        last_bundle_id = 'b-r6m1-b',
                        updated_at_ms = ?3
                  WHERE scope_kind = 'dataset' AND scope_id = 'ds-r6-m1-shard'",
                params![empty_ds_json, empty_ds_digest, now_ms],
            )
            .is_err(),
            "R6-M1: exact empty LKG rollback MUST abort when clearing live cf_proxy shard overrides"
        );
    }

    #[test]
    fn r7_executor_profile_rollback_and_promote_rejected_with_501() {
        let target = RollbackScopeTarget {
            scope_kind: Tier1ScopeKind::ExecutorProfile,
            scope_id: "hawk".to_owned(),
            expected_revision: 1,
        };
        let err = validate_rollback_or_promote_target(&target).unwrap_err();
        assert_eq!(err.0, "executor_profile_tuning_not_enrolled");
        assert_eq!(err.2, 501);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end R7-L2 + R7-M6 SQLite enroll/promote/downgrade-rollback and real P-256 v1 CryptoSealEncrypt grant verification"
    )]
    fn r7_data_plane_16m_sqlite_downgrade_and_v1_seal_grant() {
        use carrack_backup_contract::ai_tuning::{
            DataPlaneTier1Tunables, Tier1ScopeConfig, Tier1ScopeKind,
        };
        use carrack_cf_data_plane::attempt_grant::verify_attempt_grant;
        use p256::ecdsa::SigningKey;

        let db = migrated_db();
        let now_ms = sqlite_live_now_ms();
        let exp_ms = now_ms + 86_400_000;

        let dp_16m = Tier1ScopeConfig::DataPlane(DataPlaneTier1Tunables {
            crypto_ciphertext_part_bytes: Some(16 * 1024 * 1024),
        });
        let empty_dp = Tier1ScopeConfig::empty_for(Tier1ScopeKind::DataPlane);
        let (dp_16m_json, dp_16m_digest) = dp_16m.canonical_json_and_digest().unwrap();
        let (empty_dp_json, empty_dp_digest) = empty_dp.canonical_json_and_digest().unwrap();

        // Enable crypto_grant_v2_enabled = 1 in D1 (freeze_epoch 0 -> 1).
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-dp-cap1', 'b-dp-cap1', 'req-dp-cap1', 'set_worker_capabilities', 'system', 'capabilities',
                       0, 1, '{\"crypto_grant_v2_enabled\":false,\"byte_mover_grant_v2_enabled\":false}',
                       '{\"crypto_grant_v2_enabled\":true,\"byte_mover_grant_v2_enabled\":false}',
                       'op', 'enable crypto v2 grants', NULL, 1, ?1, ?2)",
            params![now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "UPDATE tier1_tuning_freeze_state
                SET freeze_epoch = 1, crypto_grant_v2_enabled = 1,
                    updated_by = 'op', audit_reason = 'enable crypto v2 grants', updated_at_ms = ?1
              WHERE singleton = 1 AND freeze_epoch = 0",
            params![now_ms],
        )
        .unwrap();

        // Enroll data_plane:global at valid 16 MiB (rev 1), backdate observation for promotion to rev 2.
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-dp-a1', 'b-dp-a1', 'req-dp-a1', 'apply', 'data_plane', 'global',
                       0, 1, ?1, ?2, 't', 'apply valid 16m crypto part', NULL, 1, ?3, ?4)",
            params![empty_dp_json, dp_16m_json, now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_scopes (
                 scope_kind, scope_id, config_revision,
                 active_tunables_json, active_digest_hex,
                 lkg_revision, lkg_tunables_json, lkg_digest_hex,
                 baseline_tunables_json, baseline_digest_hex,
                 observation_started_at_ms, last_applied_at_ms, last_applied_by,
                 last_bundle_id, updated_at_ms
             ) VALUES ('data_plane', 'global', 1, ?1, ?2, 0, ?3, ?4, ?3, ?4,
                       CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                       ?5, 't', 'b-dp-a1', ?5)",
            params![
                dp_16m_json,
                dp_16m_digest,
                empty_dp_json,
                empty_dp_digest,
                now_ms
            ],
        )
        .unwrap();
        let guard_sql: String = db
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type='trigger' AND name='tier1_tuning_scopes_guard_update'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        db.execute_batch("DROP TRIGGER tier1_tuning_scopes_guard_update;")
            .unwrap();
        db.execute(
            "UPDATE tier1_tuning_scopes SET observation_started_at_ms = ?1 WHERE scope_kind = 'data_plane' AND scope_id = 'global'",
            params![now_ms - 1_000_000],
        )
        .unwrap();
        db.execute_batch(&guard_sql).unwrap();

        // Promote 16 MiB to LKG (rev 2).
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-dp-p2', 'b-dp-p2', 'req-dp-p2', 'promote_lkg', 'data_plane', 'global',
                       1, 2, ?1, ?1, 't', 'promote 16m crypto part', NULL, 1, ?2, ?3)",
            params![dp_16m_json, now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "UPDATE tier1_tuning_scopes
                SET config_revision = 2, lkg_revision = 2, lkg_tunables_json = ?1, lkg_digest_hex = ?2,
                    last_bundle_id = 'b-dp-p2', updated_at_ms = ?3
              WHERE scope_kind = 'data_plane' AND scope_id = 'global'",
            params![dp_16m_json, dp_16m_digest, now_ms],
        )
        .expect("promote 16m data_plane LKG");

        // R7-M6: Empty rollback while crypto_grant_v2_enabled = 1 MUST abort in D1!
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-dp-bad', 'b-dp-bad', 'req-dp-bad', 'rollback', 'data_plane', 'global',
                       2, 3, ?1, ?2, 't', 'premature empty dp rollback', NULL, 1, ?3, ?4)",
            params![dp_16m_json, empty_dp_json, now_ms, exp_ms],
        )
        .unwrap();
        assert!(
            db.execute(
                "UPDATE tier1_tuning_scopes
                    SET config_revision = 3, active_tunables_json = ?1, active_digest_hex = ?2,
                        observation_started_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                        last_bundle_id = 'b-dp-bad', updated_at_ms = ?3
                  WHERE scope_kind = 'data_plane' AND scope_id = 'global'",
                params![empty_dp_json, empty_dp_digest, now_ms],
            )
            .is_err(),
            "R7-M6: D1 MUST reject empty data_plane rollback while crypto_grant_v2_enabled=1"
        );

        // Disable crypto_grant_v2_enabled in D1 (freeze_epoch 1 -> 2), then empty rollback succeeds!
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-dp-cap2', 'b-dp-cap2', 'req-dp-cap2', 'set_worker_capabilities', 'system', 'capabilities',
                       1, 2, '{\"crypto_grant_v2_enabled\":true,\"byte_mover_grant_v2_enabled\":false}',
                       '{\"crypto_grant_v2_enabled\":false,\"byte_mover_grant_v2_enabled\":false}',
                       'op', 'downgrade crypto to v1', NULL, 2, ?1, ?2)",
            params![now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "UPDATE tier1_tuning_freeze_state
                SET freeze_epoch = 2, crypto_grant_v2_enabled = 0,
                    updated_by = 'op', audit_reason = 'downgrade crypto to v1', updated_at_ms = ?1
              WHERE singleton = 1 AND freeze_epoch = 1",
            params![now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-dp-rb3', 'b-dp-rb3', 'req-dp-rb3', 'rollback', 'data_plane', 'global',
                       2, 3, ?1, ?2, 'op', 'downgrade data_plane to empty v1', NULL, 2, ?3, ?4)",
            params![dp_16m_json, empty_dp_json, now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "UPDATE tier1_tuning_scopes
                SET config_revision = 3, active_tunables_json = ?1, active_digest_hex = ?2,
                    observation_started_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                    last_bundle_id = 'b-dp-rb3', updated_at_ms = ?3
              WHERE scope_kind = 'data_plane' AND scope_id = 'global'",
            params![empty_dp_json, empty_dp_digest, now_ms],
        )
        .expect("R7-L2: data_plane downgrade rollback succeeds through full 0122 triggers");

        // R7-L2 + R8-L1: Load the downgraded data_plane scope AND capability flags via the exact
        // production ATOMIC_GRANT_SNAPSHOT_SQL query, then issue a real v1 CryptoSealEncrypt grant
        // through the production builder with matching plan_binding_digest_hex == expected_plaintext_sha256_hex
        // (even while env_crypto_v2 == true, D1 crypto_grant_v2_enabled == 0 forces v1!) and verify!
        let (
            snap_freeze_epoch,
            snap_d1_crypto_v2,
            snap_d1_mover_v2,
            snap_scope_rev,
            stored_json_opt,
            stored_digest_opt,
        ): (i64, i64, i64, i64, Option<String>, Option<String>) = db
            .query_row(
                ATOMIC_GRANT_SNAPSHOT_SQL,
                params!["data_plane", "global"],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .unwrap();
        let snap_freeze_epoch = u64::try_from(snap_freeze_epoch).unwrap();
        let snap_scope_rev = u64::try_from(snap_scope_rev).unwrap();
        assert_eq!(snap_freeze_epoch, 2);
        assert_eq!(snap_d1_crypto_v2, 0);
        assert_eq!(snap_scope_rev, 3);
        let decoded = decode_verified_scope_config(
            stored_json_opt.as_deref().expect("stored json"),
            Tier1ScopeKind::DataPlane,
            stored_digest_opt.as_deref().expect("stored digest"),
            "global",
        )
        .unwrap();
        let Tier1ScopeConfig::DataPlane(dp_after_rb) = decoded else {
            panic!("expected data_plane");
        };
        let dp_snapshot = AtomicTier1GrantSnapshot {
            freeze_epoch: snap_freeze_epoch,
            d1_crypto_grant_v2_enabled: snap_d1_crypto_v2 != 0,
            d1_byte_mover_grant_v2_enabled: snap_d1_mover_v2 != 0,
            scope_config_revision: snap_scope_rev,
            scope_config: Some(dp_after_rb),
        };

        let sk = SigningKey::from_slice(&[0x33_u8; 32]).expect("p256 key");
        let pk_hex = hex::encode(sk.verifying_key().to_sec1_point(true).as_bytes());
        let matching_plaintext_sha = "a".repeat(64);
        // R9-L2: Build ciphertext keys with production `v2_dataset_ciphertext_attempt_key`
        // and verify the returned grant satisfies Crypto Worker's exact attempt-key validator!
        let bad_cipher_key = carrack_backup_pack::v2_dataset_ciphertext_attempt_key(
            None,
            "ds-r8-l1",
            "att-r8-l1-bad",
            "pack-r8-l1",
        )
        .expect("canonical bad ciphertext attempt key");
        let valid_cipher_key = carrack_backup_pack::v2_dataset_ciphertext_attempt_key(
            None,
            "ds-r8-l1",
            "att-r8-l1",
            "pack-r8-l1",
        )
        .expect("canonical ciphertext attempt key");
        // Production path MUST reject mismatched plan_binding_digest_hex vs expected_plaintext_sha256_hex!
        assert_eq!(
            crate::cf_data_plane_ops_routes::build_signed_crypto_seal_grant_from_snapshot(
                &sk,
                "att-r8-l1-bad".to_owned(),
                "ds-r8-l1".to_owned(),
                1,
                "pack-r8-l1".to_owned(),
                "arch/r8-l1".to_owned(),
                "0123456789abcdef".to_owned(),
                1,
                "staging-bkt".to_owned(),
                "v2/datasets/ds/stage.pack".to_owned(),
                "\"etag-1\"".to_owned(),
                "cipher-bkt".to_owned(),
                bad_cipher_key,
                matching_plaintext_sha.clone(),
                "b".repeat(64),
                1024,
                "c".repeat(64),
                &dp_snapshot,
                true,
                None,
                Some(60_000),
                1_000,
                120_000,
            )
            .unwrap_err()
            .0,
            "plan_binding_digest_mismatch"
        );
        // Matching digests through the production builder after SQLite Tier-1 disable MUST emit an
        // untuned post-0122 grant carrying `require_grant_digest_in_receipt: Some(true)` (R10-H2)
        // and MUST accept legal consecutive-dot object names such as `pack..v2` (R10-M6)!
        let consecutive_dot_cipher_key = carrack_backup_pack::v2_dataset_ciphertext_attempt_key(
            None,
            "ds-r8-l1",
            "att-r8-l1",
            "pack..v2",
        )
        .expect("canonical consecutive-dot ciphertext attempt key");
        assert!(
            carrack_cf_data_plane::attempt_grant::valid_v2_attempt_key(
                &consecutive_dot_cipher_key,
                "att-r8-l1"
            ),
            "R10-M6: valid_v2_attempt_key must accept pack..v2"
        );
        let (signed, expires_at) =
            crate::cf_data_plane_ops_routes::build_signed_crypto_seal_grant_from_snapshot(
                &sk,
                "att-r8-l1".to_owned(),
                "ds-r8-l1".to_owned(),
                1,
                "pack..v2".to_owned(),
                "arch/r8-l1".to_owned(),
                "0123456789abcdef".to_owned(),
                1,
                "staging-bkt".to_owned(),
                "v2/datasets/ds/pack..v2.carrpk".to_owned(),
                "\"etag-1\"".to_owned(),
                "cipher-bkt".to_owned(),
                consecutive_dot_cipher_key,
                matching_plaintext_sha.clone(),
                matching_plaintext_sha.clone(),
                1024,
                "c".repeat(64),
                &dp_snapshot,
                true,
                None,
                Some(60_000),
                1_000,
                120_000,
            )
            .expect(
                "production builder emits untuned post-0122 CryptoSealEncrypt grant with pack..v2",
            );
        assert_eq!(expires_at, 61_000);
        assert!(!signed.payload.has_v2_frozen_tuning());
        assert!(signed.payload.requires_grant_digest_in_receipt());
        assert!(
            carrack_cf_data_plane::attempt_grant::should_emit_attempt_grant_digest_in_receipt(
                &signed
            )
        );
        assert!(verify_attempt_grant(&signed, &pk_hex, 2_000).is_ok());
        assert!(carrack_cf_data_plane::attempt_grant::valid_v2_attempt_key(
            &valid_cipher_key,
            "att-r8-l1"
        ));
        if let carrack_cf_data_plane::attempt_grant::AttemptGrantPayload::CryptoSealEncrypt {
            ref attempt_id,
            ref ciphertext_key,
            ..
        } = signed.payload
        {
            assert!(
                carrack_cf_data_plane::attempt_grant::valid_v2_attempt_key(
                    ciphertext_key,
                    attempt_id
                ),
                "R9-L2/R10-M6: production grant ciphertext_key must satisfy Crypto Worker attempt-key check: {ciphertext_key}"
            );
        } else {
            panic!("expected CryptoSealEncrypt payload");
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end R7-M5 SQLite verification covering both numeric default reset and live shard clearing under non-empty dataset LKGs"
    )]
    fn r7_non_empty_dataset_lkg_rollback_enforces_reset_and_shard_guards() {
        use carrack_backup_contract::ai_tuning::{DatasetTier1Tunables, Tier1ScopeConfig};

        let db = Connection::open_in_memory().expect("sqlite");
        db.execute_batch(
            "CREATE TABLE policy_and_topology_revisions (
                 record_kind TEXT NOT NULL,
                 content_digest_hex TEXT NOT NULL,
                 payload_json TEXT NOT NULL
             );
             CREATE TABLE dataset_active_policies (
                 dataset_id TEXT PRIMARY KEY,
                 active_activation_seq INTEGER NOT NULL,
                 active_policy_content_digest_hex TEXT NOT NULL,
                 active_allowed_envelope_digest_hex TEXT NOT NULL
             );
             CREATE TABLE dataset_tunable_configs (
                 dataset_id TEXT PRIMARY KEY,
                 activation_seq INTEGER NOT NULL,
                 allowed_envelope_digest_hex TEXT NOT NULL,
                 config_revision INTEGER NOT NULL,
                 tunables_json TEXT NOT NULL
             );
             CREATE TABLE v2_archive_sink_inventory (
                 sink_id TEXT PRIMARY KEY,
                 account_id TEXT NOT NULL DEFAULT 'acct-stub',
                 status TEXT NOT NULL,
                 transport_class TEXT NOT NULL,
                 tags_json TEXT NOT NULL
             );
             CREATE TABLE control_retention_policies (
                 record_kind TEXT PRIMARY KEY,
                 disposition TEXT NOT NULL,
                 retain_detail_ms INTEGER NOT NULL,
                 retain_summary_ms INTEGER,
                 requires_rollup INTEGER NOT NULL,
                 requires_no_references INTEGER NOT NULL,
                 cleanup_batch_size INTEGER NOT NULL,
                 enabled INTEGER NOT NULL,
                 policy_revision INTEGER NOT NULL,
                 updated_at_ms INTEGER NOT NULL
             );
             CREATE TABLE control_cleanup_cursors (
                 record_kind TEXT PRIMARY KEY
             );
             CREATE TABLE v2_write_attempts (
                 attempt_id TEXT PRIMARY KEY,
                 attempt_kind TEXT NOT NULL,
                 dataset_id TEXT NOT NULL DEFAULT '',
                 task_id TEXT,
                 artifact_id TEXT,
                 artifact_copy_id TEXT,
                 generation_seq INTEGER NOT NULL DEFAULT 1,
                 winner_scope_id TEXT NOT NULL DEFAULT '',
                 logical_object_id TEXT NOT NULL DEFAULT '',
                 repair_seq INTEGER NOT NULL DEFAULT 0,
                 plan_binding_digest_hex TEXT NOT NULL DEFAULT '',
                 bucket TEXT NOT NULL DEFAULT '',
                 physical_key TEXT NOT NULL DEFAULT '',
                 incarnation_id TEXT NOT NULL DEFAULT '',
                 state TEXT NOT NULL,
                 created_at_ms INTEGER NOT NULL DEFAULT 1,
                 upload_deadline_ms INTEGER NOT NULL,
                 publication_deadline_ms INTEGER NOT NULL,
                 late_write_window_ends_at_ms INTEGER NOT NULL,
                 uploaded_at_ms INTEGER,
                 published_at_ms INTEGER,
                 dead_at_ms INTEGER,
                 dead_reason TEXT
             );
             CREATE TABLE v2_publication_winners (
                 dataset_id TEXT NOT NULL DEFAULT '',
                 generation_seq INTEGER NOT NULL DEFAULT 0,
                 winner_scope_id TEXT NOT NULL DEFAULT '',
                 logical_object_id TEXT NOT NULL DEFAULT '',
                 repair_seq INTEGER NOT NULL DEFAULT 0,
                 winning_attempt_id TEXT PRIMARY KEY
             );
             CREATE TABLE dataset_policy_activations (
                 dataset_id TEXT NOT NULL,
                 activation_seq INTEGER NOT NULL,
                 predecessor_seq INTEGER NOT NULL,
                 policy_content_digest_hex TEXT NOT NULL,
                 approval_ref TEXT,
                 PRIMARY KEY (dataset_id, activation_seq)
             );
             CREATE TABLE crypto_keyring_cutover_state (
                 singleton INTEGER PRIMARY KEY,
                 mode TEXT NOT NULL,
                 cutover_epoch INTEGER NOT NULL,
                 attestation_issuer_pubkey_hex TEXT,
                 updated_at_ms INTEGER NOT NULL
             );
             CREATE TABLE crypto_attested_archive_keys (
                 archive_id TEXT NOT NULL,
                 key_id TEXT NOT NULL,
                 issuer_pubkey_hex TEXT NOT NULL,
                 status TEXT NOT NULL
             );
             CREATE TABLE archive_encryption_keys (
                 archive_id TEXT NOT NULL,
                 key_id TEXT NOT NULL,
                 status TEXT NOT NULL
             );
             CREATE TABLE control_alerts (
                 alert_kind TEXT NOT NULL,
                 state TEXT NOT NULL,
                 dedupe_key TEXT NOT NULL,
                 detail_json TEXT NOT NULL
             );",
        )
        .unwrap();
        db.execute_batch(include_str!(
            "../migrations/0122_v2_ai_safe_tier1_tunables.sql"
        ))
        .expect("apply 0122");

        let now_ms: i64 = db
            .query_row(
                "SELECT CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let exp_ms = now_ms + 86_400_000;
        let pol_digest = "d".repeat(64);
        let env_digest = "e".repeat(64);
        let eff_json = serde_json::json!({
            "effective_max_encoded_pack_bytes": 256_u64 * 1024 * 1024,
            "policy": {
                "packing": {
                    "ingest_flush": { "target_ingest_bytes": 64_u64 * 1024 * 1024, "max_members": 1_024 },
                    "compaction_target": {
                        "min_pack_bytes": 64_u64 * 1024 * 1024,
                        "target_pack_bytes": 128_u64 * 1024 * 1024,
                        "max_members": 4_096
                    }
                },
                "scheduling": { "topology_legs": [{ "leg_id": "leg-cf", "mode": "cf_proxy", "target_sink": "sink-a", "max_concurrent_shards": 2 }] },
                "backup": { "async_mirrors": ["sink-a"] }
            },
            "approved_sink_principals": [{ "sink_id": "sink-a" }],
            "resolved_tunable_bounds": {
                "ingest_target_bytes": { "min": 16_u64 * 1024 * 1024, "max": 128_u64 * 1024 * 1024 },
                "ingest_max_members": { "min": 64, "max": 2_048 },
                "compaction_min_pack_bytes": { "min": 16_u64 * 1024 * 1024, "max": 256_u64 * 1024 * 1024 },
                "compaction_target_pack_bytes": { "min": 16_u64 * 1024 * 1024, "max": 256_u64 * 1024 * 1024 },
                "compaction_max_members": { "min": 64, "max": 2_048 },
                "cf_proxy_max_concurrent_shards": { "min": 1, "max": 8 }
            }
        })
        .to_string();
        db.execute(
            "INSERT INTO policy_and_topology_revisions VALUES ('effective_dataset_policy', ?1, ?2)",
            params![pol_digest, eff_json],
        )
        .unwrap();

        // Non-empty LKG containing ONLY `read_preference: ["sink-a"]` (omits numeric + shard fields!).
        let lkg_rp_only = Tier1ScopeConfig::Dataset(DatasetTier1Tunables {
            read_preference: Some(vec!["sink-a".to_owned()]),
            ..Default::default()
        });
        let (lkg_rp_json, lkg_rp_digest) = lkg_rp_only.canonical_json_and_digest().unwrap();
        let mut applied_rp = empty_applied_tunables();
        applied_rp.read_preference = Some(vec!["sink-a".to_owned()]);

        // Case 1: Active has compaction_max_members=2048 + read_preference=["sink-a"]; rolling back to
        // non-empty read_preference-only LKG resets compaction_max_members to out-of-bounds 4096 -> MUST ABORT!
        let act_num = Tier1ScopeConfig::Dataset(DatasetTier1Tunables {
            compaction_max_members: Some(2_048),
            read_preference: Some(vec!["sink-a".to_owned()]),
            ..Default::default()
        });
        let (act_num_json, act_num_digest) = act_num.canonical_json_and_digest().unwrap();
        let mut applied_num = applied_rp.clone();
        applied_num.compaction_max_members = Some(2_048);
        db.execute(
            "INSERT INTO dataset_active_policies VALUES ('ds-r7m5-num', 1, ?1, ?2)",
            params![pol_digest, env_digest],
        )
        .unwrap();
        db.execute(
            "INSERT INTO dataset_tunable_configs VALUES ('ds-r7m5-num', 1, ?1, 1, ?2)",
            params![env_digest, serde_json::to_string(&applied_num).unwrap()],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r7m5-1', 'b-r7m5-1', 'req-r7m5-1', 'apply', 'dataset', 'ds-r7m5-num',
                       0, 1, ?1, ?2, 't', 'seed non-empty rp LKG + 2048 active', NULL, 0, ?3, ?4)",
            params![lkg_rp_json, act_num_json, now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_scopes (
                 scope_kind, scope_id, config_revision,
                 active_tunables_json, active_digest_hex,
                 lkg_revision, lkg_tunables_json, lkg_digest_hex,
                 baseline_tunables_json, baseline_digest_hex,
                 policy_activation_seq, policy_envelope_digest_hex,
                 lkg_policy_activation_seq, lkg_policy_envelope_digest_hex,
                 baseline_policy_activation_seq, baseline_policy_envelope_digest_hex,
                 synced_tunable_revision, observation_started_at_ms,
                 last_applied_at_ms, last_applied_by, last_bundle_id, updated_at_ms
             ) VALUES ('dataset', 'ds-r7m5-num', 1, ?1, ?2, 0, ?3, ?4, ?3, ?4, 1, ?5, 1, ?5, 1, ?5, 1,
                       CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                       ?6, 't', 'b-r7m5-1', ?6)",
            params![
                act_num_json,
                act_num_digest,
                lkg_rp_json,
                lkg_rp_digest,
                env_digest,
                now_ms
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r7m5-rb1', 'b-r7m5-rb1', 'req-r7m5-rb1', 'rollback', 'dataset', 'ds-r7m5-num',
                       1, 2, ?1, ?2, 't', 'rollback to rp-only LKG clearing 2048', NULL, 0, ?3, ?4)",
            params![act_num_json, lkg_rp_json, now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "UPDATE dataset_tunable_configs SET config_revision = 2, tunables_json = ?1 WHERE dataset_id = 'ds-r7m5-num'",
            params![serde_json::to_string(&applied_rp).unwrap()],
        )
        .unwrap();
        assert!(
            db.execute(
                "UPDATE tier1_tuning_scopes
                    SET config_revision = 2, active_tunables_json = ?1, active_digest_hex = ?2,
                        synced_tunable_revision = 2,
                        observation_started_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                        last_bundle_id = 'b-r7m5-rb1', updated_at_ms = ?3
                  WHERE scope_kind = 'dataset' AND scope_id = 'ds-r7m5-num'",
                params![lkg_rp_json, lkg_rp_digest, now_ms],
            )
            .is_err(),
            "R7-M5: non-empty read_preference-only LKG rollback MUST abort when resetting compaction_max_members to 4096 default"
        );

        // Case 2: Active has cf_proxy_max_concurrent_shards={"leg-cf": 2} + read_preference=["sink-a"];
        // rolling back to non-empty read_preference-only LKG clears the live shard override -> MUST ABORT!
        let mut shards = std::collections::BTreeMap::new();
        shards.insert("leg-cf".to_owned(), 2_u16);
        let act_sh = Tier1ScopeConfig::Dataset(DatasetTier1Tunables {
            cf_proxy_max_concurrent_shards: shards,
            read_preference: Some(vec!["sink-a".to_owned()]),
            ..Default::default()
        });
        let (act_sh_json, act_sh_digest) = act_sh.canonical_json_and_digest().unwrap();
        let mut applied_sh = applied_rp.clone();
        applied_sh
            .cf_proxy_max_concurrent_shards
            .insert("leg-cf".to_owned(), 2);
        db.execute(
            "INSERT INTO dataset_active_policies VALUES ('ds-r7m5-sh', 1, ?1, ?2)",
            params![pol_digest, env_digest],
        )
        .unwrap();
        db.execute(
            "INSERT INTO dataset_tunable_configs VALUES ('ds-r7m5-sh', 1, ?1, 1, ?2)",
            params![env_digest, serde_json::to_string(&applied_sh).unwrap()],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r7m5-2', 'b-r7m5-2', 'req-r7m5-2', 'apply', 'dataset', 'ds-r7m5-sh',
                       0, 1, ?1, ?2, 't', 'seed non-empty rp LKG + shard active', NULL, 0, ?3, ?4)",
            params![lkg_rp_json, act_sh_json, now_ms, exp_ms],
        )
        .unwrap();
        // R14-H7: Unsealed apply mutating `leg-cf` MUST ABORT until `sink-a` declares sealed cap!
        assert!(
            db.execute(
                "INSERT INTO tier1_tuning_scopes (
                     scope_kind, scope_id, config_revision,
                     active_tunables_json, active_digest_hex,
                     lkg_revision, lkg_tunables_json, lkg_digest_hex,
                     baseline_tunables_json, baseline_digest_hex,
                     policy_activation_seq, policy_envelope_digest_hex,
                     lkg_policy_activation_seq, lkg_policy_envelope_digest_hex,
                     baseline_policy_activation_seq, baseline_policy_envelope_digest_hex,
                     synced_tunable_revision, observation_started_at_ms,
                     last_applied_at_ms, last_applied_by, last_bundle_id, updated_at_ms
                 ) VALUES ('dataset', 'ds-r7m5-sh', 1, ?1, ?2, 0, ?3, ?4, ?3, ?4, 1, ?5, 1, ?5, 1, ?5, 1,
                           CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                           ?6, 't', 'b-r7m5-2', ?6)",
                params![
                    act_sh_json,
                    act_sh_digest,
                    lkg_rp_json,
                    lkg_rp_digest,
                    env_digest,
                    now_ms
                ],
            )
            .is_err(),
            "R14-H7: apply mutating cf_proxy_max_concurrent_shards without sealed cap must abort"
        );
        db.execute(
            "INSERT INTO v2_archive_sink_inventory (sink_id, account_id, status, transport_class, tags_json)
             VALUES ('sink-a', 'acct-r7', 'active', 'cloud_api', '{\"cf_account_max_concurrent_shards\":\"4\"}')",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_scopes (
                 scope_kind, scope_id, config_revision,
                 active_tunables_json, active_digest_hex,
                 lkg_revision, lkg_tunables_json, lkg_digest_hex,
                 baseline_tunables_json, baseline_digest_hex,
                 policy_activation_seq, policy_envelope_digest_hex,
                 lkg_policy_activation_seq, lkg_policy_envelope_digest_hex,
                 baseline_policy_activation_seq, baseline_policy_envelope_digest_hex,
                 synced_tunable_revision, observation_started_at_ms,
                 last_applied_at_ms, last_applied_by, last_bundle_id, updated_at_ms
             ) VALUES ('dataset', 'ds-r7m5-sh', 1, ?1, ?2, 0, ?3, ?4, ?3, ?4, 1, ?5, 1, ?5, 1, ?5, 1,
                       CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                       ?6, 't', 'b-r7m5-2', ?6)",
            params![
                act_sh_json,
                act_sh_digest,
                lkg_rp_json,
                lkg_rp_digest,
                env_digest,
                now_ms
            ],
        )
        .unwrap();
        // Remove sealed cap from `sink-a` before rollback -> rollback clearing shard MUST ABORT!
        db.execute(
            "UPDATE v2_archive_sink_inventory SET tags_json = '{}' WHERE sink_id = 'sink-a'",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r7m5-rb2', 'b-r7m5-rb2', 'req-r7m5-rb2', 'rollback', 'dataset', 'ds-r7m5-sh',
                       1, 2, ?1, ?2, 't', 'rollback to rp-only LKG clearing shard', NULL, 0, ?3, ?4)",
            params![act_sh_json, lkg_rp_json, now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "UPDATE dataset_tunable_configs SET config_revision = 2, tunables_json = ?1 WHERE dataset_id = 'ds-r7m5-sh'",
            params![serde_json::to_string(&applied_rp).unwrap()],
        )
        .unwrap();
        assert!(
            db.execute(
                "UPDATE tier1_tuning_scopes
                    SET config_revision = 2, active_tunables_json = ?1, active_digest_hex = ?2,
                        synced_tunable_revision = 2,
                        observation_started_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                        last_bundle_id = 'b-r7m5-rb2', updated_at_ms = ?3
                  WHERE scope_kind = 'dataset' AND scope_id = 'ds-r7m5-sh'",
                params![lkg_rp_json, lkg_rp_digest, now_ms],
            )
            .is_err(),
            "R7-M5: non-empty read_preference-only LKG rollback MUST abort when clearing live shard override"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive R8 SQLite regression covering cutover fencing, unified write-once v2_attempt_grants with INSERT OR REPLACE under both recursive_triggers modes, live-clock insertion guard, atomic snapshot conditional insert, omitted capability JSON keys, first-enrollment v2 requirement, and independent emergency downgrade under env skew"
    )]
    fn r8_attempt_grants_ledger_cutover_fence_no_replace_and_capability_guards() {
        let db = migrated_db();
        let now_ms = sqlite_live_now_ms();
        let up_dl = now_ms + 300_000;
        let pub_dl = now_ms + 600_000;
        let late_end = now_ms + 900_000;
        let plan_hex = "a".repeat(64);
        let grant_digest_1 = "1".repeat(64);
        let grant_digest_2 = "2".repeat(64);

        // R8-M4: Omitting either capability boolean in `set_worker_capabilities` audit MUST ABORT!
        for bad_json in [
            r#"{"crypto_grant_v2_enabled":true}"#,
            r#"{"byte_mover_grant_v2_enabled":false}"#,
            "{}",
            r#"{"crypto_grant_v2_enabled":"true","byte_mover_grant_v2_enabled":false}"#,
        ] {
            assert!(
                db.execute(
                    "INSERT INTO tier1_tuning_audit_events (
                         event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                         prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                         actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
                     ) VALUES ('evt-r8m4-bad', 'b-bad', 'req-bad', 'set_worker_capabilities', 'system', 'capabilities',
                               0, 1, '{}', ?1, 'op', 'malformed capability payload', NULL, 1, ?2, ?3)",
                    params![bad_json, now_ms, now_ms + 86_400_000],
                )
                .is_err(),
                "R8-M4: missing or non-boolean capability field must abort: {bad_json}"
            );
        }

        // R8-M5: First INSERT of empty `{}` data_plane scope while D1 crypto_grant_v2_enabled == 0 MUST ABORT!
        let (empty_dp_json, empty_dp_digest) =
            Tier1ScopeConfig::empty_for(Tier1ScopeKind::DataPlane)
                .canonical_json_and_digest()
                .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r8m5', 'b-r8m5', 'req-r8m5', 'apply', 'data_plane', 'global',
                       0, 1, ?1, ?1, 't', 'attempt empty first enrollment with v2 off', NULL, 0, ?2, ?3)",
            params![empty_dp_json, now_ms, now_ms + 86_400_000],
        )
        .unwrap();
        assert!(
            db.execute(
                "INSERT INTO tier1_tuning_scopes (
                     scope_kind, scope_id, config_revision,
                     active_tunables_json, active_digest_hex,
                     lkg_revision, lkg_tunables_json, lkg_digest_hex,
                     baseline_tunables_json, baseline_digest_hex,
                     observation_started_at_ms, last_applied_at_ms, last_applied_by, last_bundle_id, updated_at_ms
                 ) VALUES ('data_plane', 'global', 1, ?1, ?2, 0, ?1, ?2, ?1, ?2,
                           CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                           ?3, 't', 'b-r8m5', ?3)",
                params![empty_dp_json, empty_dp_digest, now_ms],
            )
            .is_err(),
            "R8-M5: first enrollment of empty data_plane scope with v2 disabled MUST abort"
        );

        // R8-M6: Independent emergency downgrade of Byte Mover under Crypto env skew succeeds,
        // while enabling a disabled Worker without env still fails closed!
        let skewed = WorkerV2Capabilities {
            crypto: CapabilityFlagPair {
                env: false,
                d1: true,
            },
            byte_mover: CapabilityFlagPair {
                env: true,
                d1: true,
            },
        };
        assert!(
            validate_worker_capability_transition(skewed, true, false).is_ok(),
            "R8-M6: disabling Byte Mover while preserving Crypto D1=true under Crypto env skew must succeed"
        );
        let disabled_crypto = WorkerV2Capabilities {
            crypto: CapabilityFlagPair {
                env: false,
                d1: false,
            },
            byte_mover: CapabilityFlagPair {
                env: true,
                d1: true,
            },
        };
        assert_eq!(
            validate_worker_capability_transition(disabled_crypto, true, true)
                .unwrap_err()
                .0,
            "worker_v2_env_disabled"
        );

        // R8-H2: Pre-migration / stale-issuer attempt (`grant_ledger_epoch` defaults to 0)
        // MUST fail grant insertion, MUST fail grant_ledger_epoch UPDATE, AND MUST fail publication!
        db.execute(
            "INSERT INTO v2_write_attempts (
                 attempt_id, attempt_kind, dataset_id, generation_seq, winner_scope_id,
                 logical_object_id, repair_seq, plan_binding_digest_hex, bucket, physical_key,
                 incarnation_id, state, created_at_ms, upload_deadline_ms,
                 publication_deadline_ms, late_write_window_ends_at_ms
             ) VALUES ('att-pre-mig', 'sink_copy_verify', 'ds-1', 1, 'aliyun-1',
                       'pack-pre', 0, ?1, 'aliyun-1', 'carrack-v2-pre.enc',
                       'inc-pre', 'live_uploading', ?2, ?3, ?4, ?5)",
            params![plan_hex, now_ms, up_dl, pub_dl, late_end],
        )
        .unwrap();
        assert!(
            db.execute(
                "INSERT INTO v2_attempt_grants (
                     attempt_id, grant_operation, grant_schema_version, attempt_grant_digest_hex,
                     credential_grant_id, credential_grant_revision, issued_at_ms, grant_expires_at_ms, expires_at_ms
                 ) VALUES ('att-pre-mig', 'sink_copy_verify', 2, ?1, 'cred-1', 1, ?2, ?3, ?4)",
                params![
                    grant_digest_1,
                    now_ms,
                    now_ms + 60_000,
                    late_end + 86_400_000
                ],
            )
            .is_err(),
            "R8-H2: pre-migration attempt (grant_ledger_epoch=0) MUST NOT receive a post-0122 grant"
        );
        assert!(
            db.execute(
                "UPDATE v2_write_attempts SET grant_ledger_epoch = 1 WHERE attempt_id = 'att-pre-mig'",
                [],
            )
            .is_err(),
            "R8-H2: grant_ledger_epoch MUST be immutable on UPDATE"
        );

        // Post-cutover sink attempt (`grant_ledger_epoch = 1`):
        db.execute(
            "INSERT INTO v2_write_attempts (
                 attempt_id, attempt_kind, dataset_id, generation_seq, winner_scope_id,
                 logical_object_id, repair_seq, plan_binding_digest_hex, bucket, physical_key,
                 incarnation_id, state, created_at_ms, upload_deadline_ms,
                 publication_deadline_ms, late_write_window_ends_at_ms, grant_ledger_epoch
             ) VALUES ('att-r8h5', 'sink_copy_verify', 'ds-1', 1, 'aliyun-1',
                       'pack-1', 0, ?1, 'aliyun-1', 'carrack-v2-r8h5.enc',
                       'inc-1', 'live_uploading', ?2, ?3, ?4, ?5, 1)",
            params![plan_hex, now_ms, up_dl, pub_dl, late_end],
        )
        .unwrap();

        // R8-M2: Already-expired grant (`grant_expires_at_ms <= live now`) MUST abort without consuming attempt!
        assert!(
            db.execute(
                "INSERT INTO v2_attempt_grants (
                     attempt_id, grant_operation, grant_schema_version, attempt_grant_digest_hex,
                     credential_grant_id, credential_grant_revision, issued_at_ms, grant_expires_at_ms, expires_at_ms
                 ) VALUES ('att-r8h5', 'sink_copy_verify', 2, ?1, 'cred-1', 1, ?2, ?3, ?4)",
                params![
                    grant_digest_1,
                    now_ms - 5_000,
                    now_ms - 1_000,
                    late_end + 86_400_000
                ],
            )
            .is_err(),
            "R8-M2: expired grant MUST abort at D1 insertion without consuming attempt_id"
        );

        // Grant expiry past publication_deadline_ms MUST abort.
        assert!(
            db.execute(
                "INSERT INTO v2_attempt_grants (
                     attempt_id, grant_operation, grant_schema_version, attempt_grant_digest_hex,
                     credential_grant_id, credential_grant_revision, issued_at_ms, grant_expires_at_ms, expires_at_ms
                 ) VALUES ('att-r8h5', 'sink_copy_verify', 2, ?1, 'cred-1', 1, ?2, ?3, ?4)",
                params![grant_digest_1, now_ms, pub_dl + 1, late_end + 86_400_000],
            )
            .is_err()
        );

        // Valid write-once grant issuance succeeds.
        db.execute(
            "INSERT INTO v2_attempt_grants (
                 attempt_id, grant_operation, grant_schema_version, attempt_grant_digest_hex,
                 credential_grant_id, credential_grant_revision, issued_at_ms, grant_expires_at_ms, expires_at_ms
             ) VALUES ('att-r8h5', 'sink_copy_verify', 2, ?1, 'cred-1', 1, ?2, ?3, ?4)",
            params![
                grant_digest_1,
                now_ms,
                now_ms + 60_000,
                late_end + 86_400_000
            ],
        )
        .expect("first sink copy attempt grant recorded");

        // R8-H5: Both regular INSERT AND `INSERT OR REPLACE` MUST abort with `attempt_grant_already_issued`
        // under BOTH `PRAGMA recursive_triggers = OFF` AND `PRAGMA recursive_triggers = ON`!
        for recursive in ["OFF", "ON"] {
            db.execute_batch(&format!("PRAGMA recursive_triggers = {recursive};"))
                .unwrap();
            let err = db
                .execute(
                    "INSERT OR REPLACE INTO v2_attempt_grants (
                         attempt_id, grant_operation, grant_schema_version, attempt_grant_digest_hex,
                         credential_grant_id, credential_grant_revision, issued_at_ms, grant_expires_at_ms, expires_at_ms
                     ) VALUES ('att-r8h5', 'sink_copy_verify', 2, ?1, 'cred-evil', 2, ?2, ?3, ?4)",
                    params![
                        grant_digest_2,
                        now_ms + 1_000,
                        now_ms + 120_000,
                        late_end + 86_400_000
                    ],
                )
                .expect_err("R8-H5: INSERT OR REPLACE must abort on existing attempt_id");
            assert!(
                err.to_string().contains("attempt_grant_already_issued"),
                "recursive_triggers={recursive}: unexpected error {err}"
            );
            // Original row MUST remain untouched!
            let (stored_digest, stored_cred): (String, String) = db
                .query_row(
                    "SELECT attempt_grant_digest_hex, credential_grant_id FROM v2_attempt_grants WHERE attempt_id = 'att-r8h5'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert_eq!(stored_digest, grant_digest_1);
            assert_eq!(stored_cred, "cred-1");
        }

        // Extending grant_expires_at_ms via UPDATE MUST abort (immutable).
        assert!(
            db.execute(
                "UPDATE v2_attempt_grants SET grant_expires_at_ms = ?1 WHERE attempt_id = 'att-r8h5'",
                params![pub_dl],
            )
            .is_err()
        );

        // Deleting while attempt is still publishable MUST abort.
        assert!(
            db.execute(
                "DELETE FROM v2_attempt_grants WHERE attempt_id = 'att-r8h5'",
                [],
            )
            .is_err()
        );

        // R9-M2: `INSERT OR REPLACE` on `v2_write_attempts` MUST NOT recreate an unpublished
        // epoch-0 attempt (`att-pre-mig`) as epoch 1 via EITHER `attempt_id` OR
        // `(bucket, physical_key)` under BOTH `PRAGMA recursive_triggers = OFF` and `ON`!
        for pragma_sql in [
            "PRAGMA recursive_triggers = OFF;",
            "PRAGMA recursive_triggers = ON;",
        ] {
            db.execute_batch(pragma_sql).unwrap();
            assert!(
                db.execute(
                    "INSERT OR REPLACE INTO v2_write_attempts (
                         attempt_id, attempt_kind, dataset_id, generation_seq, winner_scope_id,
                         logical_object_id, repair_seq, plan_binding_digest_hex, bucket, physical_key,
                         incarnation_id, state, created_at_ms, upload_deadline_ms,
                         publication_deadline_ms, late_write_window_ends_at_ms, grant_ledger_epoch
                     ) VALUES ('att-pre-mig', 'sink_copy_verify', 'ds-1', 1, 'aliyun-1',
                               'pack-pre', 0, ?1, 'aliyun-1', 'carrack-v2-pre-recreate.enc',
                               'inc-recreate', 'live_uploading', ?2, ?3, ?4, ?5, 1)",
                    params![plan_hex, now_ms, up_dl, pub_dl, late_end],
                )
                .is_err(),
                "R9-M2: INSERT OR REPLACE by attempt_id MUST abort under {pragma_sql}"
            );
            assert!(
                db.execute(
                    "INSERT OR REPLACE INTO v2_write_attempts (
                         attempt_id, attempt_kind, dataset_id, generation_seq, winner_scope_id,
                         logical_object_id, repair_seq, plan_binding_digest_hex, bucket, physical_key,
                         incarnation_id, state, created_at_ms, upload_deadline_ms,
                         publication_deadline_ms, late_write_window_ends_at_ms, grant_ledger_epoch
                     ) VALUES ('att-pre-mig-alias', 'sink_copy_verify', 'ds-1', 1, 'aliyun-1',
                               'pack-pre', 0, ?1, 'aliyun-1', 'carrack-v2-pre.enc',
                               'inc-alias', 'live_uploading', ?2, ?3, ?4, ?5, 1)",
                    params![plan_hex, now_ms, up_dl, pub_dl, late_end],
                )
                .is_err(),
                "R9-M2: INSERT OR REPLACE by unique (bucket, physical_key) MUST abort under {pragma_sql}"
            );
        }
        let still_epoch: i64 = db
            .query_row(
                "SELECT grant_ledger_epoch FROM v2_write_attempts WHERE attempt_id = 'att-pre-mig'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(still_epoch, 0);

        // R8-H3 + R9-M4 + R9-H1:
        // 1. `crypto_seal_encrypt` grant MUST fail with `crypto_attempt_not_eligible` if
        //    `mark_attempt_uploaded` raced (`state = 'live_uploaded'`).
        // 2. Grant issuance succeeds while `live_uploading` (conditioned on both tuning
        //    snapshot AND keyring cutover state).
        // 3. Even AFTER `v2_attempt_grants` is recorded, a base pre-0122 Control publisher
        //    (omitting `verified_attempt_grant_digest_hex` & `verified_receipt_completed_at_ms`),
        //    a mismatched digest, OR an expired completion time (`>= grant_expires_at_ms`)
        //    MUST ABORT in D1!
        // 4. Matching verified grant digest & unexpired completion time succeeds;
        //    `client_staging_upload` still publishes checksum-only with NULL grant columns!
        db.execute(
            "INSERT INTO v2_write_attempts (
                 attempt_id, attempt_kind, dataset_id, generation_seq, winner_scope_id,
                 logical_object_id, repair_seq, plan_binding_digest_hex, bucket, physical_key,
                 incarnation_id, state, created_at_ms, upload_deadline_ms,
                 publication_deadline_ms, late_write_window_ends_at_ms, grant_ledger_epoch
             ) VALUES ('att-crypto-uploaded-race', 'crypto_seal_encrypt', 'ds-1', 1, 'r2-cipher',
                       'pack-c-race', 0, ?1, 'bkt-cipher', 'v2/datasets/ds-1/attempts/att-crypto-uploaded-race/c.enc',
                       'inc-crace', 'live_uploading', ?2, ?3, ?4, ?5, 1)",
            params![plan_hex, now_ms, up_dl, pub_dl, late_end],
        )
        .unwrap();
        db.execute(
            "UPDATE v2_write_attempts SET state = 'live_uploaded', uploaded_at_ms = ?1 WHERE attempt_id = 'att-crypto-uploaded-race'",
            params![now_ms],
        )
        .unwrap();
        let race_err = db
            .execute(
                "INSERT INTO v2_attempt_grants (
                     attempt_id, grant_operation, grant_schema_version, attempt_grant_digest_hex,
                     credential_grant_id, issued_at_ms, grant_expires_at_ms, expires_at_ms
                 ) VALUES ('att-crypto-uploaded-race', 'crypto_seal_encrypt', 1, ?1, NULL, ?2, ?3, ?4)",
                params![grant_digest_2, now_ms, now_ms + 60_000, late_end + 86_400_000],
            )
            .unwrap_err()
            .to_string();
        assert!(
            race_err.contains("crypto_attempt_not_eligible"),
            "R9-M4: crypto grant on live_uploaded attempt must raise crypto_attempt_not_eligible, got: {race_err}"
        );
        assert!(
            db.execute(
                "INSERT INTO v2_publication_winners (
                     dataset_id, generation_seq, winner_scope_id, logical_object_id, repair_seq,
                     winning_attempt_id, bucket, physical_key, incarnation_id,
                     cipher_sha256_hex, encoded_bytes, published_at_ms
                 ) VALUES ('ds-1', 1, 'r2-cipher', 'pack-c-race', 0, 'att-crypto-uploaded-race',
                           'bkt-cipher', 'v2/datasets/ds-1/attempts/att-crypto-uploaded-race/c.enc', 'inc-crace', ?1, 4096, ?2)",
                params![plan_hex, now_ms],
            )
            .is_err(),
            "R8-H3: publishing crypto_seal_encrypt without recorded v2_attempt_grants row MUST abort"
        );

        db.execute(
            "INSERT INTO v2_write_attempts (
                 attempt_id, attempt_kind, dataset_id, generation_seq, winner_scope_id,
                 logical_object_id, repair_seq, plan_binding_digest_hex, bucket, physical_key,
                 incarnation_id, state, created_at_ms, upload_deadline_ms,
                 publication_deadline_ms, late_write_window_ends_at_ms, grant_ledger_epoch
             ) VALUES ('att-crypto-1', 'crypto_seal_encrypt', 'ds-1', 1, 'r2-cipher',
                       'pack-c1', 0, ?1, 'bkt-cipher', 'v2/datasets/ds-1/attempts/att-crypto-1/c1.enc',
                       'inc-c1', 'live_uploading', ?2, ?3, ?4, ?5, 1)",
            params![plan_hex, now_ms, up_dl, pub_dl, late_end],
        )
        .unwrap();
        // R8-H6: Conditioned insert with stale freeze_epoch inserts 0 rows without consuming attempt!
        let stale_changes = db
            .execute(
                "INSERT INTO v2_attempt_grants (
                     attempt_id, grant_operation, grant_schema_version, attempt_grant_digest_hex,
                     credential_grant_id, issued_at_ms, grant_expires_at_ms, expires_at_ms
                 )
                 SELECT 'att-crypto-1', 'crypto_seal_encrypt', 1, ?1, NULL, ?2, ?3, ?4
                  WHERE EXISTS (
                            SELECT 1 FROM tier1_tuning_freeze_state f
                             WHERE f.singleton = 1 AND f.freeze_epoch = 99
                        )",
                params![
                    grant_digest_2,
                    now_ms,
                    now_ms + 60_000,
                    late_end + 86_400_000
                ],
            )
            .unwrap();
        assert_eq!(stale_changes, 0);

        // R9-M1: Conditioned insert against unpinned keyring cutover issuer inserts 0 rows!
        let unpinned_changes = db
            .execute(
                "INSERT INTO v2_attempt_grants (
                     attempt_id, grant_operation, grant_schema_version, attempt_grant_digest_hex,
                     credential_grant_id, issued_at_ms, grant_expires_at_ms, expires_at_ms
                 )
                 SELECT 'att-crypto-1', 'crypto_seal_encrypt', 1, ?1, NULL, ?2, ?3, ?4
                  WHERE EXISTS (
                            SELECT 1 FROM crypto_keyring_cutover_state c
                             WHERE c.singleton = 1
                               AND c.mode = 'legacy_only'
                               AND c.cutover_epoch = 1
                               AND c.attestation_issuer_pubkey_hex = '02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
                        )",
                params![
                    grant_digest_2,
                    now_ms,
                    now_ms + 60_000,
                    late_end + 86_400_000
                ],
            )
            .unwrap();
        assert_eq!(unpinned_changes, 0);

        // Matching snapshot epoch inserts the crypto grant while `live_uploading`!
        let grant_exp = now_ms + 60_000;
        let ok_changes = db
            .execute(
                "INSERT INTO v2_attempt_grants (
                     attempt_id, grant_operation, grant_schema_version, attempt_grant_digest_hex,
                     credential_grant_id, issued_at_ms, grant_expires_at_ms, expires_at_ms
                 )
                 SELECT 'att-crypto-1', 'crypto_seal_encrypt', 1, ?1, NULL, ?2, ?3, ?4
                  WHERE EXISTS (
                            SELECT 1 FROM tier1_tuning_freeze_state f
                             WHERE f.singleton = 1 AND f.freeze_epoch = 0
                        )",
                params![grant_digest_2, now_ms, grant_exp, late_end + 86_400_000],
            )
            .unwrap();
        assert_eq!(ok_changes, 1);
        db.execute(
            "UPDATE v2_write_attempts SET state = 'live_uploaded', uploaded_at_ms = ?1 WHERE attempt_id = 'att-crypto-1'",
            params![now_ms],
        )
        .unwrap();

        // R9-H1: Base pre-0122 publisher insert (omitting verified grant columns -> NULL) MUST ABORT
        // even though upgraded Control already recorded `v2_attempt_grants`!
        assert!(
            db.execute(
                "INSERT INTO v2_publication_winners (
                     dataset_id, generation_seq, winner_scope_id, logical_object_id, repair_seq,
                     winning_attempt_id, bucket, physical_key, incarnation_id,
                     cipher_sha256_hex, encoded_bytes, published_at_ms
                 ) VALUES ('ds-1', 1, 'r2-cipher', 'pack-c1', 0, 'att-crypto-1',
                           'bkt-cipher', 'v2/datasets/ds-1/attempts/att-crypto-1/c1.enc', 'inc-c1', ?1, 4096, ?2)",
                params![plan_hex, now_ms],
            )
            .is_err(),
            "R9-H1: stale base Control winner insert without verified grant evidence MUST abort"
        );
        // R9-H1: Mismatched grant digest MUST ABORT!
        assert!(
            db.execute(
                "INSERT INTO v2_publication_winners (
                     dataset_id, generation_seq, winner_scope_id, logical_object_id, repair_seq,
                     winning_attempt_id, bucket, physical_key, incarnation_id,
                     cipher_sha256_hex, encoded_bytes, published_at_ms,
                     verified_attempt_grant_digest_hex, verified_receipt_completed_at_ms
                 ) VALUES ('ds-1', 1, 'r2-cipher', 'pack-c1', 0, 'att-crypto-1',
                           'bkt-cipher', 'v2/datasets/ds-1/attempts/att-crypto-1/c1.enc', 'inc-c1', ?1, 4096, ?2, ?3, ?4)",
                params![plan_hex, now_ms, grant_digest_1, now_ms + 1],
            )
            .is_err(),
            "R9-H1: winner with mismatched grant digest MUST abort"
        );
        // R9-H1: Signed completion time at/after grant_expires_at_ms MUST ABORT!
        assert!(
            db.execute(
                "INSERT INTO v2_publication_winners (
                     dataset_id, generation_seq, winner_scope_id, logical_object_id, repair_seq,
                     winning_attempt_id, bucket, physical_key, incarnation_id,
                     cipher_sha256_hex, encoded_bytes, published_at_ms,
                     verified_attempt_grant_digest_hex, verified_receipt_completed_at_ms
                 ) VALUES ('ds-1', 1, 'r2-cipher', 'pack-c1', 0, 'att-crypto-1',
                           'bkt-cipher', 'v2/datasets/ds-1/attempts/att-crypto-1/c1.enc', 'inc-c1', ?1, 4096, ?2, ?3, ?4)",
                params![plan_hex, now_ms, grant_digest_2, grant_exp],
            )
            .is_err(),
            "R9-H1: winner with expired signed completion time MUST abort"
        );
        // R9-H1: Exact matching grant digest AND unexpired signed completion time SUCCEEDS!
        db.execute(
            "INSERT INTO v2_publication_winners (
                 dataset_id, generation_seq, winner_scope_id, logical_object_id, repair_seq,
                 winning_attempt_id, bucket, physical_key, incarnation_id,
                 cipher_sha256_hex, encoded_bytes, published_at_ms,
                 verified_attempt_grant_digest_hex, verified_receipt_completed_at_ms
             ) VALUES ('ds-1', 1, 'r2-cipher', 'pack-c1', 0, 'att-crypto-1',
                       'bkt-cipher', 'v2/datasets/ds-1/attempts/att-crypto-1/c1.enc', 'inc-c1', ?1, 4096, ?2, ?3, ?4)",
            params![plan_hex, now_ms, grant_digest_2, now_ms + 1],
        )
        .expect("publishing crypto_seal_encrypt with matching verified grant digest & unexpired completion succeeds");

        // R8-H3: `client_staging_upload` still publishes checksum-only with NO v2_attempt_grants row!
        db.execute(
            "INSERT INTO v2_write_attempts (
                 attempt_id, attempt_kind, dataset_id, generation_seq, winner_scope_id,
                 logical_object_id, repair_seq, plan_binding_digest_hex, bucket, physical_key,
                 incarnation_id, state, created_at_ms, upload_deadline_ms,
                 publication_deadline_ms, late_write_window_ends_at_ms, grant_ledger_epoch
             ) VALUES ('att-stage-1', 'client_staging_upload', 'ds-1', 1, 'r2-stage',
                       'pack-s1', 0, ?1, 'bkt-stage', 'v2/datasets/ds-1/attempts/att-stage-1/s1.carrpk',
                       'inc-s1', 'live_uploading', ?2, ?3, ?4, ?5, 1)",
            params![plan_hex, now_ms, up_dl, pub_dl, late_end],
        )
        .unwrap();
        db.execute(
            "UPDATE v2_write_attempts SET state = 'live_uploaded', uploaded_at_ms = ?1 WHERE attempt_id = 'att-stage-1'",
            params![now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO v2_publication_winners (
                 dataset_id, generation_seq, winner_scope_id, logical_object_id, repair_seq,
                 winning_attempt_id, bucket, physical_key, incarnation_id,
                 cipher_sha256_hex, encoded_bytes, published_at_ms
             ) VALUES ('ds-1', 1, 'r2-stage', 'pack-s1', 0, 'att-stage-1',
                       'bkt-stage', 'v2/datasets/ds-1/attempts/att-stage-1/s1.carrpk', 'inc-s1', ?1, 4096, ?2)",
            params![plan_hex, now_ms],
        )
        .expect(
            "client_staging_upload checksum-only publication still succeeds without attempt grant",
        );

        // Once sink attempt transitions to dead, cleanup DELETE succeeds.
        db.execute(
            "UPDATE v2_write_attempts
                SET state = 'dead', dead_at_ms = ?1, dead_reason = 'abandoned_on_ambiguity'
              WHERE attempt_id = 'att-r8h5'",
            params![now_ms + 1],
        )
        .unwrap();
        db.execute(
            "DELETE FROM v2_attempt_grants WHERE attempt_id = 'att-r8h5'",
            [],
        )
        .expect("pruning grant record after attempt terminates succeeds");
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies R10-M2 rowid replace/update blocks, R10-M3 publication winner no-replace under recursive_triggers OFF/ON, R10-H5 sink/policy publish guards, and R10-H7 grant eligibility guards"
    )]
    fn r10_rowid_winner_replace_and_atomic_eligibility_guards() {
        use carrack_backup_contract::dataset_policy::{
            ArchiveLifecycleMode, BackupPlacementPolicy, CompactionTargetPolicy,
            CostGuardrailsPolicy, CostOverBudgetAction, DATASET_POLICY_PRESET_SCHEMA,
            DATASET_SPEC_SCHEMA, DatasetPolicyOverrides, DatasetPolicyPreset,
            DatasetPolicyTemplate, DatasetSpec, EncryptionMode, FreshnessAlertTier,
            FreshnessSloPolicy, IngestFlushPolicy, IngestMode, PackFormat, PackingPolicy,
            PinnedPresetRef, PolicyChangeClass, PriorityClass, QuotaSharePolicy, Replayability,
            SchedulingPolicy, ScrubPolicy, SinkAuthorityClass, SinkInventoryEntry,
            SinkTransportClass, SloCostPolicy, StagingRetentionPolicy,
            classify_effective_policy_diff, compile_effective_dataset_policy,
            compile_preset_digest, compute_approved_destinations_digest,
        };
        let db = migrated_db();
        let now_ms = sqlite_live_now_ms();
        let up_dl = now_ms + 300_000;
        let pub_dl = now_ms + 600_000;
        let late_end = now_ms + 900_000;
        let plan_hex = "a".repeat(64);
        let grant_digest = "b".repeat(64);

        // Seed an attempt and observe its implicit SQLite rowid.
        db.execute(
            "INSERT INTO v2_write_attempts (
                 attempt_id, attempt_kind, dataset_id, generation_seq, winner_scope_id,
                 logical_object_id, repair_seq, plan_binding_digest_hex, bucket, physical_key,
                 incarnation_id, state, created_at_ms, upload_deadline_ms,
                 publication_deadline_ms, late_write_window_ends_at_ms, grant_ledger_epoch
             ) VALUES ('att-r10-orig', 'client_staging_upload', 'ds-r10', 1, 'r2-stage',
                       'pack-r10-1', 0, ?1, 'bkt-stage',
                       'v2/datasets/ds-r10/attempts/att-r10-orig/pack..v2.carrpk',
                       'inc-r10-1', 'live_uploading', ?2, ?3, ?4, ?5, 1)",
            params![plan_hex, now_ms, up_dl, pub_dl, late_end],
        )
        .unwrap();
        let orig_rowid: i64 = db
            .query_row(
                "SELECT rowid FROM v2_write_attempts WHERE attempt_id = 'att-r10-orig'",
                [],
                |r| r.get(0),
            )
            .unwrap();

        // R10-M2: Explicit-rowid INSERT OR REPLACE colliding ONLY on rowid MUST ABORT under
        // BOTH recursive_triggers = OFF (default SQLite/D1) AND recursive_triggers = ON!
        for rec_mode in ["OFF", "ON"] {
            db.execute_batch(&format!("PRAGMA recursive_triggers = {rec_mode};"))
                .unwrap();
            let err = db
                .execute(
                    "INSERT OR REPLACE INTO v2_write_attempts (
                         rowid, attempt_id, attempt_kind, dataset_id, generation_seq, winner_scope_id,
                         logical_object_id, repair_seq, plan_binding_digest_hex, bucket, physical_key,
                         incarnation_id, state, created_at_ms, upload_deadline_ms,
                         publication_deadline_ms, late_write_window_ends_at_ms, grant_ledger_epoch
                     ) VALUES (?1, 'att-r10-rowid-hijack', 'client_staging_upload', 'ds-r10', 1, 'r2-stage',
                               'pack-r10-hijack', 0, ?2, 'bkt-stage',
                               'v2/datasets/ds-r10/attempts/att-r10-rowid-hijack/p.carrpk',
                               'inc-r10-h', 'live_uploading', ?3, ?4, ?5, ?6, 1)",
                    params![orig_rowid, plan_hex, now_ms, up_dl, pub_dl, late_end],
                )
                .expect_err("R10-M2: rowid-only INSERT OR REPLACE must abort");
            assert!(
                err.to_string()
                    .contains("attempt_already_exists_cannot_replace"),
                "R10-M2 ({rec_mode}): expected attempt_already_exists_cannot_replace, got {err}"
            );
            // Moving rowid via UPDATE must also fail!
            assert!(
                db.execute(
                    "UPDATE v2_write_attempts SET rowid = ?1 WHERE attempt_id = 'att-r10-orig'",
                    params![orig_rowid + 500],
                )
                .is_err(),
                "R10-M2 ({rec_mode}): UPDATE SET rowid must abort"
            );
        }
        // Duplicate attempt_id AND duplicate (bucket, physical_key) both raise the 409 trigger token (R10-M7).
        let dup_id_err = db
            .execute(
                "INSERT INTO v2_write_attempts (
                     attempt_id, attempt_kind, dataset_id, generation_seq, winner_scope_id,
                     logical_object_id, repair_seq, plan_binding_digest_hex, bucket, physical_key,
                     incarnation_id, state, created_at_ms, upload_deadline_ms,
                     publication_deadline_ms, late_write_window_ends_at_ms, grant_ledger_epoch
                 ) VALUES ('att-r10-orig', 'client_staging_upload', 'ds-r10', 1, 'r2-stage',
                           'pack-r10-dup', 0, ?1, 'bkt-stage',
                           'v2/datasets/ds-r10/attempts/att-r10-dup/p.carrpk',
                           'inc-r10-d', 'live_uploading', ?2, ?3, ?4, ?5, 1)",
                params![plan_hex, now_ms, up_dl, pub_dl, late_end],
            )
            .expect_err("duplicate attempt_id must fail");
        assert!(
            dup_id_err
                .to_string()
                .contains("attempt_already_exists_cannot_replace")
        );
        let dup_key_err = db
            .execute(
                "INSERT INTO v2_write_attempts (
                     attempt_id, attempt_kind, dataset_id, generation_seq, winner_scope_id,
                     logical_object_id, repair_seq, plan_binding_digest_hex, bucket, physical_key,
                     incarnation_id, state, created_at_ms, upload_deadline_ms,
                     publication_deadline_ms, late_write_window_ends_at_ms, grant_ledger_epoch
                 ) VALUES ('att-r10-dup-key', 'client_staging_upload', 'ds-r10', 1, 'r2-stage',
                           'pack-r10-dup2', 0, ?1, 'bkt-stage',
                           'v2/datasets/ds-r10/attempts/att-r10-orig/pack..v2.carrpk',
                           'inc-r10-d2', 'live_uploading', ?2, ?3, ?4, ?5, 1)",
                params![plan_hex, now_ms, up_dl, pub_dl, late_end],
            )
            .expect_err("duplicate (bucket, physical_key) must fail");
        assert!(
            dup_key_err
                .to_string()
                .contains("attempt_already_exists_cannot_replace")
        );

        // Create a concurrent rival attempt BEFORE att-r10-orig publishes, then transition both
        // to `live_uploaded`, publish att-r10-orig, and prove R10-M3 blocks INSERT OR REPLACE on
        // v2_publication_winners on BOTH PK slot AND winning_attempt_id under recursive_triggers
        // OFF and ON!
        db.execute(
            "INSERT INTO v2_write_attempts (
                 attempt_id, attempt_kind, dataset_id, generation_seq, winner_scope_id,
                 logical_object_id, repair_seq, plan_binding_digest_hex, bucket, physical_key,
                 incarnation_id, state, created_at_ms, upload_deadline_ms,
                 publication_deadline_ms, late_write_window_ends_at_ms, grant_ledger_epoch
             ) VALUES ('att-r10-rival', 'client_staging_upload', 'ds-r10', 1, 'r2-stage',
                       'pack-r10-1', 0, ?1, 'bkt-stage',
                       'v2/datasets/ds-r10/attempts/att-r10-rival/p.carrpk',
                       'inc-r10-r', 'live_uploading', ?2, ?3, ?4, ?5, 1)",
            params![plan_hex, now_ms, up_dl, pub_dl, late_end],
        )
        .unwrap();
        db.execute(
            "UPDATE v2_write_attempts SET state = 'live_uploaded', uploaded_at_ms = ?1 WHERE attempt_id IN ('att-r10-orig', 'att-r10-rival')",
            params![now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO v2_publication_winners (
                 dataset_id, generation_seq, winner_scope_id, logical_object_id, repair_seq,
                 winning_attempt_id, bucket, physical_key, incarnation_id,
                 cipher_sha256_hex, encoded_bytes, published_at_ms
             ) VALUES ('ds-r10', 1, 'r2-stage', 'pack-r10-1', 0, 'att-r10-orig',
                       'bkt-stage', 'v2/datasets/ds-r10/attempts/att-r10-orig/pack..v2.carrpk',
                       'inc-r10-1', ?1, 4096, ?2)",
            params![plan_hex, now_ms],
        )
        .unwrap();
        for rec_mode in ["OFF", "ON"] {
            db.execute_batch(&format!("PRAGMA recursive_triggers = {rec_mode};"))
                .unwrap();
            let pk_err = db
                .execute(
                    "INSERT OR REPLACE INTO v2_publication_winners (
                         dataset_id, generation_seq, winner_scope_id, logical_object_id, repair_seq,
                         winning_attempt_id, bucket, physical_key, incarnation_id,
                         cipher_sha256_hex, encoded_bytes, published_at_ms
                     ) VALUES ('ds-r10', 1, 'r2-stage', 'pack-r10-1', 0, 'att-r10-rival',
                               'bkt-stage', 'v2/datasets/ds-r10/attempts/att-r10-rival/p.carrpk',
                               'inc-r10-r', ?1, 4096, ?2)",
                    params![plan_hex, now_ms + 1],
                )
                .expect_err("R10-M3: INSERT OR REPLACE on winner PK slot must abort");
            assert!(
                pk_err
                    .to_string()
                    .contains("publication_winner_already_exists"),
                "R10-M3 ({rec_mode}): expected publication_winner_already_exists, got {pk_err}"
            );
            let att_err = db
                .execute(
                    "INSERT OR REPLACE INTO v2_publication_winners (
                         dataset_id, generation_seq, winner_scope_id, logical_object_id, repair_seq,
                         winning_attempt_id, bucket, physical_key, incarnation_id,
                         cipher_sha256_hex, encoded_bytes, published_at_ms
                     ) VALUES ('ds-r10', 1, 'r2-stage', 'pack-r10-other', 0, 'att-r10-orig',
                               'bkt-stage', 'v2/datasets/ds-r10/attempts/att-r10-orig/pack..v2.carrpk',
                               'inc-r10-1', ?1, 4096, ?2)",
                    params![plan_hex, now_ms + 1],
                )
                .expect_err("R10-M3: INSERT OR REPLACE on winning_attempt_id must abort");
            assert!(
                att_err
                    .to_string()
                    .contains("publication_winner_already_exists")
            );
        }
        db.execute_batch("PRAGMA recursive_triggers = OFF;")
            .unwrap();

        // R10-H7 + R10-H5: Seed retired archive key, active sink, and dataset policy activations
        // against the FULL migrated schema, then prove concurrent key retirement, sink quarantine,
        // sink tags_json change, and newer policy activation cause 0 rows inserted!
        db.execute(
            "INSERT INTO archive_encryption_keys (
                 archive_id, key_id, key_material_b64, created_at_ms, status
             ) VALUES ('arch-r10', '0123456789abcdef', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=', ?1, 'retired_read_only')",
            params![now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO v2_write_attempts (
                 attempt_id, attempt_kind, dataset_id, generation_seq, winner_scope_id,
                 logical_object_id, repair_seq, plan_binding_digest_hex, bucket, physical_key,
                 incarnation_id, state, created_at_ms, upload_deadline_ms,
                 publication_deadline_ms, late_write_window_ends_at_ms, grant_ledger_epoch
             ) VALUES ('att-r10-key', 'crypto_seal_encrypt', 'ds-r10', 1, 'r2-cipher',
                       'pack-r10-k', 0, ?1, 'bkt-cipher',
                       'v2/datasets/ds-r10/attempts/att-r10-key/k.enc',
                       'inc-r10-k', 'live_uploading', ?2, ?3, ?4, ?5, 1)",
            params![plan_hex, now_ms, up_dl, pub_dl, late_end],
        )
        .unwrap();
        let retired_key_grant_changes = db
            .execute(
                "INSERT INTO v2_attempt_grants (
                     attempt_id, grant_operation, grant_schema_version, attempt_grant_digest_hex,
                     credential_grant_id, issued_at_ms, grant_expires_at_ms, expires_at_ms
                 )
                 SELECT 'att-r10-key', 'crypto_seal_encrypt', 1, ?1, NULL, ?2, ?3, ?4
                  WHERE EXISTS (
                            SELECT 1 FROM archive_encryption_keys k
                             WHERE k.archive_id = 'arch-r10'
                               AND k.key_id = '0123456789abcdef'
                               AND k.status = 'active'
                        )",
                params![grant_digest, now_ms, now_ms + 60_000, late_end + 86_400_000],
            )
            .unwrap();
        assert_eq!(
            retired_key_grant_changes, 0,
            "R10-H7: retired archive key must abort atomic crypto grant insert"
        );

        let sink_tags =
            r#"{"cf_provider_kind":"google_drive","cf_policy_allows_lookup_verify":"true"}"#;
        db.execute(
            "INSERT INTO executors (
                 executor_id, name, kind, provider, source_region, failure_domain,
                 generation, status, capabilities_digest_hex, last_observed_at_ms,
                 created_at_ms, updated_at_ms
             ) VALUES ('hawk-r10', 'hawk-r10', 'hawk', 'hawk', 'ap', 'fd1', 1, 'ready', ?1, ?2, ?2, ?2)",
            params![plan_hex, now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO v2_archive_sink_inventory (
                 sink_id, observed_by_executor_id, observed_by_executor_generation,
                 account_id, physical_destination_key, endpoint_generation,
                 capability_revision, authority_class, transport_class, failure_domain,
                 is_non_deletable_or_local, uses_managed_third_party_issuer,
                 carrenc1_supported, max_encoded_pack_bytes, status, tags_json,
                 observed_at_ms, observation_ttl_ms, activated_by, activated_at_ms,
                 updated_at_ms, circuit_state
             ) VALUES (
                 'gdrive-r10', 'hawk-r10', 1, 'acct-r10', 'gdrive:r10', 'eg-1', ?1,
                 'authoritative_backup', 'cloud_api', 'fd-cloud', 0, 0, 1, 67108864,
                 'observed', ?2, ?3, 3600000, NULL, NULL, ?3, 'healthy'
             )",
            params![plan_hex, sink_tags, now_ms],
        )
        .unwrap();
        db.execute(
            "UPDATE v2_archive_sink_inventory
                SET status = 'active', activated_by = 'op', activated_at_ms = ?1
              WHERE sink_id = 'gdrive-r10'",
            params![now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO sources VALUES ('src-r10', 'src-r10', 'fixture', 'active', ?1, ?1)",
            params![now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO datasets (
                 dataset_id, source_id, name, source_region, sync_policy_json,
                 policy_generation, status, created_at_ms, updated_at_ms
             ) VALUES ('ds-r10', 'src-r10', 'ds-r10', 'ap', '{}', 1, 'active', ?1, ?1)",
            params![now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO task_raw_retention_worker (
                 worker_id, lease_owner, lease_expires_at_ms, last_started_at_ms,
                 last_completed_at_ms, last_report_json
             ) VALUES ('raw-retention', 'cutover:r10', ?2, ?1, ?1, '{}')
             ON CONFLICT(worker_id) DO UPDATE SET
                 lease_owner = excluded.lease_owner,
                 lease_expires_at_ms = excluded.lease_expires_at_ms",
            params![now_ms, now_ms + 3_600_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO retention_holds VALUES (
                 'hold-ds-r10', 'dataset', 'ds-r10', 'V2 cutover hold', 'test', ?1, NULL, NULL
             )",
            params![now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO dataset_retention_owners VALUES (
                 'ds-r10', 'v2_quorum_controller', 'hold-ds-r10', 'cutover:r10', ?1, 'Cutover ds-r10'
             )",
            params![now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO dataset_identity_reservations VALUES (
                 'dataset_archive', '*', 'arch-r10', 'ds-r10', 'arch-r10', 'ds-r10', 1, 'v2_dataset_registry', ?1
             )",
            params![now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO catalogs (
                 catalog_id, dataset_id, source_bucket, source_scope_digest_hex,
                 policy_generation, active_generation, committed_sequence,
                 committed_state_root_hex, state, created_at_ms, updated_at_ms
             ) VALUES ('cat-r10', 'ds-r10', 'src-b', ?1, 1, 1, 0, NULL, 'active', ?2, ?2)",
            params![plan_hex, now_ms],
        )
        .unwrap();
        // R11-M6: Compile REAL `EffectiveDatasetPolicy` documents via `compile_effective_dataset_policy`
        // (with typed `drive_checksum_plus_envelope_verify: true` -> `false`), verify diff classification,
        // activate seq 1 -> issue grant -> activate revocation seq 2 -> verify lookup publish aborts!
        let compiled_sinks = vec![
            SinkInventoryEntry {
                sink_id: "gdrive-r10".to_owned(),
                account_id: "acct-r10".to_owned(),
                physical_destination_key: "gdrive:r10".to_owned(),
                endpoint_generation: "eg-1".to_owned(),
                capability_revision: plan_hex.clone(),
                authority_class: SinkAuthorityClass::AuthoritativeBackup,
                transport_class: SinkTransportClass::CloudApi,
                failure_domain: "fd-cloud".to_owned(),
                is_non_deletable_or_local: false,
                uses_managed_third_party_issuer: false,
                carrenc1_supported: true,
                max_encoded_pack_bytes: 512 * 1024 * 1024,
                tags: BTreeMap::new(),
                active: true,
            },
            SinkInventoryEntry {
                sink_id: "aliyun-r10".to_owned(),
                account_id: "acct-ali-r10".to_owned(),
                physical_destination_key: "aliyun:r10".to_owned(),
                endpoint_generation: "eg-1".to_owned(),
                capability_revision: plan_hex.clone(),
                authority_class: SinkAuthorityClass::AuthoritativeBackup,
                transport_class: SinkTransportClass::CloudApi,
                failure_domain: "fd-ali".to_owned(),
                is_non_deletable_or_local: false,
                uses_managed_third_party_issuer: false,
                carrenc1_supported: true,
                max_encoded_pack_bytes: 512 * 1024 * 1024,
                tags: BTreeMap::new(),
                active: true,
            },
        ];
        let preset_r10 = DatasetPolicyPreset {
            schema: DATASET_POLICY_PRESET_SCHEMA.to_owned(),
            preset_id: "preset-r10".to_owned(),
            preset_revision: 1,
            template: DatasetPolicyTemplate {
                replayability: Replayability::ReplayableUpstream,
                ingest_mode: IngestMode::StreamCollector,
                layout_spec_ref: "layout:r10:v1".to_owned(),
                packing: PackingPolicy {
                    pack_format: PackFormat::Carrpkv2,
                    member_zstd_level: None,
                    extent_bytes: None,
                    compaction_enabled: true,
                    ingest_flush: IngestFlushPolicy {
                        max_flush_age_ms: 300_000,
                        target_ingest_bytes: 64 * 1024 * 1024,
                        max_members: 1_024,
                    },
                    compaction_target: CompactionTargetPolicy {
                        min_pack_bytes: 64 * 1024 * 1024,
                        target_pack_bytes: 128 * 1024 * 1024,
                        max_encoded_pack_bytes: 256 * 1024 * 1024,
                        max_flush_age_ms: 1_800_000,
                        max_members: 2_048,
                    },
                },
                encryption_mode: EncryptionMode::Carrenc1Required,
                backup: BackupPlacementPolicy {
                    required_sinks: vec!["gdrive-r10".to_owned(), "aliyun-r10".to_owned()],
                    candidate_selector: None,
                    min_authoritative_replicas: 2,
                    min_distinct_failure_domains: 2,
                    min_non_deletable_or_local_domains: 0,
                    allow_managed_third_party_issuer: false,
                    drive_checksum_plus_envelope_verify: false,
                    discard_policy: None,
                    single_sink_recovery: None,
                    async_mirrors: Vec::new(),
                    read_preference: Vec::new(),
                },
                scheduling: SchedulingPolicy {
                    topology_legs: Vec::new(),
                    executor_pool_id: "default".to_owned(),
                    priority_class: PriorityClass::Normal,
                    quota_share: QuotaSharePolicy {
                        weight: 100,
                        max_daily_file_creates: None,
                        max_daily_upload_bytes: None,
                    },
                },
                delivery_subscriptions: Vec::new(),
                retention: StagingRetentionPolicy {
                    safety_delay_ms: 3_600_000,
                    warm_cache_ttl_ms: 3_600_000,
                    max_staging_bytes: 10 * 1024 * 1024 * 1024,
                    archive_lifecycle: ArchiveLifecycleMode::Permanent,
                    deletion_protection: false,
                },
                scrub: ScrubPolicy {
                    inventory_cadence_days: 7,
                    full_scrub_cycle_days: 30,
                },
                slo_cost: SloCostPolicy {
                    freshness_alert_tier: FreshnessAlertTier::L2Digest,
                    freshness_slo: FreshnessSloPolicy {
                        max_ingest_lag_ms: 600_000,
                        max_backup_rpo_lag_ms: 3_600_000,
                        max_consumer_lag_ms: 3_600_000,
                    },
                    cost_guardrails: CostGuardrailsPolicy {
                        monthly_staging_budget_cents: 500,
                        monthly_transfer_budget_cents: 500,
                        over_budget_action: CostOverBudgetAction::AlertOnly,
                    },
                },
                tunable_bounds: None,
            },
        };
        let preset_r10_digest = compile_preset_digest(&preset_r10).expect("preset digest");
        let spec_lookup_enabled = DatasetSpec {
            schema: DATASET_SPEC_SCHEMA.to_owned(),
            dataset_id: "ds-r10".to_owned(),
            archive_id: "arch-r10".to_owned(),
            physical_root_slug: "ds-r10".to_owned(),
            catalog_ids: vec!["cat-r10".to_owned()],
            pinned_preset: PinnedPresetRef {
                preset_id: preset_r10.preset_id.clone(),
                preset_revision: preset_r10.preset_revision,
                preset_digest_hex: preset_r10_digest.clone(),
            },
            overrides: DatasetPolicyOverrides {
                drive_checksum_plus_envelope_verify: Some(true),
                ..Default::default()
            },
        };
        let spec_lookup_revoked = DatasetSpec {
            overrides: DatasetPolicyOverrides {
                drive_checksum_plus_envelope_verify: Some(false),
                ..Default::default()
            },
            ..spec_lookup_enabled.clone()
        };
        let eff_v1 =
            compile_effective_dataset_policy(&spec_lookup_enabled, &preset_r10, &compiled_sinks)
                .expect("compile real lookup-enabled effective policy");
        let eff_v2 =
            compile_effective_dataset_policy(&spec_lookup_revoked, &preset_r10, &compiled_sinks)
                .expect("compile real lookup-revoked effective policy");
        assert!(eff_v1.policy.backup.drive_checksum_plus_envelope_verify);
        assert!(!eff_v2.policy.backup.drive_checksum_plus_envelope_verify);
        assert_ne!(eff_v1.hard_policy_digest_hex, eff_v2.hard_policy_digest_hex);
        assert_eq!(
            classify_effective_policy_diff(&eff_v1, &eff_v2).class,
            PolicyChangeClass::SafetyTighteningExistingPrincipals
        );
        assert_eq!(
            classify_effective_policy_diff(&eff_v2, &eff_v1).class,
            PolicyChangeClass::PrivilegedAuthorizationOrRelaxation
        );

        let pol_digest_1 = eff_v1.policy_content_digest_hex.clone();
        let pol_digest_2 = eff_v2.policy_content_digest_hex.clone();
        let dest_digest_1 = compute_approved_destinations_digest(&eff_v1).expect("dest digest v1");
        let dest_digest_2 = compute_approved_destinations_digest(&eff_v2).expect("dest digest v2");
        let eff_payload_1 = serde_json::to_string(&eff_v1).unwrap();
        let eff_payload_2 = serde_json::to_string(&eff_v2).unwrap();
        // Verify JSON pointer consumed by `resolve_dataset_lookup_verify_permission` matches real compiled JSON!
        assert_eq!(
            serde_json::from_str::<Value>(&eff_payload_1)
                .unwrap()
                .pointer("/policy/backup/drive_checksum_plus_envelope_verify")
                .and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            serde_json::from_str::<Value>(&eff_payload_2)
                .unwrap()
                .pointer("/policy/backup/drive_checksum_plus_envelope_verify")
                .and_then(Value::as_bool),
            None
        );

        db.execute(
            "INSERT INTO policy_and_topology_revisions (
                 record_kind, record_key, content_digest_hex, schema_id,
                 payload_json, created_by, audit_reason, created_at_ms
             ) VALUES (
                 'effective_dataset_policy', 'effective:ds-r10:' || ?1, ?1,
                 'carrack-effective-dataset-policy/v1', ?2, 'op', 'seed real compiled r10 v1', ?5
             ), (
                 'effective_dataset_policy', 'effective:ds-r10:' || ?3, ?3,
                 'carrack-effective-dataset-policy/v1', ?4, 'op', 'seed real compiled r10 v2', ?5
             )",
            params![
                pol_digest_1,
                eff_payload_1,
                pol_digest_2,
                eff_payload_2,
                now_ms
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO dataset_policy_approvals (
                 approval_ref, dataset_id, expected_predecessor_seq,
                 proposed_policy_content_digest_hex, approved_destinations_digest_hex,
                 retrospective_scope_digest_hex, approved_by, audit_reason,
                 approved_at_ms, expires_at_ms
             ) VALUES (
                 'appr-r10-1', 'ds-r10', 0, ?1, ?2, NULL,
                 'cardea:human:op', 'Approve compiled lookup-verify v1', ?3, ?4
             ), (
                 'appr-r10-2', 'ds-r10', 1, ?5, ?6, NULL,
                 'cardea:human:op', 'Revoke compiled lookup-verify v2', ?3, ?4
             )",
            params![
                pol_digest_1,
                dest_digest_1,
                now_ms,
                now_ms + 3_600_000,
                pol_digest_2,
                dest_digest_2
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO dataset_policy_activations (
                 dataset_id, activation_seq, predecessor_seq, archive_id,
                 physical_root_slug, policy_content_digest_hex, hard_policy_digest_hex,
                 allowed_envelope_digest_hex, approved_destinations_digest_hex,
                 change_class, retrospective_scope_json, retrospective_scope_digest_hex,
                 approval_ref, audit_reason, activated_by, activated_at_ms
             ) VALUES (
                 'ds-r10', 1, 0, 'arch-r10', 'ds-r10', ?1, ?2, ?3, ?4,
                 'initial_activation', NULL, NULL, 'appr-r10-1', 'initial compiled r10 policy', 'op', ?5
             )",
            params![
                pol_digest_1,
                eff_v1.hard_policy_digest_hex,
                eff_v1.allowed_envelope_digest_hex,
                dest_digest_1,
                now_ms
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO v2_write_attempts (
                 attempt_id, attempt_kind, dataset_id, generation_seq, winner_scope_id,
                 logical_object_id, repair_seq, plan_binding_digest_hex, bucket, physical_key,
                 incarnation_id, state, created_at_ms, upload_deadline_ms,
                 publication_deadline_ms, late_write_window_ends_at_ms, grant_ledger_epoch
             ) VALUES ('att-r10-sink', 'sink_copy_verify', 'ds-r10', 1, 'gdrive-r10',
                       'pack-r10-s', 0, ?1, 'gdrive-r10', 'carrack-v2-pack-r10-s.enc',
                       'inc-r10-s', 'live_uploading', ?2, ?3, ?4, ?5, 1)",
            params![plan_hex, now_ms, up_dl, pub_dl, late_end],
        )
        .unwrap();
        db.execute(
            "INSERT INTO v2_attempt_grants (
                 attempt_id, grant_operation, grant_schema_version, attempt_grant_digest_hex,
                 credential_grant_id, credential_grant_revision, issued_at_ms, grant_expires_at_ms, expires_at_ms
             ) VALUES ('att-r10-sink', 'sink_copy_verify', 2, ?1, 'grant-r10-1', 1, ?2, ?3, ?4)",
            params![grant_digest, now_ms, now_ms + 60_000, late_end + 86_400_000],
        )
        .unwrap();
        db.execute(
            "UPDATE v2_write_attempts SET state = 'live_uploaded', uploaded_at_ms = ?1 WHERE attempt_id = 'att-r10-sink'",
            params![now_ms],
        )
        .unwrap();

        // Concurrent policy revocation (activation_seq advances 1 -> 2) aborts conditioned lookup-only publish!
        db.execute(
            "INSERT INTO dataset_policy_activations (
                 dataset_id, activation_seq, predecessor_seq, archive_id,
                 physical_root_slug, policy_content_digest_hex, hard_policy_digest_hex,
                 allowed_envelope_digest_hex, approved_destinations_digest_hex,
                 change_class, retrospective_scope_json, retrospective_scope_digest_hex,
                 approval_ref, audit_reason, activated_by, activated_at_ms
             ) VALUES (
                 'ds-r10', 2, 1, 'arch-r10', 'ds-r10', ?1, ?2, ?3, ?4,
                 'safety_tightening_existing_principals', NULL, NULL, 'appr-r10-2', 'revoke lookup verify', 'op', ?5
             )",
            params![
                pol_digest_2,
                eff_v2.hard_policy_digest_hex,
                eff_v2.allowed_envelope_digest_hex,
                dest_digest_2,
                now_ms + 1
            ],
        )
        .unwrap();
        let revoked_policy_publish = db
            .execute(
                "INSERT INTO v2_publication_winners (
                     dataset_id, generation_seq, winner_scope_id, logical_object_id, repair_seq,
                     winning_attempt_id, bucket, physical_key, incarnation_id,
                     cipher_sha256_hex, encoded_bytes, published_at_ms,
                     verified_attempt_grant_digest_hex, verified_receipt_completed_at_ms,
                     verified_credential_grant_revision
                 )
                 SELECT 'ds-r10', 1, 'gdrive-r10', 'pack-r10-s', 0, 'att-r10-sink',
                        'gdrive-r10', 'carrack-v2-pack-r10-s.enc', 'inc-r10-s',
                        ?1, 4096, ?2, ?3, ?4, 1
                  WHERE EXISTS (
                            SELECT 1 FROM v2_archive_sink_inventory i
                             WHERE i.sink_id = 'gdrive-r10'
                               AND i.status = 'active'
                               AND i.account_id = 'acct-r10'
                               AND i.endpoint_generation = 'eg-1'
                               AND i.tags_json = ?5
                        )
                    AND (
                            SELECT act.activation_seq
                              FROM dataset_policy_activations act
                             WHERE act.dataset_id = 'ds-r10'
                             ORDER BY act.activation_seq DESC
                             LIMIT 1
                        ) = 1
                    AND EXISTS (
                            SELECT 1 FROM dataset_policy_activations act
                             WHERE act.dataset_id = 'ds-r10'
                               AND act.activation_seq = 1
                               AND act.policy_content_digest_hex = ?6
                        )",
                params![
                    plan_hex,
                    now_ms,
                    grant_digest,
                    now_ms + 1,
                    sink_tags,
                    pol_digest_1
                ],
            )
            .unwrap();
        assert_eq!(
            revoked_policy_publish, 0,
            "R10-H5: concurrent dataset policy activation must abort conditioned lookup-only winner insert"
        );

        // Concurrent sink quarantine aborts conditioned full-readback winner insert too!
        db.execute(
            "UPDATE v2_archive_sink_inventory SET status = 'quarantined' WHERE sink_id = 'gdrive-r10'",
            [],
        )
        .unwrap();
        let quarantined_sink_publish = db
            .execute(
                "INSERT INTO v2_publication_winners (
                     dataset_id, generation_seq, winner_scope_id, logical_object_id, repair_seq,
                     winning_attempt_id, bucket, physical_key, incarnation_id,
                     cipher_sha256_hex, encoded_bytes, published_at_ms,
                     verified_attempt_grant_digest_hex, verified_receipt_completed_at_ms,
                     verified_credential_grant_revision
                 )
                 SELECT 'ds-r10', 1, 'gdrive-r10', 'pack-r10-s', 0, 'att-r10-sink',
                        'gdrive-r10', 'carrack-v2-pack-r10-s.enc', 'inc-r10-s',
                        ?1, 4096, ?2, ?3, ?4, 1
                  WHERE EXISTS (
                            SELECT 1 FROM v2_archive_sink_inventory i
                             WHERE i.sink_id = 'gdrive-r10'
                               AND i.status = 'active'
                               AND i.account_id = 'acct-r10'
                               AND i.endpoint_generation = 'eg-1'
                               AND i.tags_json = ?5
                        )",
                params![plan_hex, now_ms, grant_digest, now_ms + 1, sink_tags],
            )
            .unwrap();
        assert_eq!(
            quarantined_sink_publish, 0,
            "R10-H5: concurrent sink quarantine must abort conditioned sink winner insert"
        );
    }

    #[expect(
        clippy::too_many_lines,
        reason = "full-schema R11-H4 regression exercising promoted non-empty dataset LKG, freeze, baseline reset while frozen, and unrelated operator setting preservation"
    )]
    #[test]
    fn r11_reset_baseline_while_frozen_with_promoted_nonempty_dataset_lkg_preserves_operator_settings()
     {
        use carrack_backup_contract::dataset_policy::{
            ArchiveLifecycleMode, BackupPlacementPolicy, CompactionTargetPolicy,
            CostGuardrailsPolicy, CostOverBudgetAction, DATASET_POLICY_PRESET_SCHEMA,
            DATASET_SPEC_SCHEMA, DatasetPolicyOverrides, DatasetPolicyPreset,
            DatasetPolicyTemplate, DatasetSpec, EncryptionMode, FreshnessAlertTier,
            FreshnessSloPolicy, IngestFlushPolicy, IngestMode, PackFormat, PackingPolicy,
            PinnedPresetRef, PriorityClass, QuotaSharePolicy, Replayability, SchedulingPolicy,
            ScrubPolicy, SinkAuthorityClass, SinkInventoryEntry, SinkTransportClass, SloCostPolicy,
            StagingRetentionPolicy, TunableEnvelopeBounds, TunableRangeU16, TunableRangeU32,
            TunableRangeU64, compile_effective_dataset_policy, compile_preset_digest,
            compute_approved_destinations_digest,
        };
        use rusqlite::params;

        let db = migrated_db();
        let now_ms = sqlite_live_now_ms();
        let exp_ms = now_ms + 86_400_000;
        let plan_hex = "c".repeat(64);

        let sinks = vec![
            SinkInventoryEntry {
                sink_id: "gdrive-r11".to_owned(),
                account_id: "acct-g11".to_owned(),
                physical_destination_key: "gdrive:r11".to_owned(),
                endpoint_generation: "eg-1".to_owned(),
                capability_revision: plan_hex.clone(),
                authority_class: SinkAuthorityClass::AuthoritativeBackup,
                transport_class: SinkTransportClass::CloudApi,
                failure_domain: "fd-google".to_owned(),
                is_non_deletable_or_local: false,
                uses_managed_third_party_issuer: false,
                carrenc1_supported: true,
                max_encoded_pack_bytes: 512 * 1024 * 1024,
                tags: BTreeMap::new(),
                active: true,
            },
            SinkInventoryEntry {
                sink_id: "aliyun-r11".to_owned(),
                account_id: "acct-a11".to_owned(),
                physical_destination_key: "aliyun:r11".to_owned(),
                endpoint_generation: "eg-1".to_owned(),
                capability_revision: plan_hex.clone(),
                authority_class: SinkAuthorityClass::AuthoritativeBackup,
                transport_class: SinkTransportClass::CloudApi,
                failure_domain: "fd-aliyun".to_owned(),
                is_non_deletable_or_local: false,
                uses_managed_third_party_issuer: false,
                carrenc1_supported: true,
                max_encoded_pack_bytes: 512 * 1024 * 1024,
                tags: BTreeMap::new(),
                active: true,
            },
        ];
        let preset = DatasetPolicyPreset {
            schema: DATASET_POLICY_PRESET_SCHEMA.to_owned(),
            preset_id: "preset-r11".to_owned(),
            preset_revision: 1,
            template: DatasetPolicyTemplate {
                replayability: Replayability::ReplayableUpstream,
                ingest_mode: IngestMode::StreamCollector,
                layout_spec_ref: "layout:r11:v1".to_owned(),
                packing: PackingPolicy {
                    pack_format: PackFormat::Carrpkv2,
                    member_zstd_level: None,
                    extent_bytes: None,
                    compaction_enabled: true,
                    ingest_flush: IngestFlushPolicy {
                        max_flush_age_ms: 300_000,
                        target_ingest_bytes: 64 * 1024 * 1024,
                        max_members: 1_024,
                    },
                    compaction_target: CompactionTargetPolicy {
                        min_pack_bytes: 32 * 1024 * 1024,
                        target_pack_bytes: 96 * 1024 * 1024,
                        max_encoded_pack_bytes: 256 * 1024 * 1024,
                        max_flush_age_ms: 1_800_000,
                        max_members: 1_024,
                    },
                },
                encryption_mode: EncryptionMode::Carrenc1Required,
                backup: BackupPlacementPolicy {
                    required_sinks: vec!["gdrive-r11".to_owned(), "aliyun-r11".to_owned()],
                    candidate_selector: None,
                    min_authoritative_replicas: 2,
                    min_distinct_failure_domains: 2,
                    min_non_deletable_or_local_domains: 0,
                    allow_managed_third_party_issuer: false,
                    drive_checksum_plus_envelope_verify: false,
                    discard_policy: None,
                    single_sink_recovery: None,
                    async_mirrors: Vec::new(),
                    read_preference: Vec::new(),
                },
                scheduling: SchedulingPolicy {
                    topology_legs: Vec::new(),
                    executor_pool_id: "default".to_owned(),
                    priority_class: PriorityClass::Normal,
                    quota_share: QuotaSharePolicy {
                        weight: 100,
                        max_daily_file_creates: None,
                        max_daily_upload_bytes: None,
                    },
                },
                delivery_subscriptions: Vec::new(),
                retention: StagingRetentionPolicy {
                    safety_delay_ms: 3_600_000,
                    warm_cache_ttl_ms: 3_600_000,
                    max_staging_bytes: 10 * 1024 * 1024 * 1024,
                    archive_lifecycle: ArchiveLifecycleMode::Permanent,
                    deletion_protection: false,
                },
                scrub: ScrubPolicy {
                    inventory_cadence_days: 7,
                    full_scrub_cycle_days: 30,
                },
                slo_cost: SloCostPolicy {
                    freshness_alert_tier: FreshnessAlertTier::L2Digest,
                    freshness_slo: FreshnessSloPolicy {
                        max_ingest_lag_ms: 600_000,
                        max_backup_rpo_lag_ms: 3_600_000,
                        max_consumer_lag_ms: 3_600_000,
                    },
                    cost_guardrails: CostGuardrailsPolicy {
                        monthly_staging_budget_cents: 500,
                        monthly_transfer_budget_cents: 500,
                        over_budget_action: CostOverBudgetAction::AlertOnly,
                    },
                },
                tunable_bounds: Some(TunableEnvelopeBounds {
                    ingest_max_flush_age_ms: TunableRangeU64 {
                        min: 60_000,
                        max: 600_000,
                    },
                    ingest_target_bytes: TunableRangeU64 {
                        min: 16 * 1024 * 1024,
                        max: 128 * 1024 * 1024,
                    },
                    ingest_max_members: TunableRangeU32 {
                        min: 64,
                        max: 2_048,
                    },
                    compaction_min_pack_bytes: TunableRangeU64 {
                        min: 16 * 1024 * 1024,
                        max: 128 * 1024 * 1024,
                    },
                    compaction_target_pack_bytes: TunableRangeU64 {
                        min: 32 * 1024 * 1024,
                        max: 128 * 1024 * 1024,
                    },
                    compaction_max_flush_age_ms: TunableRangeU64 {
                        min: 300_000,
                        max: 3_600_000,
                    },
                    compaction_max_members: TunableRangeU32 {
                        min: 64,
                        max: 2_048,
                    },
                    cf_proxy_max_concurrent_shards: TunableRangeU16 { min: 1, max: 8 },
                    allowed_priority_classes: BTreeSet::from([PriorityClass::Normal]),
                    quota_weight: TunableRangeU16 { min: 10, max: 200 },
                    warm_cache_ttl_ms: TunableRangeU64 {
                        min: 600_000,
                        max: 7_200_000,
                    },
                    max_staging_bytes: TunableRangeU64 {
                        min: 1024 * 1024 * 1024,
                        max: 20 * 1024 * 1024 * 1024,
                    },
                    scrub_inventory_cadence_days: TunableRangeU16 { min: 1, max: 7 },
                    scrub_full_cycle_days: TunableRangeU16 { min: 7, max: 30 },
                    monthly_staging_budget_cents: TunableRangeU64 {
                        min: 100,
                        max: 1_000,
                    },
                    monthly_transfer_budget_cents: TunableRangeU64 {
                        min: 100,
                        max: 1_000,
                    },
                }),
            },
        };
        let preset_digest = compile_preset_digest(&preset).expect("preset digest");
        let spec = DatasetSpec {
            schema: DATASET_SPEC_SCHEMA.to_owned(),
            dataset_id: "ds-r11-rb".to_owned(),
            archive_id: "arch-r11-rb".to_owned(),
            physical_root_slug: "ds-r11-rb".to_owned(),
            catalog_ids: vec!["cat-r11-rb".to_owned()],
            pinned_preset: PinnedPresetRef {
                preset_id: preset.preset_id.clone(),
                preset_revision: preset.preset_revision,
                preset_digest_hex: preset_digest,
            },
            overrides: DatasetPolicyOverrides::default(),
        };
        let eff = compile_effective_dataset_policy(&spec, &preset, &sinks).expect("compile");
        let eff_dest_digest = compute_approved_destinations_digest(&eff).expect("dest digest");
        let eff_json = serde_json::to_string(&eff).unwrap();

        // Seed dataset + active policy in full migrated D1 schema.
        db.execute(
            "INSERT INTO sources VALUES ('src-r11', 'src-r11', 'fixture', 'active', ?1, ?1)",
            params![now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO datasets (
                 dataset_id, source_id, name, source_region, sync_policy_json,
                 policy_generation, status, created_at_ms, updated_at_ms
             ) VALUES ('ds-r11-rb', 'src-r11', 'ds-r11-rb', 'ap', '{}', 1, 'active', ?1, ?1)",
            params![now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO task_raw_retention_worker (
                 worker_id, lease_owner, lease_expires_at_ms, last_started_at_ms,
                 last_completed_at_ms, last_report_json
             ) VALUES ('raw-retention', 'cutover:r11', ?2, ?1, ?1, '{}')
             ON CONFLICT(worker_id) DO UPDATE SET
                 lease_owner = excluded.lease_owner,
                 lease_expires_at_ms = excluded.lease_expires_at_ms",
            params![now_ms, now_ms + 3_600_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO retention_holds VALUES (
                 'hold-ds-r11', 'dataset', 'ds-r11-rb', 'V2 cutover hold', 'test', ?1, NULL, NULL
             )",
            params![now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO dataset_retention_owners VALUES (
                 'ds-r11-rb', 'v2_quorum_controller', 'hold-ds-r11', 'cutover:r11', ?1, 'Cutover ds-r11'
             )",
            params![now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO dataset_identity_reservations VALUES (
                 'dataset_archive', '*', 'arch-r11-rb', 'ds-r11-rb', 'arch-r11-rb', 'ds-r11-rb', 1, 'v2_dataset_registry', ?1
             )",
            params![now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO catalogs (
                 catalog_id, dataset_id, source_bucket, source_scope_digest_hex,
                 policy_generation, active_generation, committed_sequence,
                 committed_state_root_hex, state, created_at_ms, updated_at_ms
             ) VALUES ('cat-r11-rb', 'ds-r11-rb', 'src-b', ?1, 1, 1, 0, NULL, 'active', ?2, ?2)",
            params![plan_hex, now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO policy_and_topology_revisions (
                 record_kind, record_key, content_digest_hex, schema_id,
                 payload_json, created_by, audit_reason, created_at_ms
             ) VALUES (
                 'effective_dataset_policy', 'effective:ds-r11-rb:' || ?1, ?1,
                 'carrack-effective-dataset-policy/v1', ?2, 'op', 'seed r11', ?3
             )",
            params![eff.policy_content_digest_hex, eff_json, now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO dataset_policy_approvals (
                 approval_ref, dataset_id, expected_predecessor_seq,
                 proposed_policy_content_digest_hex, approved_destinations_digest_hex,
                 retrospective_scope_digest_hex, approved_by, audit_reason,
                 approved_at_ms, expires_at_ms
             ) VALUES (
                 'appr-r11-1', 'ds-r11-rb', 0, ?1, ?2, NULL,
                 'cardea:human:op', 'Approve r11', ?3, ?4
             )",
            params![
                eff.policy_content_digest_hex,
                eff_dest_digest,
                now_ms,
                now_ms + 3_600_000
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO dataset_policy_activations (
                 dataset_id, activation_seq, predecessor_seq, archive_id,
                 physical_root_slug, policy_content_digest_hex, hard_policy_digest_hex,
                 allowed_envelope_digest_hex, approved_destinations_digest_hex,
                 change_class, retrospective_scope_json, retrospective_scope_digest_hex,
                 approval_ref, audit_reason, activated_by, activated_at_ms
             ) VALUES (
                 'ds-r11-rb', 1, 0, 'arch-r11-rb', 'ds-r11-rb', ?1, ?2, ?3, ?4,
                 'initial_activation', NULL, NULL, 'appr-r11-1', 'activate r11', 'op', ?5
             )",
            params![
                eff.policy_content_digest_hex,
                eff.hard_policy_digest_hex,
                eff.allowed_envelope_digest_hex,
                eff_dest_digest,
                now_ms
            ],
        )
        .unwrap();

        // Pre-enrollment operator dataset_tunable_configs row: contains BOTH a pre-enrollment
        // Tier-1 setting (`read_preference = ["gdrive-r11"]`) AND unrelated operator settings
        // (`quota_weight = 42`, `warm_cache_ttl_ms = 2_400_000`, `ingest_flush.max_flush_age_ms = 240_000`).
        let mut pre_enroll_applied = empty_applied_tunables();
        pre_enroll_applied.read_preference = Some(vec!["gdrive-r11".to_owned()]);
        pre_enroll_applied.quota_weight = Some(42);
        pre_enroll_applied.warm_cache_ttl_ms = Some(2_400_000);
        pre_enroll_applied.ingest_flush = Some(IngestFlushPolicy {
            max_flush_age_ms: 240_000,
            target_ingest_bytes: eff.policy.packing.ingest_flush.target_ingest_bytes,
            max_members: eff.policy.packing.ingest_flush.max_members,
        });
        validate_applied_tunables_against_policy(&eff, &pre_enroll_applied)
            .expect("pre-enrollment applied must be valid");
        let pre_enroll_tier1 = dataset_tier1_from_applied(&pre_enroll_applied, &eff);
        let baseline_cfg = Tier1ScopeConfig::Dataset(pre_enroll_tier1.clone());
        let (baseline_json, baseline_digest) = baseline_cfg.canonical_json_and_digest().unwrap();

        db.execute(
            "INSERT INTO dataset_tunable_configs (
                 dataset_id, activation_seq, allowed_envelope_digest_hex,
                 config_revision, tunables_json, updated_by, audit_reason, updated_at_ms
             ) VALUES ('ds-r11-rb', 1, ?1, 1, ?2, 'op', 'pre-enrollment operator settings', ?3)",
            params![
                eff.allowed_envelope_digest_hex,
                serde_json::to_string(&pre_enroll_applied).unwrap(),
                now_ms
            ],
        )
        .unwrap();

        // Rev 1: Tier-1 applies a non-empty override (`compaction_target_pack_bytes = 64 MiB`).
        let tuned_tier1 = DatasetTier1Tunables {
            compaction_target_pack_bytes: Some(64 * 1024 * 1024),
            read_preference: Some(vec!["gdrive-r11".to_owned()]),
            ..Default::default()
        };
        let tuned_cfg = Tier1ScopeConfig::Dataset(tuned_tier1.clone());
        let (tuned_json, tuned_digest) = tuned_cfg.canonical_json_and_digest().unwrap();
        let tuned_applied =
            merge_tier1_dataset_into_applied(&pre_enroll_applied, &eff, &tuned_tier1);
        validate_applied_tunables_against_policy(&eff, &tuned_applied)
            .expect("tuned applied valid");

        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r11-a1', 'b-r11-a1', 'req-r11-a1', 'apply', 'dataset', 'ds-r11-rb',
                       0, 1, ?1, ?2, 'tuner', 'apply 64m compaction target', NULL, 0, ?3, ?4)",
            params![baseline_json, tuned_json, now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "UPDATE dataset_tunable_configs
                SET config_revision = 2, tunables_json = ?1, updated_by = 'tuner',
                    audit_reason = 'apply 64m compaction target', updated_at_ms = ?2
              WHERE dataset_id = 'ds-r11-rb'",
            params![serde_json::to_string(&tuned_applied).unwrap(), now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_scopes (
                 scope_kind, scope_id, config_revision,
                 active_tunables_json, active_digest_hex,
                 lkg_revision, lkg_tunables_json, lkg_digest_hex,
                 baseline_tunables_json, baseline_digest_hex,
                 policy_activation_seq, policy_envelope_digest_hex,
                 lkg_policy_activation_seq, lkg_policy_envelope_digest_hex,
                 baseline_policy_activation_seq, baseline_policy_envelope_digest_hex,
                 synced_tunable_revision, observation_started_at_ms,
                 last_applied_at_ms, last_applied_by, last_bundle_id, updated_at_ms
             ) VALUES ('dataset', 'ds-r11-rb', 1, ?1, ?2, 0, ?3, ?4, ?3, ?4, 1, ?5, 1, ?5, 1, ?5, 2,
                       CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                       ?6, 'tuner', 'b-r11-a1', ?6)",
            params![
                tuned_json,
                tuned_digest,
                baseline_json,
                baseline_digest,
                eff.allowed_envelope_digest_hex,
                now_ms
            ],
        )
        .unwrap();

        // Advance observation clock past 15m and promote non-empty 64 MiB config to LKG (rev 2).
        let guard_sql: String = db
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type='trigger' AND name='tier1_tuning_scopes_guard_update'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        db.execute_batch("DROP TRIGGER tier1_tuning_scopes_guard_update;")
            .unwrap();
        db.execute(
            "UPDATE tier1_tuning_scopes SET observation_started_at_ms = ?1
              WHERE scope_kind = 'dataset' AND scope_id = 'ds-r11-rb'",
            params![now_ms - 1_000_000],
        )
        .unwrap();
        db.execute_batch(&guard_sql).unwrap();

        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r11-p2', 'b-r11-p2', 'req-r11-p2', 'promote_lkg', 'dataset', 'ds-r11-rb',
                       1, 2, ?1, ?1, 'tuner', 'promote 64m lkg', NULL, 0, ?2, ?3)",
            params![tuned_json, now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "UPDATE tier1_tuning_scopes
                SET config_revision = 2, lkg_revision = 2,
                    lkg_tunables_json = ?1, lkg_digest_hex = ?2,
                    last_bundle_id = 'b-r11-p2', updated_at_ms = ?3
              WHERE scope_kind = 'dataset' AND scope_id = 'ds-r11-rb'",
            params![tuned_json, tuned_digest, now_ms],
        )
        .expect("promote non-empty dataset LKG");

        // Operator freezes Tier-1 tuning (freeze_epoch 0 -> 1, frozen = 1).
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r11-frz', 'b-r11-frz', 'req-r11-frz', 'freeze', 'system', 'freeze',
                       0, 1, '{\"frozen\":false}', '{\"frozen\":true}',
                       'control-api-token', 'emergency freeze before baseline reset', NULL, 1, ?1, ?2)",
            params![now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "UPDATE tier1_tuning_freeze_state
                SET frozen = 1, freeze_epoch = 1, updated_by = 'control-api-token',
                    audit_reason = 'emergency freeze before baseline reset', updated_at_ms = ?1
              WHERE singleton = 1 AND freeze_epoch = 0",
            params![now_ms],
        )
        .unwrap();

        // While frozen with promoted non-empty LKG, operator executes `reset_baseline` (rev 2 -> 3),
        // restoring pre-enrollment baseline into BOTH active AND LKG while preserving unrelated
        // operator settings in `dataset_tunable_configs`!
        let reset_applied =
            merge_tier1_dataset_into_applied(&tuned_applied, &eff, &pre_enroll_tier1);
        validate_applied_tunables_against_policy(&eff, &reset_applied)
            .expect("reset applied valid");
        assert_eq!(reset_applied, pre_enroll_applied);
        assert_eq!(reset_applied.quota_weight, Some(42));
        assert_eq!(reset_applied.warm_cache_ttl_ms, Some(2_400_000));
        assert_eq!(
            reset_applied
                .ingest_flush
                .as_ref()
                .map(|f| f.max_flush_age_ms),
            Some(240_000)
        );
        assert_eq!(reset_applied.compaction_target_pack_bytes, None);
        assert_eq!(
            reset_applied.read_preference,
            Some(vec!["gdrive-r11".to_owned()])
        );

        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r11-rst', 'b-r11-rst', 'req-r11-rst', 'reset_baseline', 'dataset', 'ds-r11-rb',
                       2, 3, ?1, ?2, 'control-api-token', 'operator untuned baseline reset while frozen', NULL, 1, ?3, ?4)",
            params![tuned_json, baseline_json, now_ms, exp_ms],
        )
        .expect("reset_baseline audit insert succeeds while frozen");
        db.execute(
            "UPDATE dataset_tunable_configs
                SET config_revision = 3, tunables_json = ?1, updated_by = 'control-api-token',
                    audit_reason = 'operator untuned baseline reset while frozen', updated_at_ms = ?2
              WHERE dataset_id = 'ds-r11-rb'",
            params![serde_json::to_string(&reset_applied).unwrap(), now_ms],
        )
        .unwrap();
        // Attempting to tamper with immutable `baseline_tunables_json` MUST abort!
        assert!(
            db.execute(
                "UPDATE tier1_tuning_scopes
                    SET config_revision = 3,
                        active_tunables_json = ?1, active_digest_hex = ?2,
                        lkg_revision = 3, lkg_tunables_json = ?1, lkg_digest_hex = ?2,
                        baseline_tunables_json = ?3,
                        synced_tunable_revision = 3,
                        observation_started_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                        last_bundle_id = 'b-r11-rst', updated_at_ms = ?4
                  WHERE scope_kind = 'dataset' AND scope_id = 'ds-r11-rb'",
                params![baseline_json, baseline_digest, tuned_json, now_ms],
            )
            .is_err(),
            "baseline_tunables_json must remain immutable"
        );
        db.execute(
            "UPDATE tier1_tuning_scopes
                SET config_revision = 3,
                    active_tunables_json = ?1, active_digest_hex = ?2,
                    lkg_revision = 3, lkg_tunables_json = ?1, lkg_digest_hex = ?2,
                    synced_tunable_revision = 3,
                    observation_started_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                    last_bundle_id = 'b-r11-rst', updated_at_ms = ?3
              WHERE scope_kind = 'dataset' AND scope_id = 'ds-r11-rb'",
            params![baseline_json, baseline_digest, now_ms],
        )
        .expect("R11-H4: reset_baseline must succeed while frozen and reset both active and LKG");

        let (stored_active, stored_lkg, stored_lkg_rev): (String, String, i64) = db
            .query_row(
                "SELECT active_tunables_json, lkg_tunables_json, lkg_revision
                   FROM tier1_tuning_scopes
                  WHERE scope_kind = 'dataset' AND scope_id = 'ds-r11-rb'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(stored_active, baseline_json);
        assert_eq!(stored_lkg, baseline_json);
        assert_eq!(stored_lkg_rev, 3);
    }

    #[expect(
        clippy::too_many_lines,
        reason = "full-schema R11-M9, R11-H2, R11-M1, and R11-H5 migration and atomic ledger guard regression"
    )]
    #[test]
    fn r11_nonpositive_rowid_migration_pinned_upload_grant_and_legacy_only_issuer_pin() {
        use p256::ecdsa::SigningKey;
        use rusqlite::{Connection, params};
        use std::fs;
        use std::path::Path;

        // 1. R11-M9: Apply migrations 0001..0121 FIRST, insert pre-existing v2_write_attempts rows
        //    with explicit `rowid = -1` and `rowid = 0`, then apply Migration 0122!
        let db = Connection::open_in_memory().unwrap();
        let migrations_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
        let mut files: Vec<_> = fs::read_dir(&migrations_dir)
            .unwrap()
            .filter_map(std::result::Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "sql"))
            .collect();
        files.sort();
        let (pre_0122, from_0122): (Vec<_>, Vec<_>) = files
            .into_iter()
            .partition(|p| p.file_name().and_then(|n| n.to_str()).unwrap() < "0122_");
        for path in &pre_0122 {
            db.execute_batch(&fs::read_to_string(path).unwrap())
                .unwrap();
        }
        let now_ms = sqlite_live_now_ms();
        let up_dl = now_ms + 300_000;
        let pub_dl = now_ms + 600_000;
        let late_end = now_ms + 900_000;
        let plan_hex = "b".repeat(64);

        // Seed pre-migration attempts with explicit non-positive rowids (-1 and 0).
        db.execute(
            "INSERT INTO v2_write_attempts (
                 rowid, attempt_id, attempt_kind, dataset_id, generation_seq, winner_scope_id,
                 logical_object_id, repair_seq, plan_binding_digest_hex, bucket, physical_key,
                 incarnation_id, state, created_at_ms, upload_deadline_ms,
                 publication_deadline_ms, late_write_window_ends_at_ms
             ) VALUES (-1, 'att-neg-1', 'crypto_seal_encrypt', 'ds-m9', 1, 'r2',
                       'pack-m9-0', 0, ?1, 'bkt-ct', 'v2/datasets/ds-m9/ciphertext/g00000001/attempts/att-neg-1/p.enc',
                       'inc-m9-0', 'live_uploading', ?2, ?3, ?4, ?5)",
            params![plan_hex, now_ms, up_dl, pub_dl, late_end],
        )
        .unwrap();
        db.execute(
            "INSERT INTO v2_write_attempts (
                 rowid, attempt_id, attempt_kind, dataset_id, generation_seq, winner_scope_id,
                 logical_object_id, repair_seq, plan_binding_digest_hex, bucket, physical_key,
                 incarnation_id, state, created_at_ms, upload_deadline_ms,
                 publication_deadline_ms, late_write_window_ends_at_ms
             ) VALUES (0, 'att-zero', 'crypto_seal_encrypt', 'ds-m9', 1, 'r2',
                       'pack-m9-1', 0, ?1, 'bkt-ct', 'v2/datasets/ds-m9/ciphertext/g00000001/attempts/att-zero/p.enc',
                       'inc-m9-1', 'live_uploading', ?2, ?3, ?4, ?5)",
            params![plan_hex, now_ms, up_dl, pub_dl, late_end],
        )
        .unwrap();

        // Apply Migration 0122 (and any later migrations) — MUST remap rowids <= 0 to positive rowids!
        for path in &from_0122 {
            db.execute_batch(&fs::read_to_string(path).unwrap())
                .unwrap_or_else(|e| panic!("migration {} failed: {e}", path.display()));
        }
        let min_rowid: i64 = db
            .query_row("SELECT MIN(rowid) FROM v2_write_attempts", [], |r| r.get(0))
            .unwrap();
        assert!(
            min_rowid >= 1,
            "R11-M9: Migration 0122 must remap all pre-existing rowid <= 0 rows to positive rowids, got min={min_rowid}"
        );

        // Ordinary insert omitting rowid MUST SUCCEED (no false 409 from unassigned NEW.rowid = -1)!
        db.execute(
            "INSERT INTO v2_write_attempts (
                 attempt_id, attempt_kind, dataset_id, generation_seq, winner_scope_id,
                 logical_object_id, repair_seq, plan_binding_digest_hex, bucket, physical_key,
                 incarnation_id, state, created_at_ms, upload_deadline_ms,
                 publication_deadline_ms, late_write_window_ends_at_ms, grant_ledger_epoch
             ) VALUES ('att-fresh-ord', 'sink_copy_verify', 'ds-m9', 1, 'aliyun-m9',
                       'pack-m9-2', 0, ?1, 'aliyun-m9', 'carrack-v2-pack-m9-2.enc',
                       'inc-m9-2', 'live_uploading', ?2, ?3, ?4, ?5, 1)",
            params![plan_hex, now_ms, up_dl, pub_dl, late_end],
        )
        .expect("R11-M9: ordinary insert omitting rowid must succeed cleanly");

        // Explicit non-positive rowid (-1 or 0) MUST abort in AFTER INSERT trigger!
        for bad_rid in [-1_i64, 0_i64] {
            let err = db
                .execute(
                    "INSERT OR REPLACE INTO v2_write_attempts (
                         rowid, attempt_id, attempt_kind, dataset_id, generation_seq, winner_scope_id,
                         logical_object_id, repair_seq, plan_binding_digest_hex, bucket, physical_key,
                         incarnation_id, state, created_at_ms, upload_deadline_ms,
                         publication_deadline_ms, late_write_window_ends_at_ms, grant_ledger_epoch
                     ) VALUES (?1, 'att-bad-rid', 'crypto_seal_encrypt', 'ds-m9', 1, 'r2',
                               'pack-m9-bad', 0, ?2, 'bkt-ct', 'v2/datasets/ds-m9/ciphertext/g00000001/attempts/att-bad-rid/p.enc',
                               'inc-m9-bad', 'live_uploading', ?3, ?4, ?5, ?6, 1)",
                    params![bad_rid, plan_hex, now_ms, up_dl, pub_dl, late_end],
                )
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("v2_write_attempts requires positive rowid"),
                "explicit rowid={bad_rid} must abort: {err}"
            );
        }

        // INSERT OR REPLACE colliding on existing positive rowid MUST abort under BOTH recursive_triggers OFF and ON!
        for pragma in [
            "PRAGMA recursive_triggers = OFF;",
            "PRAGMA recursive_triggers = ON;",
        ] {
            db.execute_batch(pragma).unwrap();
            let err = db
                .execute(
                    "INSERT OR REPLACE INTO v2_write_attempts (
                         rowid, attempt_id, attempt_kind, dataset_id, generation_seq, winner_scope_id,
                         logical_object_id, repair_seq, plan_binding_digest_hex, bucket, physical_key,
                         incarnation_id, state, created_at_ms, upload_deadline_ms,
                         publication_deadline_ms, late_write_window_ends_at_ms, grant_ledger_epoch
                     ) VALUES (?1, 'att-rid-collide', 'crypto_seal_encrypt', 'ds-m9', 1, 'r2',
                               'pack-m9-c', 0, ?2, 'bkt-ct', 'v2/datasets/ds-m9/ciphertext/g00000001/attempts/att-rid-collide/p.enc',
                               'inc-m9-c', 'live_uploading', ?3, ?4, ?5, ?6, 1)",
                    params![min_rowid, plan_hex, now_ms, up_dl, pub_dl, late_end],
                )
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("attempt_already_exists_cannot_replace"),
                "positive rowid replace must abort under {pragma}: {err}"
            );
        }

        // 2. R11-H5: Verify base DB starts in `legacy_only` with NULL issuer pin, and
        //    `legacy_only -> legacy_only` transition pins the P-256 issuer while preserving mode!
        let (init_mode, init_epoch, init_pin): (String, i64, Option<String>) = db
            .query_row(
                "SELECT mode, cutover_epoch, attestation_issuer_pubkey_hex
                   FROM crypto_keyring_cutover_state WHERE singleton = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(init_mode, "legacy_only");
        assert_eq!(init_epoch, 0);
        assert!(init_pin.is_none());
        let issuer_sk = SigningKey::from_slice(&[0x44_u8; 32]).unwrap();
        let issuer_pk_hex = hex::encode(issuer_sk.verifying_key().to_sec1_point(true).as_bytes());
        db.execute(
            "UPDATE crypto_keyring_cutover_state
                SET mode = 'legacy_only',
                    cutover_epoch = 1,
                    attestation_issuer_pubkey_hex = ?1,
                    updated_at_ms = ?2
              WHERE singleton = 1 AND cutover_epoch = 0",
            params![issuer_pk_hex, now_ms],
        )
        .expect("R11-H5: legacy_only -> legacy_only issuer pinning must succeed");

        // 3. R11-H2 + R11-M1: Pinned `cf_upload_grant_id` ignores higher-revision restore grant,
        //    aborts on `reauthorization_required`, and full-readback Aliyun grant insert aborts
        //    on concurrent first dataset policy activation (observed absence -> present)!
        db.execute(
            "INSERT INTO executors (
                 executor_id, name, kind, provider, source_region, failure_domain,
                 generation, status, capabilities_digest_hex, last_observed_at_ms,
                 created_at_ms, updated_at_ms
             ) VALUES ('hawk-m9', 'hawk-m9', 'hawk', 'hawk', 'ap', 'fd1', 1, 'ready', ?1, ?2, ?2, ?2)",
            params![plan_hex, now_ms],
        )
        .unwrap();
        let ali_tags = r#"{"cf_provider_kind":"aliyun_drive","cf_drive_id":"d1","cf_root_folder_id":"r1","cf_object_prefix":"carrack-v2-","cf_upload_grant_id":"grant-upload-ali"}"#;
        db.execute(
            "INSERT INTO v2_archive_sink_inventory (
                 sink_id, observed_by_executor_id, observed_by_executor_generation,
                 account_id, physical_destination_key, endpoint_generation,
                 capability_revision, authority_class, transport_class, failure_domain,
                 is_non_deletable_or_local, uses_managed_third_party_issuer,
                 carrenc1_supported, max_encoded_pack_bytes, status, tags_json,
                 observed_at_ms, observation_ttl_ms, activated_by, activated_at_ms,
                 updated_at_ms, circuit_state
             ) VALUES (
                 'aliyun-m9', 'hawk-m9', 1, 'acct-ali-m9', 'aliyun:m9', 'eg-1', ?1,
                 'authoritative_backup', 'cloud_api', 'fd-ali', 0, 0, 1, 67108864,
                 'observed', ?2, ?3, 3600000, NULL, NULL, ?3, 'healthy'
             )",
            params![plan_hex, ali_tags, now_ms],
        )
        .unwrap();
        db.execute(
            "UPDATE v2_archive_sink_inventory
                SET status = 'active', activated_by = 'op', activated_at_ms = ?1
              WHERE sink_id = 'aliyun-m9'",
            params![now_ms],
        )
        .unwrap();
        // Insert BOTH enrolled upload grant (rev 2) AND a higher-revision restore grant (rev 99)!
        db.execute(
            "INSERT INTO credential_health (
                 grant_id, sink_id, observed_by_executor_id, observed_by_executor_generation,
                 grant_revision, account_id, endpoint_generation, auth_state,
                 last_probe_ok_at_ms, refresh_expires_at_ms, observer_seen_at_ms,
                 probe_max_age_ms, grant_count_on_client, volume_uuid_matched,
                 last_error_code, last_observation_request_id, updated_at_ms
             ) VALUES (
                 'grant-upload-ali', 'aliyun-m9', 'hawk-m9', 1, 2, 'acct-ali-m9', 'eg-1', 'healthy',
                 ?1, ?2, ?1, 300000, 1, 0, NULL, ?3, ?1
             ), (
                 'grant-restore-ali', 'aliyun-m9', 'hawk-m9', 1, 99, 'acct-ali-m9', 'eg-1', 'healthy',
                 ?1, ?2, ?1, 300000, 1, 0, NULL, ?4, ?1
             )",
            params![now_ms, now_ms + 3_600_000, "1".repeat(64), "2".repeat(64)],
        )
        .unwrap();
        // Flip enrolled upload grant to `reauthorization_required` -> conditioned insert MUST insert 0 rows!
        db.execute(
            "UPDATE credential_health
                SET auth_state = 'reauthorization_required',
                    observer_seen_at_ms = ?2,
                    last_observation_request_id = ?1,
                    updated_at_ms = ?2
              WHERE grant_id = 'grant-upload-ali'",
            params!["3".repeat(64), now_ms + 1],
        )
        .unwrap();
        let reauth_rows = db
            .execute(
                "INSERT INTO v2_attempt_grants (
                     attempt_id, grant_operation, grant_schema_version,
                     attempt_grant_digest_hex, credential_grant_id, credential_grant_revision,
                     issued_at_ms, grant_expires_at_ms, expires_at_ms
                 )
                 SELECT 'att-fresh-ord', 'sink_copy_verify', 2, ?1, 'grant-upload-ali', 2, ?2, ?3, ?4
                  WHERE EXISTS (
                            SELECT 1 FROM credential_health h
                             WHERE h.grant_id = 'grant-upload-ali'
                               AND h.sink_id = 'aliyun-m9'
                               AND h.account_id = 'acct-ali-m9'
                               AND h.endpoint_generation = 'eg-1'
                               AND h.grant_revision = 2
                               AND h.auth_state = 'healthy'
                               AND h.last_probe_ok_at_ms IS NOT NULL
                               AND h.last_probe_ok_at_ms + h.probe_max_age_ms
                                   > MAX(?2, CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER))
                               AND h.observer_seen_at_ms + h.probe_max_age_ms
                                   > MAX(?2, CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER))
                               AND (
                                   h.refresh_expires_at_ms IS NULL
                                   OR h.refresh_expires_at_ms
                                       > MAX(?2, CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER))
                               )
                        )
                    AND NOT EXISTS (
                            SELECT 1 FROM dataset_policy_activations act
                             WHERE act.dataset_id = 'ds-m9'
                        )",
                params!["4".repeat(64), now_ms, now_ms + 60_000, late_end + 86_400_000],
            )
            .unwrap();
        assert_eq!(
            reauth_rows, 0,
            "R11-H2: concurrent flip to reauthorization_required must abort conditioned sink grant insert"
        );
        // Restore enrolled grant healthy (rev 3) and assert rev 2 predicate still aborts while rev 3 succeeds!
        db.execute(
            "UPDATE credential_health
                SET grant_revision = 3,
                    auth_state = 'healthy',
                    last_probe_ok_at_ms = ?2,
                    observer_seen_at_ms = ?2,
                    last_observation_request_id = ?1,
                    updated_at_ms = ?2
              WHERE grant_id = 'grant-upload-ali'",
            params!["5".repeat(64), now_ms + 2],
        )
        .unwrap();
        let stale_rev_rows = db
            .execute(
                "INSERT INTO v2_attempt_grants (
                     attempt_id, grant_operation, grant_schema_version,
                     attempt_grant_digest_hex, credential_grant_id, credential_grant_revision,
                     issued_at_ms, grant_expires_at_ms, expires_at_ms
                 )
                 SELECT 'att-fresh-ord', 'sink_copy_verify', 2, ?1, 'grant-upload-ali', 2, ?2, ?3, ?4
                  WHERE EXISTS (
                            SELECT 1 FROM credential_health h
                             WHERE h.grant_id = 'grant-upload-ali'
                               AND h.sink_id = 'aliyun-m9'
                               AND h.account_id = 'acct-ali-m9'
                               AND h.endpoint_generation = 'eg-1'
                               AND h.grant_revision = 2
                               AND h.auth_state = 'healthy'
                        )",
                params![
                    "4".repeat(64),
                    now_ms,
                    now_ms + 60_000,
                    late_end + 86_400_000
                ],
            )
            .unwrap();
        assert_eq!(
            stale_rev_rows, 0,
            "R11-H2: stale grant_revision predicate must abort conditioned sink grant insert"
        );
        let ok_rows = db
            .execute(
                "INSERT INTO v2_attempt_grants (
                     attempt_id, grant_operation, grant_schema_version,
                     attempt_grant_digest_hex, credential_grant_id, credential_grant_revision,
                     issued_at_ms, grant_expires_at_ms, expires_at_ms
                 )
                 SELECT 'att-fresh-ord', 'sink_copy_verify', 2, ?1, 'grant-upload-ali', 3, ?2, ?3, ?4
                  WHERE EXISTS (
                            SELECT 1 FROM credential_health h
                             WHERE h.grant_id = 'grant-upload-ali'
                               AND h.sink_id = 'aliyun-m9'
                               AND h.account_id = 'acct-ali-m9'
                               AND h.endpoint_generation = 'eg-1'
                               AND h.grant_revision = 3
                               AND h.auth_state = 'healthy'
                               AND h.last_probe_ok_at_ms IS NOT NULL
                               AND h.last_probe_ok_at_ms + h.probe_max_age_ms
                                   > MAX(?2, CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER))
                               AND h.observer_seen_at_ms + h.probe_max_age_ms
                                   > MAX(?2, CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER))
                               AND (
                                   h.refresh_expires_at_ms IS NULL
                                   OR h.refresh_expires_at_ms
                                       > MAX(?2, CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER))
                               )
                        )
                    AND NOT EXISTS (
                            SELECT 1 FROM dataset_policy_activations act
                             WHERE act.dataset_id = 'ds-m9'
                        )",
                params!["4".repeat(64), now_ms, now_ms + 60_000, late_end + 86_400_000],
            )
            .unwrap();
        assert_eq!(
            ok_rows, 1,
            "R11-H2 + R11-M1: healthy pinned upload grant at exact rev 3 with absent policy head must commit"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive R12 unit and full-schema SQLite regression covering R12-H1, R12-H2, R12-M2, R12-M3, R12-M4, R12-M6, R12-M9, and R12-L1"
    )]
    fn r12_boundary_guards_recovery_and_overflow_safe_rowid_migration() {
        use carrack_backup_contract::ai_tuning::{
            DatasetTier1Tunables, SinkTier1Tunables, Tier1ScopeConfig, Tier1ScopeKind,
        };
        use carrack_backup_contract::dataset_policy::{
            ArchiveLifecycleMode, BackupPlacementPolicy, CompactionTargetPolicy,
            CostGuardrailsPolicy, CostOverBudgetAction, DATASET_POLICY_PRESET_SCHEMA,
            DATASET_SPEC_SCHEMA, DatasetPolicyOverrides, DatasetPolicyPreset,
            DatasetPolicyTemplate, DatasetSpec, EncryptionMode, FreshnessAlertTier,
            FreshnessSloPolicy, IngestFlushPolicy, IngestMode, LegDirection, PackFormat,
            PackingPolicy, PinnedPresetRef, PriorityClass, QuotaSharePolicy, Replayability,
            SchedulingPolicy, ScrubPolicy, SinkAuthorityClass, SinkInventoryEntry,
            SinkTransportClass, SloCostPolicy, StagingRetentionPolicy, TopologyLegPolicy,
            TunableEnvelopeBounds, TunableRangeU16, TunableRangeU32, TunableRangeU64,
            compile_effective_dataset_policy, compile_preset_digest,
            compute_approved_destinations_digest,
        };
        use p256::ecdsa::SigningKey;
        use rusqlite::{Connection, params};
        use std::fs;
        use std::path::Path;

        // 1. R12-L1: Pre-0122 migration with BOTH `rowid = 0` AND `rowid = i64::MAX` MUST succeed
        //    with ZERO integer overflow, preserving `i64::MAX` and remapping `0 -> 1`!
        let db = Connection::open_in_memory().unwrap();
        let migrations_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
        let mut files: Vec<_> = fs::read_dir(&migrations_dir)
            .unwrap()
            .filter_map(std::result::Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "sql"))
            .collect();
        files.sort();
        let (pre_0122, from_0122): (Vec<_>, Vec<_>) = files
            .into_iter()
            .partition(|p| p.file_name().and_then(|n| n.to_str()).unwrap() < "0122_");
        for path in &pre_0122 {
            db.execute_batch(&fs::read_to_string(path).unwrap())
                .unwrap();
        }
        let mut now_ms = sqlite_live_now_ms();
        let up_dl = now_ms + 300_000;
        let pub_dl = now_ms + 600_000;
        let late_end = now_ms + 900_000;
        let plan_hex = "a".repeat(64);
        db.execute(
            "INSERT INTO v2_write_attempts (
                 rowid, attempt_id, attempt_kind, dataset_id, generation_seq, winner_scope_id,
                 logical_object_id, repair_seq, plan_binding_digest_hex, bucket, physical_key,
                 incarnation_id, state, created_at_ms, upload_deadline_ms,
                 publication_deadline_ms, late_write_window_ends_at_ms
             ) VALUES
                 (0, 'att-r12-zero', 'client_staging_upload', 'ds-r12', 1, 'r2', 'pack-z', 0, ?1, 'bkt', 'v2/datasets/ds-r12/attempts/att-r12-zero/z.carrpk', 'inc-z', 'live_uploading', ?2, ?3, ?4, ?5),
                 (9223372036854775807, 'att-r12-max', 'client_staging_upload', 'ds-r12', 1, 'r2', 'pack-m', 0, ?1, 'bkt', 'v2/datasets/ds-r12/attempts/att-r12-max/m.carrpk', 'inc-m', 'live_uploading', ?2, ?3, ?4, ?5)",
            params![plan_hex, now_ms, up_dl, pub_dl, late_end],
        )
        .unwrap();

        // Also seed a pre-0122 malformed off-curve 66-hex issuer pubkey for R12-M6 before applying 0122!
        let malformed_off_curve =
            "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        db.execute(
            "UPDATE crypto_keyring_cutover_state
                SET mode = 'cutover_fenced',
                    cutover_epoch = 1,
                    attestation_issuer_pubkey_hex = ?1,
                    updated_at_ms = ?2
              WHERE singleton = 1 AND cutover_epoch = 0",
            params![malformed_off_curve, now_ms],
        )
        .unwrap();

        for path in &from_0122 {
            db.execute_batch(&fs::read_to_string(path).unwrap())
                .expect("R12-L1: Migration 0122 must succeed without overflow when rowid=0 and rowid=i64::MAX coexist");
        }
        let zero_remapped: i64 = db
            .query_row(
                "SELECT rowid FROM v2_write_attempts WHERE attempt_id = 'att-r12-zero'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let max_preserved: i64 = db
            .query_row(
                "SELECT rowid FROM v2_write_attempts WHERE attempt_id = 'att-r12-max'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            zero_remapped, 1,
            "R12-L1: rowid=0 must remap to positive gap 1"
        );
        assert_eq!(
            max_preserved,
            i64::MAX,
            "R12-L1: existing i64::MAX rowid must remain intact"
        );

        // 2. R12-M6: Malformed legacy issuer recovery requires mode preservation, explicit resolved
        //    control_alerts audit, zero attested keys under old pin, and zero crypto_seal_encrypt grants.
        let repair_signer_one = SigningKey::from_slice(&[0x51_u8; 32]).unwrap();
        let repair_pubkey_one = hex::encode(
            repair_signer_one
                .verifying_key()
                .to_sec1_point(true)
                .as_bytes(),
        );
        let repair_signer_two = SigningKey::from_slice(&[0x52_u8; 32]).unwrap();
        let repair_pubkey_two = hex::encode(
            repair_signer_two
                .verifying_key()
                .to_sec1_point(true)
                .as_bytes(),
        );
        // R13-H2: `INSERT OR REPLACE` against `crypto_keyring_cutover_state` MUST ABORT under
        // BOTH `recursive_triggers = OFF` and `ON` so the singleton can never be reset outside FSM!
        for rec in ["OFF", "ON"] {
            db.execute_batch(&format!("PRAGMA recursive_triggers = {rec};"))
                .unwrap();
            let replace_err = db
                .execute(
                    "INSERT OR REPLACE INTO crypto_keyring_cutover_state (
                         singleton, mode, cutover_epoch, attestation_issuer_pubkey_hex,
                         rebind_verified_at_ms, rebound_legacy_key_count,
                         rebound_key_id_set_digest_hex, updated_at_ms
                     ) VALUES (1, 'legacy_only', 0, NULL, NULL, 0, NULL, ?1)",
                    params![now_ms],
                )
                .unwrap_err()
                .to_string();
            assert!(
                replace_err.contains("singleton already exists"),
                "R13-H2 ({rec}): unexpected error {replace_err}"
            );
        }
        db.execute_batch("PRAGMA recursive_triggers = OFF;")
            .unwrap();

        // Without out-of-band authorization in `crypto_keyring_issuer_recovery_authorizations` -> MUST ABORT!
        assert!(
            db.execute(
                "UPDATE crypto_keyring_cutover_state
                    SET mode = 'cutover_fenced', cutover_epoch = 2,
                        attestation_issuer_pubkey_hex = ?1, updated_at_ms = ?2
                  WHERE singleton = 1 AND cutover_epoch = 1",
                params![repair_pubkey_one, now_ms],
            )
            .is_err(),
            "R12-M6 + R13-H3: replacing issuer without out-of-band recovery authorization must abort"
        );
        // R13-H3: Even WITH a resolved `control_alerts` row, issuer replacement MUST STILL ABORT!
        let dedupe_key = format!(
            "keyring_malformed_issuer_recovery:1:{malformed_off_curve}->{repair_pubkey_one}"
        );
        db.execute(
            "INSERT INTO control_alerts (
                 alert_id, alert_kind, severity, resource_kind, resource_id,
                 resource_generation, resource_revision, dedupe_key, state,
                 detail_json, first_observed_at_ms, last_observed_at_ms,
                 acknowledged_at_ms, acknowledged_by, acknowledgement_reason, resolved_at_ms
             ) VALUES (
                 'alert-r12-m6', 'crypto_keyring_malformed_issuer_recovered', 'warning',
                 'crypto_keyring_cutover', 'singleton', NULL, 2, ?1, 'resolved',
                 '{}', ?2, ?2, NULL, NULL, NULL, ?2
             )",
            params![dedupe_key, now_ms],
        )
        .unwrap();
        assert!(
            db.execute(
                "UPDATE crypto_keyring_cutover_state
                    SET mode = 'cutover_fenced', cutover_epoch = 2,
                        attestation_issuer_pubkey_hex = ?1, updated_at_ms = ?2
                  WHERE singleton = 1 AND cutover_epoch = 1",
                params![repair_pubkey_one, now_ms],
            )
            .is_err(),
            "R13-H3: resolved control_alerts row alone must NEVER unlock issuer replacement"
        );
        // Expired out-of-band recovery approval MUST ABORT on insert against D1 live clock!
        assert!(
            db.execute(
                "INSERT INTO crypto_keyring_issuer_recovery_authorizations (
                     approval_ref, expected_cutover_epoch, malformed_issuer_pubkey_hex,
                     replacement_issuer_pubkey_hex, approved_by, audit_reason,
                     approved_at_ms, expires_at_ms
                 ) VALUES (
                     'kr-rec-expired', 1, ?1, ?2, 'cardea:human:op',
                     'expired malformed issuer recovery approval', ?3, ?4
                 )",
                params![
                    malformed_off_curve,
                    repair_pubkey_one,
                    now_ms - 60_000,
                    now_ms - 1_000
                ],
            )
            .is_err(),
            "R13-H3: expired malformed issuer recovery approval must abort"
        );
        // Valid live unexpired out-of-band recovery approval SUCCEEDS and is append-only/immutable!
        db.execute(
            "INSERT INTO crypto_keyring_issuer_recovery_authorizations (
                 approval_ref, expected_cutover_epoch, malformed_issuer_pubkey_hex,
                 replacement_issuer_pubkey_hex, approved_by, audit_reason,
                 approved_at_ms, expires_at_ms
             ) VALUES (
                 'kr-rec-1', 1, ?1, ?2, 'cardea:human:op',
                 'approved recovery of malformed off-curve legacy issuer pin', ?3, ?4
             )",
            params![
                malformed_off_curve,
                repair_pubkey_one,
                now_ms,
                now_ms + 900_000
            ],
        )
        .expect("R13-H3: live recovery authorization insert must succeed");
        assert!(
            db.execute(
                "INSERT OR REPLACE INTO crypto_keyring_issuer_recovery_authorizations (
                     approval_ref, expected_cutover_epoch, malformed_issuer_pubkey_hex,
                     replacement_issuer_pubkey_hex, approved_by, audit_reason,
                     approved_at_ms, expires_at_ms
                 ) VALUES (
                     'kr-rec-1', 1, ?1, ?2, 'cardea:human:op',
                     'attempt overwrite approval', ?3, ?4
                 )",
                params![
                    malformed_off_curve,
                    repair_pubkey_two,
                    now_ms,
                    now_ms + 900_000
                ],
            )
            .is_err(),
            "R13-H3: Class C recovery authorization table must block INSERT OR REPLACE"
        );
        assert!(
            db.execute(
                "UPDATE crypto_keyring_issuer_recovery_authorizations SET approved_by = 'other' WHERE approval_ref = 'kr-rec-1'",
                [],
            )
            .is_err(),
            "R13-H3: Class C recovery authorization table must block UPDATE"
        );
        assert!(
            db.execute(
                "DELETE FROM crypto_keyring_issuer_recovery_authorizations WHERE approval_ref = 'kr-rec-1'",
                [],
            )
            .is_err(),
            "R13-H3: Class C recovery authorization table must block DELETE"
        );
        // Changing mode during recovery (`cutover_fenced -> legacy_only`) MUST ABORT!
        assert!(
            db.execute(
                "UPDATE crypto_keyring_cutover_state
                    SET mode = 'legacy_only', cutover_epoch = 2,
                        attestation_issuer_pubkey_hex = ?1, updated_at_ms = ?2
                  WHERE singleton = 1 AND cutover_epoch = 1",
                params![repair_pubkey_one, now_ms],
            )
            .is_err(),
            "R12-M6: recovery must preserve current mode"
        );
        // Skipping epoch (`1 -> 3`) during recovery MUST ABORT (`cutover_epoch = OLD + 1` required)!
        assert!(
            db.execute(
                "UPDATE crypto_keyring_cutover_state
                    SET mode = 'cutover_fenced', cutover_epoch = 3,
                        attestation_issuer_pubkey_hex = ?1, updated_at_ms = ?2
                  WHERE singleton = 1 AND cutover_epoch = 1",
                params![repair_pubkey_one, now_ms],
            )
            .is_err(),
            "R13-H3: recovery must advance cutover_epoch by exactly +1"
        );
        // Mode-preserving out-of-band approved recovery SUCCEEDS!
        db.execute(
            "UPDATE crypto_keyring_cutover_state
                SET mode = 'cutover_fenced', cutover_epoch = 2,
                    attestation_issuer_pubkey_hex = ?1, updated_at_ms = ?2
              WHERE singleton = 1 AND cutover_epoch = 1",
            params![repair_pubkey_one, now_ms],
        )
        .expect("R12-M6 + R13-H3: mode-preserving approved malformed issuer recovery must succeed");
        // Once ANY post-0122 crypto_seal_encrypt grant exists, even minting a new recovery
        // authorization or updating cutover state MUST ABORT!
        db.execute(
            "INSERT INTO v2_write_attempts (
                 attempt_id, attempt_kind, dataset_id, generation_seq, winner_scope_id,
                 logical_object_id, repair_seq, plan_binding_digest_hex, bucket, physical_key,
                 incarnation_id, state, created_at_ms, upload_deadline_ms,
                 publication_deadline_ms, late_write_window_ends_at_ms, grant_ledger_epoch
             ) VALUES ('att-r12-c1', 'crypto_seal_encrypt', 'ds-r12', 1, 'r2', 'pack-c1', 0, ?1,
                       'bkt-ct', 'v2/datasets/ds-r12/attempts/att-r12-c1/p.enc', 'inc-c1',
                       'live_uploading', ?2, ?3, ?4, ?5, 1)",
            params![plan_hex, now_ms, up_dl, pub_dl, late_end],
        )
        .unwrap();
        db.execute(
            "INSERT INTO v2_attempt_grants (
                 attempt_id, grant_operation, grant_schema_version, attempt_grant_digest_hex,
                 credential_grant_id, credential_grant_revision, issued_at_ms, grant_expires_at_ms, expires_at_ms
             ) VALUES ('att-r12-c1', 'crypto_seal_encrypt', 1, ?1, NULL, NULL, ?2, ?3, ?4)",
            params!["1".repeat(64), now_ms, now_ms + 60_000, late_end + 86_400_000],
        )
        .unwrap();
        assert!(
            db.execute(
                "INSERT INTO crypto_keyring_issuer_recovery_authorizations (
                     approval_ref, expected_cutover_epoch, malformed_issuer_pubkey_hex,
                     replacement_issuer_pubkey_hex, approved_by, audit_reason,
                     approved_at_ms, expires_at_ms
                 ) VALUES (
                     'kr-rec-after-seal', 2, ?1, ?2, 'cardea:human:op',
                     'must abort after seal grant issued', ?3, ?4
                 )",
                params![
                    repair_pubkey_one,
                    repair_pubkey_two,
                    now_ms,
                    now_ms + 900_000
                ],
            )
            .is_err(),
            "R13-H3: recovery authorization insert must abort once any crypto_seal_encrypt grant exists"
        );
        assert!(
            db.execute(
                "UPDATE crypto_keyring_cutover_state
                    SET mode = 'cutover_fenced', cutover_epoch = 3,
                        attestation_issuer_pubkey_hex = ?1, updated_at_ms = ?2
                  WHERE singleton = 1 AND cutover_epoch = 2",
                params![repair_pubkey_two, now_ms],
            )
            .is_err(),
            "R12-M6 + R13-H3: issuer replacement MUST abort once any crypto_seal_encrypt grant has been issued"
        );

        // 3. R12-H1: Approval-free transition enabling `drive_checksum_plus_envelope_verify` MUST ABORT in D1!
        db.execute(
            "INSERT INTO sources VALUES ('src-r12', 'src-r12', 'fixture', 'active', ?1, ?1)",
            params![now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO datasets (
                 dataset_id, source_id, name, source_region, sync_policy_json,
                 policy_generation, status, created_at_ms, updated_at_ms
             ) VALUES
                 ('ds-r12', 'src-r12', 'ds-r12', 'ap', '{}', 1, 'active', ?1, ?1),
                 ('ds-r12-noshard', 'src-r12', 'ds-r12-noshard', 'ap', '{}', 1, 'active', ?1, ?1)",
            params![now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO task_raw_retention_worker (
                 worker_id, lease_owner, lease_expires_at_ms, last_started_at_ms,
                 last_completed_at_ms, last_report_json
             ) VALUES ('raw-retention', 'cutover:r12', ?2, ?1, ?1, '{}')
             ON CONFLICT(worker_id) DO UPDATE SET
                 lease_owner = excluded.lease_owner,
                 lease_expires_at_ms = excluded.lease_expires_at_ms",
            params![now_ms, now_ms + 3_600_000],
        )
        .unwrap();
        let sinks = vec![
            SinkInventoryEntry {
                sink_id: "gdrive-r12".to_owned(),
                account_id: "acct-gd-r12".to_owned(),
                physical_destination_key: "gdrive:r12".to_owned(),
                endpoint_generation: "eg-1".to_owned(),
                capability_revision: plan_hex.clone(),
                authority_class: SinkAuthorityClass::AuthoritativeBackup,
                transport_class: SinkTransportClass::CloudApi,
                failure_domain: "fd-gd".to_owned(),
                is_non_deletable_or_local: false,
                uses_managed_third_party_issuer: false,
                carrenc1_supported: true,
                max_encoded_pack_bytes: 512 * 1024 * 1024,
                tags: BTreeMap::new(),
                active: true,
            },
            SinkInventoryEntry {
                sink_id: "aliyun-r12".to_owned(),
                account_id: "acct-ali-r12".to_owned(),
                physical_destination_key: "aliyun:r12".to_owned(),
                endpoint_generation: "eg-1".to_owned(),
                capability_revision: plan_hex.clone(),
                authority_class: SinkAuthorityClass::AuthoritativeBackup,
                transport_class: SinkTransportClass::CloudApi,
                failure_domain: "fd-ali".to_owned(),
                is_non_deletable_or_local: false,
                uses_managed_third_party_issuer: false,
                carrenc1_supported: true,
                max_encoded_pack_bytes: 512 * 1024 * 1024,
                tags: BTreeMap::new(),
                active: true,
            },
        ];
        db.execute(
            "INSERT INTO retention_holds VALUES
                 ('hold-ds-r12', 'dataset', 'ds-r12', 'V2 cutover hold', 'test', ?1, NULL, NULL),
                 ('hold-ds-r12-ns', 'dataset', 'ds-r12-noshard', 'V2 cutover hold', 'test', ?1, NULL, NULL)",
            params![now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO dataset_retention_owners VALUES
                 ('ds-r12', 'v2_quorum_controller', 'hold-ds-r12', 'cutover:r12', ?1, 'Cutover ds-r12'),
                 ('ds-r12-noshard', 'v2_quorum_controller', 'hold-ds-r12-ns', 'cutover:r12', ?1, 'Cutover ds-r12-noshard')",
            params![now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO dataset_identity_reservations VALUES
                 ('dataset_archive', '*', 'arch-r12', 'ds-r12', 'arch-r12', 'ds-r12', 1, 'v2_dataset_registry', ?1),
                 ('dataset_archive', '*', 'arch-r12-ns', 'ds-r12-noshard', 'arch-r12-ns', 'ds-r12-noshard', 1, 'v2_dataset_registry', ?1)",
            params![now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO catalogs (
                 catalog_id, dataset_id, source_bucket, source_scope_digest_hex,
                 policy_generation, active_generation, committed_sequence,
                 committed_state_root_hex, state, created_at_ms, updated_at_ms
             ) VALUES
                 ('cat-r12', 'ds-r12', 'src-b', ?1, 1, 1, 0, NULL, 'active', ?2, ?2),
                 ('cat-r12-ns', 'ds-r12-noshard', 'src-b', ?1, 1, 1, 0, NULL, 'active', ?2, ?2)",
            params![plan_hex, now_ms],
        )
        .unwrap();
        let make_policy_for = |ds_id: &str,
                               arch_id: &str,
                               cat_id: &str,
                               preset_rev: u64,
                               lookup_verify: bool,
                               max_target_bytes: u64| {
            let preset = DatasetPolicyPreset {
                schema: DATASET_POLICY_PRESET_SCHEMA.to_owned(),
                preset_id: "r12-preset".to_owned(),
                preset_revision: preset_rev,
                template: DatasetPolicyTemplate {
                    replayability: Replayability::ReplayableUpstream,
                    ingest_mode: IngestMode::StreamCollector,
                    layout_spec_ref: "layout:r12:v1".to_owned(),
                    packing: PackingPolicy {
                        pack_format: PackFormat::Carrpkv2,
                        member_zstd_level: None,
                        extent_bytes: None,
                        compaction_enabled: true,
                        ingest_flush: IngestFlushPolicy {
                            max_flush_age_ms: 300_000,
                            target_ingest_bytes: 32 * 1024 * 1024,
                            max_members: 1_024,
                        },
                        compaction_target: CompactionTargetPolicy {
                            min_pack_bytes: 32 * 1024 * 1024,
                            target_pack_bytes: max_target_bytes,
                            max_encoded_pack_bytes: 256 * 1024 * 1024,
                            max_flush_age_ms: 1_800_000,
                            max_members: 1_024,
                        },
                    },
                    encryption_mode: EncryptionMode::Carrenc1Required,
                    backup: BackupPlacementPolicy {
                        required_sinks: vec!["gdrive-r12".to_owned(), "aliyun-r12".to_owned()],
                        candidate_selector: None,
                        min_authoritative_replicas: 2,
                        min_distinct_failure_domains: 2,
                        min_non_deletable_or_local_domains: 0,
                        allow_managed_third_party_issuer: false,
                        drive_checksum_plus_envelope_verify: lookup_verify,
                        discard_policy: None,
                        single_sink_recovery: None,
                        async_mirrors: Vec::new(),
                        read_preference: Vec::new(),
                    },
                    scheduling: SchedulingPolicy {
                        topology_legs: vec![TopologyLegPolicy::CfProxy {
                            leg_id: "leg-cf".to_owned(),
                            source_pool: "r2_staging".to_owned(),
                            target_sink: "gdrive-r12".to_owned(),
                            direction: LegDirection::Upload,
                            topology_revision_digest_hex: "b".repeat(64),
                            chunk_alignment_bytes: 256 * 1024,
                            max_concurrent_shards: 4,
                        }],
                        executor_pool_id: "default".to_owned(),
                        priority_class: PriorityClass::Normal,
                        quota_share: QuotaSharePolicy {
                            weight: 100,
                            max_daily_file_creates: None,
                            max_daily_upload_bytes: None,
                        },
                    },
                    delivery_subscriptions: Vec::new(),
                    retention: StagingRetentionPolicy {
                        safety_delay_ms: 3_600_000,
                        warm_cache_ttl_ms: 3_600_000,
                        max_staging_bytes: 10 * 1024 * 1024 * 1024,
                        archive_lifecycle: ArchiveLifecycleMode::Permanent,
                        deletion_protection: false,
                    },
                    scrub: ScrubPolicy {
                        inventory_cadence_days: 7,
                        full_scrub_cycle_days: 30,
                    },
                    slo_cost: SloCostPolicy {
                        freshness_alert_tier: FreshnessAlertTier::L2Digest,
                        freshness_slo: FreshnessSloPolicy {
                            max_ingest_lag_ms: 600_000,
                            max_backup_rpo_lag_ms: 3_600_000,
                            max_consumer_lag_ms: 3_600_000,
                        },
                        cost_guardrails: CostGuardrailsPolicy {
                            monthly_staging_budget_cents: 500,
                            monthly_transfer_budget_cents: 500,
                            over_budget_action: CostOverBudgetAction::AlertOnly,
                        },
                    },
                    tunable_bounds: Some(TunableEnvelopeBounds {
                        ingest_max_flush_age_ms: TunableRangeU64 {
                            min: 60_000,
                            max: 600_000,
                        },
                        ingest_target_bytes: TunableRangeU64 {
                            min: 16 * 1024 * 1024,
                            max: 128 * 1024 * 1024,
                        },
                        ingest_max_members: TunableRangeU32 {
                            min: 64,
                            max: 2_048,
                        },
                        compaction_min_pack_bytes: TunableRangeU64 {
                            min: 16 * 1024 * 1024,
                            max: max_target_bytes,
                        },
                        compaction_target_pack_bytes: TunableRangeU64 {
                            min: 16 * 1024 * 1024,
                            max: max_target_bytes,
                        },
                        compaction_max_flush_age_ms: TunableRangeU64 {
                            min: 300_000,
                            max: 3_600_000,
                        },
                        compaction_max_members: TunableRangeU32 {
                            min: 64,
                            max: 2_048,
                        },
                        cf_proxy_max_concurrent_shards: TunableRangeU16 { min: 1, max: 8 },
                        allowed_priority_classes: BTreeSet::from([PriorityClass::Normal]),
                        quota_weight: TunableRangeU16 { min: 10, max: 200 },
                        warm_cache_ttl_ms: TunableRangeU64 {
                            min: 600_000,
                            max: 7_200_000,
                        },
                        max_staging_bytes: TunableRangeU64 {
                            min: 1024 * 1024 * 1024,
                            max: 20 * 1024 * 1024 * 1024,
                        },
                        scrub_inventory_cadence_days: TunableRangeU16 { min: 1, max: 7 },
                        scrub_full_cycle_days: TunableRangeU16 { min: 7, max: 30 },
                        monthly_staging_budget_cents: TunableRangeU64 {
                            min: 100,
                            max: 1_000,
                        },
                        monthly_transfer_budget_cents: TunableRangeU64 {
                            min: 100,
                            max: 1_000,
                        },
                    }),
                },
            };
            let digest = compile_preset_digest(&preset).unwrap();
            let spec = DatasetSpec {
                schema: DATASET_SPEC_SCHEMA.to_owned(),
                dataset_id: ds_id.to_owned(),
                archive_id: arch_id.to_owned(),
                physical_root_slug: ds_id.to_owned(),
                catalog_ids: vec![cat_id.to_owned()],
                pinned_preset: PinnedPresetRef {
                    preset_id: preset.preset_id.clone(),
                    preset_revision: preset.preset_revision,
                    preset_digest_hex: digest,
                },
                overrides: DatasetPolicyOverrides::default(),
            };
            let eff = compile_effective_dataset_policy(&spec, &preset, &sinks).unwrap();
            let dest_digest = compute_approved_destinations_digest(&eff).unwrap();
            (eff, dest_digest)
        };
        let (eff_off, dest_off) =
            make_policy_for("ds-r12", "arch-r12", "cat-r12", 1, false, 128 * 1024 * 1024);
        let (eff_on, dest_on) =
            make_policy_for("ds-r12", "arch-r12", "cat-r12", 2, true, 128 * 1024 * 1024);
        let (eff_ns_wide, dest_ns_wide) = make_policy_for(
            "ds-r12-noshard",
            "arch-r12-ns",
            "cat-r12-ns",
            1,
            false,
            128 * 1024 * 1024,
        );
        let (eff_ns_tighter, dest_ns_tighter) = make_policy_for(
            "ds-r12-noshard",
            "arch-r12-ns",
            "cat-r12-ns",
            3,
            false,
            64 * 1024 * 1024,
        );
        for (ds_id, eff) in [
            ("ds-r12", &eff_off),
            ("ds-r12", &eff_on),
            ("ds-r12-noshard", &eff_ns_wide),
            ("ds-r12-noshard", &eff_ns_tighter),
        ] {
            db.execute(
                "INSERT INTO policy_and_topology_revisions (
                     record_kind, record_key, content_digest_hex, schema_id,
                     payload_json, created_by, audit_reason, created_at_ms
                 ) VALUES (
                     'effective_dataset_policy', 'effective:' || ?1 || ':' || ?2, ?2,
                     'carrack-effective-dataset-policy/v1', ?3, 'op', 'seed r12 policy revision', ?4
                 )",
                params![
                    ds_id,
                    eff.policy_content_digest_hex,
                    serde_json::to_string(eff).unwrap(),
                    now_ms
                ],
            )
            .unwrap();
        }
        db.execute(
            "INSERT INTO dataset_policy_approvals (
                 approval_ref, dataset_id, expected_predecessor_seq,
                 proposed_policy_content_digest_hex, approved_destinations_digest_hex,
                 retrospective_scope_digest_hex, approved_by, audit_reason,
                 approved_at_ms, expires_at_ms
             ) VALUES
                 ('appr-r12-1', 'ds-r12', 0, ?1, ?2, NULL, 'cardea:human:op', 'initial r12 approval', ?3, ?4),
                 ('appr-r12-2', 'ds-r12', 1, ?5, ?6, NULL, 'cardea:human:op', 'approve lookup verify', ?3, ?4),
                 ('appr-r12-ns-1', 'ds-r12-noshard', 0, ?7, ?8, NULL, 'cardea:human:op', 'initial noshard approval', ?3, ?4),
                 ('appr-r12-ns-2', 'ds-r12-noshard', 1, ?9, ?10, NULL, 'cardea:human:op', 'tighten noshard approval', ?3, ?4)",
            params![
                eff_off.policy_content_digest_hex,
                dest_off,
                now_ms,
                now_ms + 3_600_000,
                eff_on.policy_content_digest_hex,
                dest_on,
                eff_ns_wide.policy_content_digest_hex,
                dest_ns_wide,
                eff_ns_tighter.policy_content_digest_hex,
                dest_ns_tighter
            ],
        )
        .unwrap();
        // seq 1: initial activation (`drive_checksum_plus_envelope_verify = false`).
        db.execute(
            "INSERT INTO dataset_policy_activations (
                 dataset_id, activation_seq, predecessor_seq, archive_id,
                 physical_root_slug, policy_content_digest_hex, hard_policy_digest_hex,
                 allowed_envelope_digest_hex, approved_destinations_digest_hex,
                 change_class, retrospective_scope_json, retrospective_scope_digest_hex,
                 approval_ref, audit_reason, activated_by, activated_at_ms
             ) VALUES (
                 'ds-r12', 1, 0, 'arch-r12', 'ds-r12', ?1, ?2, ?3, ?4,
                 'initial_activation', NULL, NULL, 'appr-r12-1', 'initial r12 activation', 'op', ?5
             )",
            params![
                eff_off.policy_content_digest_hex,
                eff_off.hard_policy_digest_hex,
                eff_off.allowed_envelope_digest_hex,
                dest_off,
                now_ms
            ],
        )
        .unwrap();
        // Approval-free false -> true MUST ABORT at `dataset_policy_activations_guard_no_approval_lookup_verify`!
        let h1_err = db
            .execute(
                "INSERT INTO dataset_policy_activations (
                     dataset_id, activation_seq, predecessor_seq, archive_id,
                     physical_root_slug, policy_content_digest_hex, hard_policy_digest_hex,
                     allowed_envelope_digest_hex, approved_destinations_digest_hex,
                     change_class, retrospective_scope_json, retrospective_scope_digest_hex,
                     approval_ref, audit_reason, activated_by, activated_at_ms
                 ) VALUES (
                     'ds-r12', 2, 1, 'arch-r12', 'ds-r12', ?1, ?2, ?3, ?4,
                     'safety_tightening_existing_principals', NULL, NULL, NULL, 'sneak lookup verify', 'op', ?5
                 )",
                params![
                    eff_on.policy_content_digest_hex,
                    eff_on.hard_policy_digest_hex,
                    eff_on.allowed_envelope_digest_hex,
                    dest_on,
                    now_ms + 1
                ],
            )
            .unwrap_err()
            .to_string();
        assert!(
            h1_err.contains(
                "requires verified approval to enable drive_checksum_plus_envelope_verify"
            ),
            "R12-H1: unexpected error {h1_err}"
        );
        // Verified-approval false -> true SUCCEEDS!
        db.execute(
            "INSERT INTO dataset_policy_activations (
                 dataset_id, activation_seq, predecessor_seq, archive_id,
                 physical_root_slug, policy_content_digest_hex, hard_policy_digest_hex,
                 allowed_envelope_digest_hex, approved_destinations_digest_hex,
                 change_class, retrospective_scope_json, retrospective_scope_digest_hex,
                 approval_ref, audit_reason, activated_by, activated_at_ms
             ) VALUES (
                 'ds-r12', 2, 1, 'arch-r12', 'ds-r12', ?1, ?2, ?3, ?4,
                 'privileged_authorization_or_relaxation', NULL, NULL, 'appr-r12-2', 'approved lookup verify', 'op', ?5
             )",
            params![
                eff_on.policy_content_digest_hex,
                eff_on.hard_policy_digest_hex,
                eff_on.allowed_envelope_digest_hex,
                dest_on,
                now_ms + 1
            ],
        )
        .expect("R12-H1: approved enablement of drive_checksum_plus_envelope_verify must succeed");
        // Approval-free true -> false tightening SUCCEEDS!
        db.execute(
            "INSERT INTO dataset_policy_activations (
                 dataset_id, activation_seq, predecessor_seq, archive_id,
                 physical_root_slug, policy_content_digest_hex, hard_policy_digest_hex,
                 allowed_envelope_digest_hex, approved_destinations_digest_hex,
                 change_class, retrospective_scope_json, retrospective_scope_digest_hex,
                 approval_ref, audit_reason, activated_by, activated_at_ms
             ) VALUES (
                 'ds-r12', 3, 2, 'arch-r12', 'ds-r12', ?1, ?2, ?3, ?4,
                 'safety_tightening_existing_principals', NULL, NULL, NULL, 'disable lookup verify', 'op', ?5
             )",
            params![
                eff_off.policy_content_digest_hex,
                eff_off.hard_policy_digest_hex,
                eff_off.allowed_envelope_digest_hex,
                dest_off,
                now_ms + 2
            ],
        )
        .expect("R12-H1: approval-free true -> false tightening must succeed");

        // 4. R12-H2 & R12-M9: Credential grant_revision binding in D1 + unprobed NULL last_probe_ok_at_ms.
        db.execute(
            "INSERT INTO executors (
                 executor_id, name, kind, provider, source_region, failure_domain,
                 generation, status, capabilities_digest_hex, last_observed_at_ms,
                 created_at_ms, updated_at_ms
             ) VALUES ('hawk-r12', 'hawk-r12', 'hawk', 'hawk', 'ap', 'fd1', 1, 'ready', ?1, ?2, ?2, ?2)",
            params![plan_hex, now_ms],
        )
        .unwrap();
        let ali_tags = r#"{"cf_provider_kind":"aliyun_drive","cf_drive_id":"d1","cf_root_folder_id":"r1","cf_object_prefix":"carrack-v2-","cf_upload_grant_id":"grant-r12-unprobed"}"#;
        db.execute(
            "INSERT INTO v2_archive_sink_inventory (
                 sink_id, observed_by_executor_id, observed_by_executor_generation,
                 account_id, physical_destination_key, endpoint_generation,
                 capability_revision, authority_class, transport_class, failure_domain,
                 is_non_deletable_or_local, uses_managed_third_party_issuer,
                 carrenc1_supported, max_encoded_pack_bytes, status, tags_json,
                 observed_at_ms, observation_ttl_ms, activated_by, activated_at_ms,
                 updated_at_ms, circuit_state
             ) VALUES (
                 'aliyun-r12', 'hawk-r12', 1, 'acct-ali-r12', 'aliyun:r12', 'eg-1', ?1,
                 'authoritative_backup', 'cloud_api', 'fd-ali', 0, 0, 1, 67108864,
                 'observed', ?2, ?3, 3600000, NULL, NULL, ?3, 'healthy'
             )",
            params![plan_hex, ali_tags, now_ms],
        )
        .unwrap();
        db.execute(
            "UPDATE v2_archive_sink_inventory SET status = 'active', activated_by = 'op', activated_at_ms = ?1 WHERE sink_id = 'aliyun-r12'",
            params![now_ms],
        )
        .unwrap();
        // R12-M9: Real `probe_pending` row with `last_probe_ok_at_ms = NULL`!
        db.execute(
            "INSERT INTO credential_health (
                 grant_id, sink_id, observed_by_executor_id, observed_by_executor_generation,
                 grant_revision, account_id, endpoint_generation, auth_state,
                 last_probe_ok_at_ms, refresh_expires_at_ms, observer_seen_at_ms,
                 probe_max_age_ms, grant_count_on_client, volume_uuid_matched,
                 last_error_code, last_observation_request_id, updated_at_ms
             ) VALUES (
                 'grant-r12-unprobed', 'aliyun-r12', 'hawk-r12', 1, 1, 'acct-ali-r12', 'eg-1', 'probe_pending',
                 NULL, ?1, ?2, 300000, 1, 0, NULL, ?3, ?2
             )",
            params![now_ms + 3_600_000, now_ms, "6".repeat(64)],
        )
        .unwrap();
        db.execute(
            "INSERT INTO v2_write_attempts (
                 attempt_id, attempt_kind, dataset_id, generation_seq, winner_scope_id,
                 logical_object_id, repair_seq, plan_binding_digest_hex, bucket, physical_key,
                 incarnation_id, state, created_at_ms, upload_deadline_ms,
                 publication_deadline_ms, late_write_window_ends_at_ms, grant_ledger_epoch
             ) VALUES ('att-r12-s1', 'sink_copy_verify', 'ds-r12', 1, 'aliyun-r12',
                       'pack-s1', 0, ?1, 'aliyun-r12', 'carrack-v2-r12.enc', 'inc-s1',
                       'live_uploading', ?2, ?3, ?4, ?5, 1)",
            params![plan_hex, now_ms, up_dl, pub_dl, late_end],
        )
        .unwrap();
        let unprobed_changes = db
            .execute(
                "INSERT INTO v2_attempt_grants (
                     attempt_id, grant_operation, grant_schema_version, attempt_grant_digest_hex,
                     credential_grant_id, credential_grant_revision, issued_at_ms, grant_expires_at_ms, expires_at_ms
                 )
                 SELECT 'att-r12-s1', 'sink_copy_verify', 2, ?1, 'grant-r12-unprobed', 1, ?2, ?3, ?4
                  WHERE EXISTS (
                            SELECT 1 FROM credential_health h
                             WHERE h.grant_id = 'grant-r12-unprobed'
                               AND h.auth_state = 'healthy'
                               AND h.last_probe_ok_at_ms IS NOT NULL
                        )",
                params!["7".repeat(64), now_ms, now_ms + 60_000, late_end + 86_400_000],
            )
            .unwrap();
        assert_eq!(
            unprobed_changes, 0,
            "R12-M9: unprobed NULL last_probe_ok_at_ms row must produce 0 inserted grants"
        );
        // Now record sink grant at rev 1, advance to live_uploaded, and assert publication rejects rev 2 or NULL!
        let sink_digest = "8".repeat(64);
        db.execute(
            "INSERT INTO v2_attempt_grants (
                 attempt_id, grant_operation, grant_schema_version, attempt_grant_digest_hex,
                 credential_grant_id, credential_grant_revision, issued_at_ms, grant_expires_at_ms, expires_at_ms
             ) VALUES ('att-r12-s1', 'sink_copy_verify', 2, ?1, 'grant-r12-unprobed', 1, ?2, ?3, ?4)",
            params![sink_digest, now_ms, now_ms + 60_000, late_end + 86_400_000],
        )
        .unwrap();
        db.execute(
            "UPDATE v2_write_attempts SET state = 'live_uploaded', uploaded_at_ms = ?1 WHERE attempt_id = 'att-r12-s1'",
            params![now_ms],
        )
        .unwrap();
        let h2_mismatch_err = db
            .execute(
                "INSERT INTO v2_publication_winners (
                     dataset_id, generation_seq, winner_scope_id, logical_object_id, repair_seq,
                     winning_attempt_id, bucket, physical_key, incarnation_id,
                     remote_drive_id, remote_file_id, remote_revision_id, remote_content_hash,
                     cipher_sha256_hex, encoded_bytes, published_at_ms,
                     verified_attempt_grant_digest_hex, verified_receipt_completed_at_ms,
                     verified_credential_grant_revision
                 ) VALUES ('ds-r12', 1, 'aliyun-r12', 'pack-s1', 0, 'att-r12-s1', 'aliyun-r12',
                           'carrack-v2-r12.enc', 'inc-s1', 'd1', 'f1', 'r1', ?1, ?1, 4096, ?2, ?3, ?4, 2)",
                params![plan_hex, now_ms, sink_digest, now_ms + 1],
            )
            .unwrap_err()
            .to_string();
        assert!(
            h2_mismatch_err.contains("credential grant_revision"),
            "R12-H2: mismatched rev must fail on grant_revision trigger, got: {h2_mismatch_err}"
        );
        let h2_null_err = db
            .execute(
                "INSERT INTO v2_publication_winners (
                     dataset_id, generation_seq, winner_scope_id, logical_object_id, repair_seq,
                     winning_attempt_id, bucket, physical_key, incarnation_id,
                     remote_drive_id, remote_file_id, remote_revision_id, remote_content_hash,
                     cipher_sha256_hex, encoded_bytes, published_at_ms,
                     verified_attempt_grant_digest_hex, verified_receipt_completed_at_ms,
                     verified_credential_grant_revision
                 ) VALUES ('ds-r12', 1, 'aliyun-r12', 'pack-s1', 0, 'att-r12-s1', 'aliyun-r12',
                           'carrack-v2-r12.enc', 'inc-s1', 'd1', 'f1', 'r1', ?1, ?1, 4096, ?2, ?3, ?4, NULL)",
                params![plan_hex, now_ms, sink_digest, now_ms + 1],
            )
            .unwrap_err()
            .to_string();
        assert!(
            h2_null_err.contains("credential grant_revision"),
            "R12-H2: NULL rev must fail on grant_revision trigger, got: {h2_null_err}"
        );
        db.execute(
            "INSERT INTO v2_publication_winners (
                 dataset_id, generation_seq, winner_scope_id, logical_object_id, repair_seq,
                 winning_attempt_id, bucket, physical_key, incarnation_id,
                 remote_drive_id, remote_file_id, remote_revision_id, remote_content_hash,
                 cipher_sha256_hex, encoded_bytes, published_at_ms,
                 verified_attempt_grant_digest_hex, verified_receipt_completed_at_ms,
                 verified_credential_grant_revision
             ) VALUES ('ds-r12', 1, 'aliyun-r12', 'pack-s1', 0, 'att-r12-s1', 'aliyun-r12',
                       'carrack-v2-r12.enc', 'inc-s1', 'd1', 'f1', 'r1', ?1, ?1, 4096, ?2, ?3, ?4, 1)",
            params![plan_hex, now_ms, sink_digest, now_ms + 1],
        )
        .expect("R12-H2: exact matching verified_credential_grant_revision=1 must succeed");

        // 5. R12-M2 (Rust unit): `validate_dataset_reset_baseline_candidate` fails closed on changed
        //    shards when cap is missing or exceeded, succeeds when within cap or unchanged, and stays
        //    exempt from Tier-1 2x numeric step limits!
        let mut live_applied_m2 = empty_applied_tunables();
        live_applied_m2.compaction_target_pack_bytes = Some(16 * 1024 * 1024);
        live_applied_m2
            .cf_proxy_max_concurrent_shards
            .insert("leg-cf".to_owned(), 2);
        let live_m2 = LiveDatasetSyncState {
            active_activation_seq: 3,
            active_allowed_envelope_digest_hex: eff_off.allowed_envelope_digest_hex.clone(),
            effective: eff_off.clone(),
            current_tunable_row_revision: 1,
            live_synced_tunable_revision: 1,
            live_applied: live_applied_m2,
            max_plaintext_pack_bytes: eff_off.effective_max_encoded_pack_bytes,
            approved_cf_proxy_legs: BTreeSet::from(["leg-cf".to_owned()]),
            approved_archive_sinks: BTreeSet::from([
                "gdrive-r12".to_owned(),
                "aliyun-r12".to_owned(),
            ]),
            envelope_context: DatasetPolicyEnvelopeContext {
                activation_seq: 3,
                allowed_envelope_digest_hex: eff_off.allowed_envelope_digest_hex.clone(),
                bounds: eff_off.resolved_tunable_bounds.clone(),
                default_ingest_target_bytes: eff_off
                    .policy
                    .packing
                    .ingest_flush
                    .target_ingest_bytes,
                default_ingest_max_members: eff_off.policy.packing.ingest_flush.max_members,
                default_compaction_min_pack_bytes: eff_off
                    .policy
                    .packing
                    .compaction_target
                    .min_pack_bytes,
                default_compaction_target_pack_bytes: eff_off
                    .policy
                    .packing
                    .compaction_target
                    .target_pack_bytes,
                default_compaction_max_members: eff_off
                    .policy
                    .packing
                    .compaction_target
                    .max_members,
                default_cf_proxy_shards: BTreeMap::from([("leg-cf".to_owned(), 4_u16)]),
            },
        };
        let candidate_shard_4 = DatasetTier1Tunables {
            compaction_target_pack_bytes: Some(128 * 1024 * 1024), // 8x step jump (exempt for operator reset!)
            cf_proxy_max_concurrent_shards: BTreeMap::from([("leg-cf".to_owned(), 4_u16)]),
            ..Default::default()
        };
        let empty_caps = BTreeMap::new();
        assert_eq!(
            validate_dataset_reset_baseline_candidate(&live_m2, &candidate_shard_4, None)
                .unwrap_err()
                .0,
            "reset_baseline_shard_cap_unavailable"
        );
        assert_eq!(
            validate_dataset_reset_baseline_candidate(
                &live_m2,
                &candidate_shard_4,
                Some(&empty_caps)
            )
            .unwrap_err()
            .0,
            "reset_baseline_shard_cap_unavailable"
        );
        let low_caps = BTreeMap::from([("leg-cf".to_owned(), 3_u16)]);
        assert_eq!(
            validate_dataset_reset_baseline_candidate(
                &live_m2,
                &candidate_shard_4,
                Some(&low_caps)
            )
            .unwrap_err()
            .0,
            "reset_baseline_exceeds_account_cap"
        );
        let ok_caps = BTreeMap::from([("leg-cf".to_owned(), 4_u16)]);
        assert!(
            validate_dataset_reset_baseline_candidate(&live_m2, &candidate_shard_4, Some(&ok_caps))
                .is_ok(),
            "R12-M2: within-cap shard change AND >2x numeric step jump must succeed"
        );
        let unchanged_shard_8x_num = DatasetTier1Tunables {
            compaction_target_pack_bytes: Some(128 * 1024 * 1024),
            cf_proxy_max_concurrent_shards: BTreeMap::from([("leg-cf".to_owned(), 2_u16)]),
            ..Default::default()
        };
        assert!(
            validate_dataset_reset_baseline_candidate(&live_m2, &unchanged_shard_8x_num, None)
                .is_ok(),
            "R12-M2: unchanged shards with >2x numeric baseline jump must succeed without account caps"
        );

        // 6. R12-M2 (SQLite) & R12-M3 (SQLite): reset_baseline shard guard + empty fallback guard.
        let mut baseline_ds_applied = empty_applied_tunables();
        baseline_ds_applied.compaction_target_pack_bytes = Some(128 * 1024 * 1024);
        baseline_ds_applied
            .cf_proxy_max_concurrent_shards
            .insert("leg-cf".to_owned(), 2);
        let baseline_ds_cfg = Tier1ScopeConfig::Dataset(DatasetTier1Tunables {
            compaction_target_pack_bytes: Some(128 * 1024 * 1024),
            cf_proxy_max_concurrent_shards: BTreeMap::from([("leg-cf".to_owned(), 2_u16)]),
            ..Default::default()
        });
        let (baseline_ds_json, baseline_ds_digest) =
            baseline_ds_cfg.canonical_json_and_digest().unwrap();
        let tuned_ds_cfg = Tier1ScopeConfig::Dataset(DatasetTier1Tunables {
            compaction_target_pack_bytes: Some(64 * 1024 * 1024),
            cf_proxy_max_concurrent_shards: BTreeMap::from([("leg-cf".to_owned(), 2_u16)]),
            ..Default::default()
        });
        let (tuned_ds_json, tuned_ds_digest) = tuned_ds_cfg.canonical_json_and_digest().unwrap();
        let mut tuned_ds_applied = baseline_ds_applied.clone();
        tuned_ds_applied.compaction_target_pack_bytes = Some(64 * 1024 * 1024);
        let (empty_ds_json, empty_ds_digest) = Tier1ScopeConfig::empty_for(Tier1ScopeKind::Dataset)
            .canonical_json_and_digest()
            .unwrap();

        now_ms = sqlite_live_now_ms();
        let exp_ms = now_ms + 86_400_000;
        db.execute(
            "INSERT INTO dataset_tunable_configs (
                 dataset_id, activation_seq, allowed_envelope_digest_hex,
                 config_revision, tunables_json, updated_by, audit_reason, updated_at_ms
             ) VALUES ('ds-r12', 3, ?1, 1, ?2, 'tuner', 'apply tuned', ?3)",
            params![
                eff_off.allowed_envelope_digest_hex,
                serde_json::to_string(&tuned_ds_applied).unwrap(),
                now_ms
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r12-ds1', 'b-r12-ds1', 'req-r12-ds1', 'apply', 'dataset', 'ds-r12',
                       0, 1, ?1, ?2, 'tuner', 'enroll ds-r12', NULL, 0, ?3, ?4)",
            params![baseline_ds_json, tuned_ds_json, now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_scopes (
                 scope_kind, scope_id, config_revision,
                 active_tunables_json, active_digest_hex,
                 lkg_revision, lkg_tunables_json, lkg_digest_hex,
                 baseline_tunables_json, baseline_digest_hex,
                 policy_activation_seq, policy_envelope_digest_hex,
                 lkg_policy_activation_seq, lkg_policy_envelope_digest_hex,
                 baseline_policy_activation_seq, baseline_policy_envelope_digest_hex,
                 synced_tunable_revision, observation_started_at_ms,
                 last_applied_at_ms, last_applied_by, last_bundle_id, updated_at_ms
             ) VALUES ('dataset', 'ds-r12', 1, ?1, ?2, 0, ?3, ?4, ?3, ?4, 3, ?5, 3, ?5, 3, ?5, 1,
                       CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                       ?6, 'tuner', 'b-r12-ds1', ?6)",
            params![
                tuned_ds_json,
                tuned_ds_digest,
                baseline_ds_json,
                baseline_ds_digest,
                eff_off.allowed_envelope_digest_hex,
                now_ms
            ],
        )
        .unwrap();

        // R12-M3: Attempting to substitute `{}` during `reset_baseline` under UNCHANGED policy
        // MUST ABORT at `tier1_tuning_scopes_guard_dataset_reset_empty_fallback` (and shards guard)!
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r12-rst-bad', 'b-r12-rst-bad', 'req-r12-rst-bad', 'reset_baseline', 'dataset', 'ds-r12',
                       1, 2, ?1, ?2, 'op', 'illegal empty reset on unchanged policy', NULL, 0, ?3, ?4)",
            params![tuned_ds_json, empty_ds_json, now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "UPDATE dataset_tunable_configs
                SET config_revision = 2, tunables_json = ?1, updated_at_ms = ?2
              WHERE dataset_id = 'ds-r12'",
            params![
                serde_json::to_string(&empty_applied_tunables()).unwrap(),
                now_ms
            ],
        )
        .unwrap();
        assert!(
            db.execute(
                "UPDATE tier1_tuning_scopes
                    SET config_revision = 2,
                        active_tunables_json = ?1, active_digest_hex = ?2,
                        lkg_revision = 2, lkg_tunables_json = ?1, lkg_digest_hex = ?2,
                        synced_tunable_revision = 2,
                        observation_started_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                        last_bundle_id = 'b-r12-rst-bad', updated_at_ms = ?3
                  WHERE scope_kind = 'dataset' AND scope_id = 'ds-r12'",
                params![empty_ds_json, empty_ds_digest, now_ms],
            )
            .is_err(),
            "R12-M2 + R12-M3: substituting empty '{{}}' during reset_baseline under unchanged policy must abort"
        );
        // Restore dataset_tunable_configs to tuned_ds_applied, then test R12-M3 specifically on
        // a shard-free dataset (`ds-r12-noshard`) where ONLY R12-M3 fires!
        let mut baseline_noshard_applied = empty_applied_tunables();
        baseline_noshard_applied.compaction_target_pack_bytes = Some(128 * 1024 * 1024);
        let baseline_noshard_cfg = Tier1ScopeConfig::Dataset(DatasetTier1Tunables {
            compaction_target_pack_bytes: Some(128 * 1024 * 1024),
            ..Default::default()
        });
        let (bn_json, bn_digest) = baseline_noshard_cfg.canonical_json_and_digest().unwrap();
        let tuned_noshard_cfg = Tier1ScopeConfig::Dataset(DatasetTier1Tunables {
            compaction_target_pack_bytes: Some(64 * 1024 * 1024),
            ..Default::default()
        });
        let (tn_json, tn_digest) = tuned_noshard_cfg.canonical_json_and_digest().unwrap();
        let mut tuned_noshard_applied = empty_applied_tunables();
        tuned_noshard_applied.compaction_target_pack_bytes = Some(64 * 1024 * 1024);
        db.execute(
            "INSERT INTO dataset_policy_activations (
                 dataset_id, activation_seq, predecessor_seq, archive_id,
                 physical_root_slug, policy_content_digest_hex, hard_policy_digest_hex,
                 allowed_envelope_digest_hex, approved_destinations_digest_hex,
                 change_class, retrospective_scope_json, retrospective_scope_digest_hex,
                 approval_ref, audit_reason, activated_by, activated_at_ms
             ) VALUES (
                 'ds-r12-noshard', 1, 0, 'arch-r12-ns', 'ds-r12-noshard', ?1, ?2, ?3, ?4,
                 'initial_activation', NULL, NULL, 'appr-r12-ns-1', 'initial noshard activation', 'op', ?5
             )",
            params![
                eff_ns_wide.policy_content_digest_hex,
                eff_ns_wide.hard_policy_digest_hex,
                eff_ns_wide.allowed_envelope_digest_hex,
                dest_ns_wide,
                now_ms
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO dataset_tunable_configs (
                 dataset_id, activation_seq, allowed_envelope_digest_hex,
                 config_revision, tunables_json, updated_by, audit_reason, updated_at_ms
             ) VALUES ('ds-r12-noshard', 1, ?1, 1, ?2, 'tuner', 'apply tuned', ?3)",
            params![
                eff_ns_wide.allowed_envelope_digest_hex,
                serde_json::to_string(&tuned_noshard_applied).unwrap(),
                now_ms
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r12-ns1', 'b-r12-ns1', 'req-r12-ns1', 'apply', 'dataset', 'ds-r12-noshard',
                       0, 1, ?1, ?2, 'tuner', 'enroll noshard', NULL, 0, ?3, ?4)",
            params![bn_json, tn_json, now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_scopes (
                 scope_kind, scope_id, config_revision,
                 active_tunables_json, active_digest_hex,
                 lkg_revision, lkg_tunables_json, lkg_digest_hex,
                 baseline_tunables_json, baseline_digest_hex,
                 policy_activation_seq, policy_envelope_digest_hex,
                 lkg_policy_activation_seq, lkg_policy_envelope_digest_hex,
                 baseline_policy_activation_seq, baseline_policy_envelope_digest_hex,
                 synced_tunable_revision, observation_started_at_ms,
                 last_applied_at_ms, last_applied_by, last_bundle_id, updated_at_ms
             ) VALUES ('dataset', 'ds-r12-noshard', 1, ?1, ?2, 0, ?3, ?4, ?3, ?4, 1, ?5, 1, ?5, 1, ?5, 1,
                       CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                       ?6, 'tuner', 'b-r12-ns1', ?6)",
            params![
                tn_json,
                tn_digest,
                bn_json,
                bn_digest,
                eff_ns_wide.allowed_envelope_digest_hex,
                now_ms
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r12-ns-bad', 'b-r12-ns-bad', 'req-r12-ns-bad', 'reset_baseline', 'dataset', 'ds-r12-noshard',
                       1, 2, ?1, ?2, 'op', 'empty reset under unchanged policy', NULL, 0, ?3, ?4)",
            params![tn_json, empty_ds_json, now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "UPDATE dataset_tunable_configs SET config_revision = 2, tunables_json = ?1 WHERE dataset_id = 'ds-r12-noshard'",
            params![serde_json::to_string(&empty_applied_tunables()).unwrap()],
        )
        .unwrap();
        let m3_err = db
            .execute(
                "UPDATE tier1_tuning_scopes
                    SET config_revision = 2,
                        active_tunables_json = ?1, active_digest_hex = ?2,
                        lkg_revision = 2, lkg_tunables_json = ?1, lkg_digest_hex = ?2,
                        synced_tunable_revision = 2,
                        observation_started_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                        last_bundle_id = 'b-r12-ns-bad', updated_at_ms = ?3
                  WHERE scope_kind = 'dataset' AND scope_id = 'ds-r12-noshard'",
                params![empty_ds_json, empty_ds_digest, now_ms],
            )
            .unwrap_err()
            .to_string();
        assert!(
            m3_err.contains("dataset reset_baseline empty fallback requires policy rotation invalidating enrollment baseline"),
            "R12-M3: unexpected error {m3_err}"
        );
        // Now rotate ds-r12-noshard policy to `eff_ns_tighter` (max compaction_target_pack_bytes = 64 MiB),
        // invalidating the 128 MiB enrollment baseline -> empty `{}` reset_baseline SUCCEEDS!
        db.execute(
            "INSERT INTO dataset_policy_activations (
                 dataset_id, activation_seq, predecessor_seq, archive_id,
                 physical_root_slug, policy_content_digest_hex, hard_policy_digest_hex,
                 allowed_envelope_digest_hex, approved_destinations_digest_hex,
                 change_class, retrospective_scope_json, retrospective_scope_digest_hex,
                 approval_ref, audit_reason, activated_by, activated_at_ms
             ) VALUES (
                 'ds-r12-noshard', 2, 1, 'arch-r12-ns', 'ds-r12-noshard', ?1, ?2, ?3, ?4,
                 'safety_tightening_existing_principals', NULL, NULL, 'appr-r12-ns-2', 'tighten max to 64m', 'op', ?5
             )",
            params![
                eff_ns_tighter.policy_content_digest_hex,
                eff_ns_tighter.hard_policy_digest_hex,
                eff_ns_tighter.allowed_envelope_digest_hex,
                dest_ns_tighter,
                now_ms + 3
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r12-ns-ok', 'b-r12-ns-ok', 'req-r12-ns-ok', 'reset_baseline', 'dataset', 'ds-r12-noshard',
                       1, 2, ?1, ?1, 'op', 'empty reset after policy tightened max to 64m', NULL, 0, ?2, ?3)",
            params![empty_ds_json, now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "UPDATE tier1_tuning_scopes
                SET config_revision = 2,
                    active_tunables_json = ?1, active_digest_hex = ?2,
                    lkg_revision = 2, lkg_tunables_json = ?1, lkg_digest_hex = ?2,
                    policy_activation_seq = 2, policy_envelope_digest_hex = ?3,
                    lkg_policy_activation_seq = 2, lkg_policy_envelope_digest_hex = ?3,
                    synced_tunable_revision = 0,
                    observation_started_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                    last_bundle_id = 'b-r12-ns-ok', updated_at_ms = ?4
              WHERE scope_kind = 'dataset' AND scope_id = 'ds-r12-noshard'",
            params![
                empty_ds_json,
                empty_ds_digest,
                eff_ns_tighter.allowed_envelope_digest_hex,
                now_ms
            ],
        )
        .expect("R12-M3: reset_baseline empty fallback MUST succeed once policy rotation invalidates enrollment baseline");

        // 7. R12-M4: Emergency `reset_baseline` MUST succeed on an enrolled sink whose
        //    `v2_archive_sink_inventory.status = 'quarantined'` while ordinary `apply`/`rollback` aborts!
        let sink_64m = Tier1ScopeConfig::Sink(SinkTier1Tunables {
            aliyun_part_bytes: Some(64 * 1024 * 1024),
            ..Default::default()
        });
        let (sink_64m_json, sink_64m_digest) = sink_64m.canonical_json_and_digest().unwrap();
        let (empty_sink_json, empty_sink_digest) =
            Tier1ScopeConfig::empty_for(Tier1ScopeKind::Sink)
                .canonical_json_and_digest()
                .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r12-cap', 'b-r12-cap', 'req-r12-cap', 'set_worker_capabilities', 'system', 'capabilities',
                       0, 1, '{\"crypto_grant_v2_enabled\":false,\"byte_mover_grant_v2_enabled\":false}',
                       '{\"crypto_grant_v2_enabled\":false,\"byte_mover_grant_v2_enabled\":true}',
                       'op', 'enable byte mover v2', NULL, 1, ?1, ?2)",
            params![now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "UPDATE tier1_tuning_freeze_state
                SET freeze_epoch = 1, byte_mover_grant_v2_enabled = 1,
                    updated_by = 'op', audit_reason = 'enable byte mover v2', updated_at_ms = ?1
              WHERE singleton = 1 AND freeze_epoch = 0",
            params![now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r12-s1', 'b-r12-s1', 'req-r12-s1', 'apply', 'sink', 'aliyun-r12',
                       0, 1, ?1, ?2, 'tuner', 'enroll aliyun-r12', NULL, 1, ?3, ?4)",
            params![empty_sink_json, sink_64m_json, now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_scopes (
                 scope_kind, scope_id, config_revision,
                 active_tunables_json, active_digest_hex,
                 lkg_revision, lkg_tunables_json, lkg_digest_hex,
                 baseline_tunables_json, baseline_digest_hex,
                 observation_started_at_ms, last_applied_at_ms, last_applied_by, last_bundle_id, updated_at_ms
             ) VALUES ('sink', 'aliyun-r12', 1, ?1, ?2, 0, ?3, ?4, ?3, ?4,
                       CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                       ?5, 'tuner', 'b-r12-s1', ?5)",
            params![
                sink_64m_json,
                sink_64m_digest,
                empty_sink_json,
                empty_sink_digest,
                now_ms
            ],
        )
        .unwrap();
        // Quarantine the sink (`active -> quarantined`).
        db.execute(
            "UPDATE v2_archive_sink_inventory SET status = 'quarantined' WHERE sink_id = 'aliyun-r12'",
            [],
        )
        .unwrap();
        // Ordinary rollback on quarantined sink MUST still abort!
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r12-s-rb', 'b-r12-s-rb', 'req-r12-s-rb', 'rollback', 'sink', 'aliyun-r12',
                       1, 2, ?1, ?2, 'tuner', 'ordinary rollback while quarantined', NULL, 1, ?3, ?4)",
            params![sink_64m_json, empty_sink_json, now_ms, exp_ms],
        )
        .unwrap();
        assert!(
            db.execute(
                "UPDATE tier1_tuning_scopes
                    SET config_revision = 2, active_tunables_json = ?1, active_digest_hex = ?2,
                        observation_started_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                        last_bundle_id = 'b-r12-s-rb', updated_at_ms = ?3
                  WHERE scope_kind = 'sink' AND scope_id = 'aliyun-r12'",
                params![empty_sink_json, empty_sink_digest, now_ms],
            )
            .is_err(),
            "R12-M4: ordinary rollback on quarantined sink must still abort"
        );
        // Operator `reset_baseline` clearing quarantined sink to canonical empty `{}` SUCCEEDS!
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r12-s-rst', 'b-r12-s-rst', 'req-r12-s-rst', 'reset_baseline', 'sink', 'aliyun-r12',
                       1, 2, ?1, ?2, 'op', 'emergency reset_baseline on quarantined sink', NULL, 1, ?3, ?4)",
            params![sink_64m_json, empty_sink_json, now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "UPDATE tier1_tuning_scopes
                SET config_revision = 2,
                    active_tunables_json = ?1, active_digest_hex = ?2,
                    lkg_revision = 2, lkg_tunables_json = ?1, lkg_digest_hex = ?2,
                    observation_started_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                    last_bundle_id = 'b-r12-s-rst', updated_at_ms = ?3
              WHERE scope_kind = 'sink' AND scope_id = 'aliyun-r12'",
            params![empty_sink_json, empty_sink_digest, now_ms],
        )
        .expect("R12-M4: operator reset_baseline on quarantined sink must succeed");

        // 7. R13-H5: Duplicate JSON keys along `$.policy.backup.drive_checksum_plus_envelope_verify`
        //    MUST ABORT on `policy_and_topology_revisions` insert!
        let orig_on_json = serde_json::to_string(&eff_on).unwrap();
        let dup_payload_json = orig_on_json.replacen(
            "\"drive_checksum_plus_envelope_verify\":true",
            "\"drive_checksum_plus_envelope_verify\":false,\"drive_checksum_plus_envelope_verify\":true",
            1,
        );
        assert_ne!(
            dup_payload_json, orig_on_json,
            "test fixture must inject duplicate drive_checksum_plus_envelope_verify key"
        );
        let dup_digest = "9".repeat(64);
        let h5_err = db
            .execute(
                "INSERT INTO policy_and_topology_revisions (
                     record_kind, record_key, content_digest_hex, schema_id,
                     payload_json, created_by, audit_reason, created_at_ms
                 ) VALUES (
                     'effective_dataset_policy', 'effective:ds-r12:dup', ?1,
                     'carrack-effective-dataset-policy/v1', ?2, 'op', 'duplicate key probe', ?3
                 )",
                params![dup_digest, dup_payload_json, now_ms],
            )
            .unwrap_err()
            .to_string();
        assert!(
            h5_err.contains(
                "forbids duplicate keys or non-boolean drive_checksum_plus_envelope_verify"
            ),
            "R13-H5: unexpected error {h5_err}"
        );

        // 8. R13-M8: Backdated `activated_at_ms` MUST NOT allow an expired approval in
        //    `dataset_policy_approvals` to enable `drive_checksum_plus_envelope_verify = true`!
        //    Currently `ds-r12` is at activation_seq = 3 with `eff_off` (`false`).
        db.execute(
            "INSERT INTO dataset_policy_approvals (
                 approval_ref, dataset_id, expected_predecessor_seq,
                 proposed_policy_content_digest_hex, approved_destinations_digest_hex,
                 retrospective_scope_digest_hex, approved_by, audit_reason,
                 approved_at_ms, expires_at_ms
             ) VALUES (
                 'appr-r13-expired', 'ds-r12', 3, ?1, ?2, NULL, 'cardea:human:op',
                 'expired lookup verify approval', ?3, ?4
             )",
            params![
                eff_on.policy_content_digest_hex,
                dest_on,
                now_ms - 60_000,
                now_ms - 10_000
            ],
        )
        .unwrap();
        let m8_err = db
            .execute(
                "INSERT INTO dataset_policy_activations (
                     dataset_id, activation_seq, predecessor_seq, archive_id,
                     physical_root_slug, policy_content_digest_hex, hard_policy_digest_hex,
                     allowed_envelope_digest_hex, approved_destinations_digest_hex,
                     change_class, retrospective_scope_json, retrospective_scope_digest_hex,
                     approval_ref, audit_reason, activated_by, activated_at_ms
                 ) VALUES (
                     'ds-r12', 4, 3, 'arch-r12', 'ds-r12', ?1, ?2, ?3, ?4,
                     'privileged_authorization_or_relaxation', NULL, NULL,
                     'appr-r13-expired', 'replay expired approval with backdated clock', 'op', ?5
                 )",
                params![
                    eff_on.policy_content_digest_hex,
                    eff_on.hard_policy_digest_hex,
                    eff_on.allowed_envelope_digest_hex,
                    dest_on,
                    now_ms - 20_000
                ],
            )
            .unwrap_err()
            .to_string();
        assert!(
            m8_err.contains("requires a live unexpired out-of-band approval"),
            "R13-M8: unexpected error {m8_err}"
        );

        // 9. R13-M7: Inserting a `sink_copy_verify` grant with `grant_schema_version = 1` MUST ABORT!
        db.execute(
            "INSERT INTO v2_write_attempts (
                 attempt_id, attempt_kind, dataset_id, generation_seq, winner_scope_id,
                 logical_object_id, repair_seq, plan_binding_digest_hex, bucket, physical_key,
                 incarnation_id, state, created_at_ms, upload_deadline_ms,
                 publication_deadline_ms, late_write_window_ends_at_ms, grant_ledger_epoch
             ) VALUES ('att-r13-s1', 'sink_copy_verify', 'ds-r12', 1, 'gdrive-r12', 'pack-s1', 0, ?1,
                       'gdrive-r12', 'carrack-v2-pack-s1.enc', 'inc-s1',
                       'live_uploading', ?2, ?3, ?4, ?5, 1)",
            params![plan_hex, now_ms, up_dl, pub_dl, late_end],
        )
        .unwrap();
        assert!(
            db.execute(
                "INSERT INTO v2_attempt_grants (
                     attempt_id, grant_operation, grant_schema_version, attempt_grant_digest_hex,
                     credential_grant_id, credential_grant_revision, issued_at_ms, grant_expires_at_ms, expires_at_ms
                 ) VALUES ('att-r13-s1', 'sink_copy_verify', 1, ?1, 'cred-r13', 1, ?2, ?3, ?4)",
                params!["3".repeat(64), now_ms, now_ms + 60_000, late_end + 86_400_000],
            )
            .is_err(),
            "R13-M7: sink_copy_verify grant with grant_schema_version = 1 must abort in D1"
        );

        // 10. R13-M3: Unrelated policy rotation on `ds-r12` (where enrollment baseline with
        //     `cf_proxy_max_concurrent_shards = {leg-cf: 2}` remains valid under the rotated
        //     policy, and the newly activated seq 4 has no `dataset_tunable_configs` row yet so
        //     `prev_tunables_json` is empty `{}`) MUST ABORT empty `{}` fallback during
        //     `reset_baseline`!
        let (eff_rot_valid, dest_rot_valid) = make_policy_for(
            "ds-r12",
            "arch-r12",
            "cat-r12",
            99,
            false,
            128 * 1024 * 1024,
        );
        db.execute(
            "INSERT INTO policy_and_topology_revisions (
                 record_kind, record_key, content_digest_hex, schema_id,
                 payload_json, created_by, audit_reason, created_at_ms
             ) VALUES (
                 'effective_dataset_policy', 'effective:ds-r12:rot99', ?1,
                 'carrack-effective-dataset-policy/v1', ?2, 'op', 'unrelated policy rotation', ?3
             )",
            params![
                eff_rot_valid.policy_content_digest_hex,
                serde_json::to_string(&eff_rot_valid).unwrap(),
                now_ms
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO dataset_policy_approvals (
                 approval_ref, dataset_id, expected_predecessor_seq,
                 proposed_policy_content_digest_hex, approved_destinations_digest_hex,
                 retrospective_scope_digest_hex, approved_by, audit_reason,
                 approved_at_ms, expires_at_ms
             ) VALUES (
                 'appr-r13-rot99', 'ds-r12', 3, ?1, ?2, NULL, 'cardea:human:op',
                 'approve unrelated rotation', ?3, ?4
             )",
            params![
                eff_rot_valid.policy_content_digest_hex,
                dest_rot_valid,
                now_ms,
                now_ms + 3_600_000
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO dataset_policy_activations (
                 dataset_id, activation_seq, predecessor_seq, archive_id,
                 physical_root_slug, policy_content_digest_hex, hard_policy_digest_hex,
                 allowed_envelope_digest_hex, approved_destinations_digest_hex,
                 change_class, retrospective_scope_json, retrospective_scope_digest_hex,
                 approval_ref, audit_reason, activated_by, activated_at_ms
             ) VALUES (
                 'ds-r12', 4, 3, 'arch-r12', 'ds-r12', ?1, ?2, ?3, ?4,
                 'audited_structural_change', NULL, NULL, 'appr-r13-rot99',
                 'unrelated rotation preserving baseline validity', 'op', ?5
             )",
            params![
                eff_rot_valid.policy_content_digest_hex,
                eff_rot_valid.hard_policy_digest_hex,
                eff_rot_valid.allowed_envelope_digest_hex,
                dest_rot_valid,
                now_ms
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r13-m3-bad', 'b-r13-m3-bad', 'req-r13-m3-bad', 'reset_baseline', 'dataset', 'ds-r12',
                       1, 2, ?1, ?1, 'op', 'r13-m3 empty fallback probe', NULL, 1, ?2, ?3)",
            params![empty_ds_json, now_ms, exp_ms],
        )
        .unwrap();
        let m3_err = db
            .execute(
                "UPDATE tier1_tuning_scopes
                    SET config_revision = 2,
                        active_tunables_json = ?1, active_digest_hex = ?2,
                        lkg_revision = 2, lkg_tunables_json = ?1, lkg_digest_hex = ?2,
                        policy_activation_seq = 4, policy_envelope_digest_hex = ?3,
                        lkg_policy_activation_seq = 4, lkg_policy_envelope_digest_hex = ?3,
                        synced_tunable_revision = 0,
                        observation_started_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                        last_bundle_id = 'b-r13-m3-bad', updated_at_ms = ?4
                  WHERE scope_kind = 'dataset' AND scope_id = 'ds-r12'",
                params![
                    empty_ds_json,
                    empty_ds_digest,
                    eff_rot_valid.allowed_envelope_digest_hex,
                    now_ms
                ],
            )
            .unwrap_err()
            .to_string();
        assert!(
            m3_err.contains("requires policy rotation invalidating enrollment baseline"),
            "R13-M3: unexpected error {m3_err}"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "full-schema SQLite and pure Rust regression covering R14-H1 post-R2-retirement backup_repair_copy grant publication and R14-H7 sealed per-account cf_proxy_max_concurrent_shards caps across apply, rollback, and reset_baseline"
    )]
    fn r14_h1_repair_grant_and_h7_sealed_account_shard_caps() {
        use carrack_backup_contract::dataset_policy::{
            ArchiveLifecycleMode, BackupPlacementPolicy, CompactionTargetPolicy,
            CostGuardrailsPolicy, CostOverBudgetAction, DATASET_POLICY_PRESET_SCHEMA,
            DATASET_SPEC_SCHEMA, DatasetPolicyOverrides, DatasetPolicyPreset,
            DatasetPolicyTemplate, DatasetSpec, EncryptionMode, FreshnessAlertTier,
            FreshnessSloPolicy, IngestFlushPolicy, IngestMode, LegDirection, PackFormat,
            PackingPolicy, PinnedPresetRef, PriorityClass, QuotaSharePolicy, Replayability,
            SchedulingPolicy, ScrubPolicy, SinkAuthorityClass, SinkInventoryEntry,
            SinkTransportClass, SloCostPolicy, StagingRetentionPolicy, TunableEnvelopeBounds,
            TunableRangeU16, TunableRangeU32, TunableRangeU64, compile_effective_dataset_policy,
            compile_preset_digest, compute_approved_destinations_digest,
        };

        let db = migrated_db();
        let now_ms = sqlite_live_now_ms();
        let exp_ms = now_ms + 86_400_000;
        let plan_hex = "a".repeat(64);

        // ------------------------------------------------------------------
        // Part 1: R14-H7 pure resolver + full-schema SQLite apply/rollback/reset_baseline
        // ------------------------------------------------------------------
        let sinks = vec![
            SinkInventoryEntry {
                sink_id: "sink-r14-a".to_owned(),
                account_id: "acct-r14-shared".to_owned(),
                physical_destination_key: "aliyun:r14a".to_owned(),
                endpoint_generation: "eg-r14-a".to_owned(),
                capability_revision: plan_hex.clone(),
                authority_class: SinkAuthorityClass::AuthoritativeBackup,
                transport_class: SinkTransportClass::CloudApi,
                failure_domain: "fd-r14-a".to_owned(),
                is_non_deletable_or_local: false,
                uses_managed_third_party_issuer: false,
                carrenc1_supported: true,
                max_encoded_pack_bytes: 512 * 1024 * 1024,
                tags: BTreeMap::new(),
                active: true,
            },
            SinkInventoryEntry {
                sink_id: "sink-r14-other".to_owned(),
                account_id: "acct-r14-other".to_owned(),
                physical_destination_key: "gdrive:r14".to_owned(),
                endpoint_generation: "eg-r14-o".to_owned(),
                capability_revision: plan_hex.clone(),
                authority_class: SinkAuthorityClass::AuthoritativeBackup,
                transport_class: SinkTransportClass::CloudApi,
                failure_domain: "fd-r14-o".to_owned(),
                is_non_deletable_or_local: false,
                uses_managed_third_party_issuer: false,
                carrenc1_supported: true,
                max_encoded_pack_bytes: 512 * 1024 * 1024,
                tags: BTreeMap::new(),
                active: true,
            },
        ];
        let preset = DatasetPolicyPreset {
            schema: DATASET_POLICY_PRESET_SCHEMA.to_owned(),
            preset_id: "r14-preset".to_owned(),
            preset_revision: 1,
            template: DatasetPolicyTemplate {
                replayability: Replayability::ReplayableUpstream,
                ingest_mode: IngestMode::StreamCollector,
                layout_spec_ref: "layout:r14:v1".to_owned(),
                packing: PackingPolicy {
                    pack_format: PackFormat::Carrpkv2,
                    member_zstd_level: None,
                    extent_bytes: None,
                    compaction_enabled: true,
                    ingest_flush: IngestFlushPolicy {
                        max_flush_age_ms: 300_000,
                        target_ingest_bytes: 32 * 1024 * 1024,
                        max_members: 1_024,
                    },
                    compaction_target: CompactionTargetPolicy {
                        min_pack_bytes: 32 * 1024 * 1024,
                        target_pack_bytes: 128 * 1024 * 1024,
                        max_encoded_pack_bytes: 256 * 1024 * 1024,
                        max_flush_age_ms: 1_800_000,
                        max_members: 1_024,
                    },
                },
                encryption_mode: EncryptionMode::Carrenc1Required,
                backup: BackupPlacementPolicy {
                    required_sinks: vec!["sink-r14-a".to_owned(), "sink-r14-other".to_owned()],
                    candidate_selector: None,
                    min_authoritative_replicas: 2,
                    min_distinct_failure_domains: 2,
                    min_non_deletable_or_local_domains: 0,
                    allow_managed_third_party_issuer: false,
                    drive_checksum_plus_envelope_verify: false,
                    discard_policy: None,
                    single_sink_recovery: None,
                    async_mirrors: Vec::new(),
                    read_preference: Vec::new(),
                },
                scheduling: SchedulingPolicy {
                    topology_legs: vec![TopologyLegPolicy::CfProxy {
                        leg_id: "leg-cf".to_owned(),
                        source_pool: "r2_staging".to_owned(),
                        target_sink: "sink-r14-a".to_owned(),
                        direction: LegDirection::Upload,
                        topology_revision_digest_hex: "b".repeat(64),
                        chunk_alignment_bytes: 256 * 1024,
                        max_concurrent_shards: 2,
                    }],
                    executor_pool_id: "default".to_owned(),
                    priority_class: PriorityClass::Normal,
                    quota_share: QuotaSharePolicy {
                        weight: 100,
                        max_daily_file_creates: None,
                        max_daily_upload_bytes: None,
                    },
                },
                delivery_subscriptions: Vec::new(),
                retention: StagingRetentionPolicy {
                    safety_delay_ms: 3_600_000,
                    warm_cache_ttl_ms: 3_600_000,
                    max_staging_bytes: 10 * 1024 * 1024 * 1024,
                    archive_lifecycle: ArchiveLifecycleMode::Permanent,
                    deletion_protection: false,
                },
                scrub: ScrubPolicy {
                    inventory_cadence_days: 7,
                    full_scrub_cycle_days: 30,
                },
                slo_cost: SloCostPolicy {
                    freshness_alert_tier: FreshnessAlertTier::L2Digest,
                    freshness_slo: FreshnessSloPolicy {
                        max_ingest_lag_ms: 600_000,
                        max_backup_rpo_lag_ms: 3_600_000,
                        max_consumer_lag_ms: 3_600_000,
                    },
                    cost_guardrails: CostGuardrailsPolicy {
                        monthly_staging_budget_cents: 500,
                        monthly_transfer_budget_cents: 500,
                        over_budget_action: CostOverBudgetAction::AlertOnly,
                    },
                },
                tunable_bounds: Some(TunableEnvelopeBounds {
                    ingest_max_flush_age_ms: TunableRangeU64 {
                        min: 60_000,
                        max: 600_000,
                    },
                    ingest_target_bytes: TunableRangeU64 {
                        min: 16 * 1024 * 1024,
                        max: 128 * 1024 * 1024,
                    },
                    ingest_max_members: TunableRangeU32 {
                        min: 64,
                        max: 2_048,
                    },
                    compaction_min_pack_bytes: TunableRangeU64 {
                        min: 16 * 1024 * 1024,
                        max: 128 * 1024 * 1024,
                    },
                    compaction_target_pack_bytes: TunableRangeU64 {
                        min: 16 * 1024 * 1024,
                        max: 128 * 1024 * 1024,
                    },
                    compaction_max_flush_age_ms: TunableRangeU64 {
                        min: 300_000,
                        max: 3_600_000,
                    },
                    compaction_max_members: TunableRangeU32 {
                        min: 64,
                        max: 2_048,
                    },
                    cf_proxy_max_concurrent_shards: TunableRangeU16 { min: 1, max: 8 },
                    allowed_priority_classes: BTreeSet::from([PriorityClass::Normal]),
                    quota_weight: TunableRangeU16 { min: 10, max: 200 },
                    warm_cache_ttl_ms: TunableRangeU64 {
                        min: 600_000,
                        max: 7_200_000,
                    },
                    max_staging_bytes: TunableRangeU64 {
                        min: 1024 * 1024 * 1024,
                        max: 20 * 1024 * 1024 * 1024,
                    },
                    scrub_inventory_cadence_days: TunableRangeU16 { min: 1, max: 7 },
                    scrub_full_cycle_days: TunableRangeU16 { min: 7, max: 30 },
                    monthly_staging_budget_cents: TunableRangeU64 {
                        min: 100,
                        max: 1_000,
                    },
                    monthly_transfer_budget_cents: TunableRangeU64 {
                        min: 100,
                        max: 1_000,
                    },
                }),
            },
        };
        let preset_digest = compile_preset_digest(&preset).unwrap();
        let spec = DatasetSpec {
            schema: DATASET_SPEC_SCHEMA.to_owned(),
            dataset_id: "ds-r14-sh".to_owned(),
            archive_id: "arch-r14".to_owned(),
            physical_root_slug: "ds-r14-sh".to_owned(),
            catalog_ids: vec!["cat-r14".to_owned()],
            pinned_preset: PinnedPresetRef {
                preset_id: preset.preset_id.clone(),
                preset_revision: preset.preset_revision,
                preset_digest_hex: preset_digest,
            },
            overrides: DatasetPolicyOverrides::default(),
        };
        let eff_r14 = compile_effective_dataset_policy(&spec, &preset, &sinks).unwrap();
        let dest_r14 = compute_approved_destinations_digest(&eff_r14).unwrap();
        let eff_r14_json = serde_json::to_string(&eff_r14).unwrap();

        // Pure Rust cap parser rejects non-canonical / out-of-range values and computes MIN across siblings.
        assert_eq!(
            parse_sealed_account_shard_cap_tag(&BTreeMap::from([(
                "cf_account_max_concurrent_shards".to_owned(),
                "4".to_owned()
            )])),
            Some(4)
        );
        for bad in ["0", "9", "04", " 4 ", "four", ""] {
            assert_eq!(
                parse_sealed_account_shard_cap_tag(&BTreeMap::from([(
                    "cf_account_max_concurrent_shards".to_owned(),
                    bad.to_owned()
                )])),
                None,
                "non-canonical cap '{bad}' must fail closed"
            );
        }
        let sealed_rows = vec![
            SinkAccountCapRow {
                sink_id: "sink-r14-a".to_owned(),
                account_id: "acct-r14-shared".to_owned(),
                status: "active".to_owned(),
                tags_json: r#"{"cf_account_max_concurrent_shards":"6"}"#.to_owned(),
            },
            SinkAccountCapRow {
                sink_id: "sink-r14-b".to_owned(),
                account_id: "acct-r14-shared".to_owned(),
                status: "active".to_owned(),
                tags_json: r#"{"cf_account_max_concurrent_shards":"4"}"#.to_owned(),
            },
        ];
        assert_eq!(
            compute_cf_proxy_leg_account_caps_from_inventory(&eff_r14, &sealed_rows, false)
                .get("leg-cf")
                .copied(),
            Some(4)
        );
        // R15-L2: A `draining` or `quarantined` sibling on the same account still lowers the cap
        // (and an unsealed draining sibling fails closed), while a `draining` target sink itself
        // is rejected when `allow_non_active_for_reset == false` and accepted on `reset_baseline`.
        let draining_sibling_rows = vec![
            sealed_rows[0].clone(),
            SinkAccountCapRow {
                sink_id: "sink-r14-b".to_owned(),
                account_id: "acct-r14-shared".to_owned(),
                status: "draining".to_owned(),
                tags_json: r#"{"cf_account_max_concurrent_shards":"3"}"#.to_owned(),
            },
        ];
        assert_eq!(
            compute_cf_proxy_leg_account_caps_from_inventory(
                &eff_r14,
                &draining_sibling_rows,
                false
            )
            .get("leg-cf")
            .copied(),
            Some(3),
            "R15-L2: draining sibling with lower cap must tighten shared account ceiling"
        );
        let draining_target_rows = vec![
            SinkAccountCapRow {
                sink_id: "sink-r14-a".to_owned(),
                account_id: "acct-r14-shared".to_owned(),
                status: "draining".to_owned(),
                tags_json: r#"{"cf_account_max_concurrent_shards":"6"}"#.to_owned(),
            },
            sealed_rows[1].clone(),
        ];
        assert!(
            compute_cf_proxy_leg_account_caps_from_inventory(
                &eff_r14,
                &draining_target_rows,
                false
            )
            .is_empty(),
            "R15-L2: draining target sink must remain ineligible for non-reset mutations"
        );
        assert_eq!(
            compute_cf_proxy_leg_account_caps_from_inventory(&eff_r14, &draining_target_rows, true)
                .get("leg-cf")
                .copied(),
            Some(4),
            "R15-L2: draining target sink remains eligible for reset_baseline under sibling MIN cap"
        );
        let partial_unsealed = vec![
            sealed_rows[0].clone(),
            SinkAccountCapRow {
                sink_id: "sink-r14-b".to_owned(),
                account_id: "acct-r14-shared".to_owned(),
                status: "draining".to_owned(),
                tags_json: "{}".to_owned(),
            },
        ];
        assert!(
            compute_cf_proxy_leg_account_caps_from_inventory(&eff_r14, &partial_unsealed, false)
                .is_empty(),
            "R15-L2: unsealed draining sibling must fail closed"
        );

        // Seed full-schema executor, two sibling sinks on `acct-r14-shared`, dataset, and policy.
        db.execute(
            "INSERT INTO executors (
                 executor_id, name, kind, provider, source_region, failure_domain,
                 generation, status, capabilities_digest_hex, last_observed_at_ms,
                 created_at_ms, updated_at_ms
             ) VALUES ('exec-r14', 'exec-r14', 'hawk', 'hawk', 'ap', 'fd1', 1, 'ready', ?1, ?2, ?2, ?2)",
            params![plan_hex, now_ms],
        )
        .unwrap();
        for (sid, eg, cap_tag) in [
            (
                "sink-r14-a",
                "eg-r14-a",
                r#"{"cf_provider_kind":"aliyun_drive","cf_account_max_concurrent_shards":"6"}"#,
            ),
            (
                "sink-r14-b",
                "eg-r14-b",
                r#"{"cf_provider_kind":"aliyun_drive","cf_account_max_concurrent_shards":"4"}"#,
            ),
        ] {
            db.execute(
                "INSERT INTO v2_archive_sink_inventory (
                     sink_id, observed_by_executor_id, observed_by_executor_generation,
                     account_id, physical_destination_key, endpoint_generation, capability_revision,
                     authority_class, transport_class, failure_domain,
                     is_non_deletable_or_local, uses_managed_third_party_issuer, carrenc1_supported,
                     max_encoded_pack_bytes, status, tags_json,
                     observed_at_ms, observation_ttl_ms, activated_by, activated_at_ms,
                     updated_at_ms, circuit_state
                 ) VALUES (
                     ?1, 'exec-r14', 1, 'acct-r14-shared', ?1, ?2, ?3,
                     'authoritative_backup', 'cloud_api', 'fd-r14',
                     0, 0, 1, 268435456, 'observed', ?4, ?5, 3600000, NULL, NULL, ?5, 'healthy'
                 )",
                params![sid, eg, plan_hex, cap_tag, now_ms],
            )
            .unwrap();
            db.execute(
                "UPDATE v2_archive_sink_inventory SET status = 'active', activated_by = 'op', activated_at_ms = ?1 WHERE sink_id = ?2",
                params![now_ms, sid],
            )
            .unwrap();
        }
        db.execute(
            "INSERT INTO sources VALUES ('src-r14', 'src-r14', 'fixture', 'active', ?1, ?1)",
            params![now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO datasets (
                 dataset_id, source_id, name, source_region, sync_policy_json,
                 policy_generation, status, created_at_ms, updated_at_ms
             ) VALUES ('ds-r14-sh', 'src-r14', 'ds-r14-sh', 'ap', '{}', 1, 'active', ?1, ?1)",
            params![now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO task_raw_retention_worker (
                 worker_id, lease_owner, lease_expires_at_ms, last_started_at_ms,
                 last_completed_at_ms, last_report_json
             ) VALUES ('raw-retention', 'cutover:r14', ?2, ?1, ?1, '{}')
             ON CONFLICT(worker_id) DO UPDATE SET
                 lease_owner = excluded.lease_owner,
                 lease_expires_at_ms = excluded.lease_expires_at_ms",
            params![now_ms, now_ms + 3_600_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO retention_holds VALUES
                 ('hold-ds-r14', 'dataset', 'ds-r14-sh', 'V2 cutover hold', 'test', ?1, NULL, NULL)",
            params![now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO dataset_retention_owners VALUES
                 ('ds-r14-sh', 'v2_quorum_controller', 'hold-ds-r14', 'cutover:r14', ?1, 'Cutover ds-r14')",
            params![now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO dataset_identity_reservations VALUES
                 ('dataset_archive', '*', 'arch-r14', 'ds-r14-sh', 'arch-r14', 'ds-r14-sh', 1, 'v2_dataset_registry', ?1)",
            params![now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO catalogs (
                 catalog_id, dataset_id, source_bucket, source_scope_digest_hex,
                 policy_generation, active_generation, committed_sequence,
                 committed_state_root_hex, state, created_at_ms, updated_at_ms
             ) VALUES ('cat-r14', 'ds-r14-sh', 'src-b', ?1, 1, 1, 0, NULL, 'active', ?2, ?2)",
            params![plan_hex, now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO policy_and_topology_revisions (
                 record_kind, record_key, content_digest_hex, schema_id,
                 payload_json, created_by, audit_reason, created_at_ms
             ) VALUES (
                 'effective_dataset_policy', 'effective:ds-r14-sh:' || ?1, ?1,
                 'carrack-effective-dataset-policy/v1', ?2, 'op', 'seed r14 policy revision', ?3
             )",
            params![eff_r14.policy_content_digest_hex, eff_r14_json, now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO dataset_policy_approvals (
                 approval_ref, dataset_id, expected_predecessor_seq,
                 proposed_policy_content_digest_hex, approved_destinations_digest_hex,
                 retrospective_scope_digest_hex, approved_by, audit_reason,
                 approved_at_ms, expires_at_ms
             ) VALUES ('appr-r14-1', 'ds-r14-sh', 0, ?1, ?2, NULL, 'cardea:human:op', 'seed r14 policy', ?3, ?4)",
            params![eff_r14.policy_content_digest_hex, dest_r14, now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO dataset_policy_activations (
                 dataset_id, activation_seq, predecessor_seq, archive_id,
                 physical_root_slug, policy_content_digest_hex, hard_policy_digest_hex,
                 allowed_envelope_digest_hex, approved_destinations_digest_hex,
                 change_class, retrospective_scope_json, retrospective_scope_digest_hex,
                 approval_ref, audit_reason, activated_by, activated_at_ms
             ) VALUES (
                 'ds-r14-sh', 1, 0, 'arch-r14', 'ds-r14-sh', ?1, ?2, ?3, ?4,
                 'initial_activation', NULL, NULL, 'appr-r14-1', 'initial r14', 'op', ?5
             )",
            params![
                eff_r14.policy_content_digest_hex,
                eff_r14.hard_policy_digest_hex,
                eff_r14.allowed_envelope_digest_hex,
                dest_r14,
                now_ms
            ],
        )
        .unwrap();

        let mk_ds = |shards: u16| {
            let mut m = BTreeMap::new();
            m.insert("leg-cf".to_owned(), shards);
            let cfg = Tier1ScopeConfig::Dataset(DatasetTier1Tunables {
                cf_proxy_max_concurrent_shards: m.clone(),
                ..Default::default()
            });
            let (j, d) = cfg.canonical_json_and_digest().unwrap();
            let mut app = empty_applied_tunables();
            app.cf_proxy_max_concurrent_shards = m;
            (j, d, serde_json::to_string(&app).unwrap())
        };
        let (sh2_json, sh2_dig, sh2_app) = mk_ds(2);
        let (sh4_json, sh4_dig, sh4_app) = mk_ds(4);
        let (sh5_json, sh5_dig, sh5_app) = mk_ds(5);

        // 1a. Apply 2 -> 4 SUCCEEDS (<= sibling MIN cap 4)!
        db.execute(
            "INSERT INTO dataset_tunable_configs (
                 dataset_id, activation_seq, allowed_envelope_digest_hex,
                 config_revision, tunables_json, updated_by, audit_reason, updated_at_ms
             ) VALUES ('ds-r14-sh', 1, ?1, 1, ?2, 'tuner', 'apply shards 4', ?3)",
            params![eff_r14.allowed_envelope_digest_hex, sh4_app, now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r14-app4', 'b-r14-app4', 'req-r14-app4', 'apply', 'dataset', 'ds-r14-sh',
                       0, 1, ?1, ?2, 'tuner', 'apply sealed shard 4', NULL, 0, ?3, ?4)",
            params![sh2_json, sh4_json, now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_scopes (
                 scope_kind, scope_id, config_revision,
                 active_tunables_json, active_digest_hex,
                 lkg_revision, lkg_tunables_json, lkg_digest_hex,
                 baseline_tunables_json, baseline_digest_hex,
                 policy_activation_seq, policy_envelope_digest_hex,
                 lkg_policy_activation_seq, lkg_policy_envelope_digest_hex,
                 baseline_policy_activation_seq, baseline_policy_envelope_digest_hex,
                 synced_tunable_revision, observation_started_at_ms,
                 last_applied_at_ms, last_applied_by, last_bundle_id, updated_at_ms
             ) VALUES ('dataset', 'ds-r14-sh', 1, ?1, ?2, 0, ?3, ?4, ?3, ?4, 1, ?5, 1, ?5, 1, ?5, 1,
                       CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                       ?6, 'tuner', 'b-r14-app4', ?6)",
            params![
                sh4_json,
                sh4_dig,
                sh2_json,
                sh2_dig,
                eff_r14.allowed_envelope_digest_hex,
                now_ms
            ],
        )
        .expect("R14-H7: apply 2->4 within sealed sibling MIN cap 4 must succeed");

        // 1b. Apply 4 -> 5 ABORTS (> sibling MIN cap 4, even though sink-r14-a itself says 6)!
        db.execute_batch("SAVEPOINT r14_bad_apply;").unwrap();
        db.execute(
            "UPDATE dataset_tunable_configs
                SET config_revision = 2, tunables_json = ?1, updated_at_ms = ?2
              WHERE dataset_id = 'ds-r14-sh'",
            params![sh5_app, now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r14-app5', 'b-r14-app5', 'req-r14-app5', 'apply', 'dataset', 'ds-r14-sh',
                       1, 2, ?1, ?2, 'tuner', 'apply shards 5 exceeding sibling cap 4', NULL, 0, ?3, ?4)",
            params![sh4_json, sh5_json, now_ms, exp_ms],
        )
        .unwrap();
        assert!(
            db.execute(
                "UPDATE tier1_tuning_scopes
                    SET config_revision = 2, active_tunables_json = ?1, active_digest_hex = ?2,
                        synced_tunable_revision = 2,
                        observation_started_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                        last_bundle_id = 'b-r14-app5', updated_at_ms = ?3
                  WHERE scope_kind = 'dataset' AND scope_id = 'ds-r14-sh'",
                params![sh5_json, sh5_dig, now_ms],
            )
            .is_err(),
            "R14-H7: apply exceeding sibling MIN cap 4 must abort in D1"
        );
        db.execute_batch("ROLLBACK TO SAVEPOINT r14_bad_apply; RELEASE SAVEPOINT r14_bad_apply;")
            .unwrap();

        // 1b-ii (R15-L2): Moving sibling `sink-r14-b` (cap 4) to `draining` MUST STILL enforce
        // cap 4 on `apply` (4 -> 5 still aborts in D1!), proving draining siblings with in-flight
        // uploads on the same account cannot be bypassed by `si2.status = 'active'`.
        db.execute_batch("SAVEPOINT r15_draining_sib;").unwrap();
        db.execute(
            "UPDATE v2_archive_sink_inventory SET status = 'draining' WHERE sink_id = 'sink-r14-b'",
            [],
        )
        .unwrap();
        db.execute(
            "UPDATE dataset_tunable_configs
                SET config_revision = 2, tunables_json = ?1, updated_at_ms = ?2
              WHERE dataset_id = 'ds-r14-sh'",
            params![sh5_app, now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r15-dr5', 'b-r15-dr5', 'req-r15-dr5', 'apply', 'dataset', 'ds-r14-sh',
                       1, 2, ?1, ?2, 'tuner', 'apply shards 5 exceeding draining sibling cap 4', NULL, 0, ?3, ?4)",
            params![sh4_json, sh5_json, now_ms, exp_ms],
        )
        .unwrap();
        assert!(
            db.execute(
                "UPDATE tier1_tuning_scopes
                    SET config_revision = 2, active_tunables_json = ?1, active_digest_hex = ?2,
                        synced_tunable_revision = 2,
                        observation_started_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                        last_bundle_id = 'b-r15-dr5', updated_at_ms = ?3
                  WHERE scope_kind = 'dataset' AND scope_id = 'ds-r14-sh'",
                params![sh5_json, sh5_dig, now_ms],
            )
            .is_err(),
            "R15-L2: apply exceeding draining sibling MIN cap 4 must abort in D1"
        );
        db.execute_batch(
            "ROLLBACK TO SAVEPOINT r15_draining_sib; RELEASE SAVEPOINT r15_draining_sib;",
        )
        .unwrap();

        // 1c. Rollback 4 -> 2 SUCCEEDS under sealed cap 4!
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r14-rb2', 'b-r14-rb2', 'req-r14-rb2', 'rollback', 'dataset', 'ds-r14-sh',
                       1, 2, ?1, ?2, 'tuner', 'rollback sealed shard 4->2', NULL, 0, ?3, ?4)",
            params![sh4_json, sh2_json, now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "UPDATE dataset_tunable_configs
                SET config_revision = 2, tunables_json = ?1, updated_at_ms = ?2
              WHERE dataset_id = 'ds-r14-sh'",
            params![sh2_app, now_ms],
        )
        .unwrap();
        db.execute(
            "UPDATE tier1_tuning_scopes
                SET config_revision = 2, active_tunables_json = ?1, active_digest_hex = ?2,
                    synced_tunable_revision = 2,
                    observation_started_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                    last_bundle_id = 'b-r14-rb2', updated_at_ms = ?3
              WHERE scope_kind = 'dataset' AND scope_id = 'ds-r14-sh'",
            params![sh2_json, sh2_dig, now_ms],
        )
        .expect("R14-H7: rollback 4->2 within sealed cap 4 must succeed");

        // 1d. Re-apply 2 -> 4, mark sink-r14-a `draining`, then `reset_baseline` 4 -> 2 SUCCEEDS!
        db.execute(
            "UPDATE dataset_tunable_configs
                SET config_revision = 3, tunables_json = ?1, updated_at_ms = ?2
              WHERE dataset_id = 'ds-r14-sh'",
            params![sh4_app, now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r14-app4b', 'b-r14-app4b', 'req-r14-app4b', 'apply', 'dataset', 'ds-r14-sh',
                       2, 3, ?1, ?2, 'tuner', 're-apply shard 4', NULL, 0, ?3, ?4)",
            params![sh2_json, sh4_json, now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "UPDATE tier1_tuning_scopes
                SET config_revision = 3, active_tunables_json = ?1, active_digest_hex = ?2,
                    synced_tunable_revision = 3,
                    observation_started_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                    last_bundle_id = 'b-r14-app4b', updated_at_ms = ?3
              WHERE scope_kind = 'dataset' AND scope_id = 'ds-r14-sh'",
            params![sh4_json, sh4_dig, now_ms],
        )
        .unwrap();
        db.execute(
            "UPDATE v2_archive_sink_inventory SET status = 'draining' WHERE sink_id = 'sink-r14-a'",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO tier1_tuning_audit_events (
                 event_id, bundle_id, apply_request_id, action, scope_kind, scope_id,
                 prev_revision, new_revision, prev_tunables_json, new_tunables_json,
                 actor, reason, evidence_ref, freeze_epoch, created_at_ms, expires_at_ms
             ) VALUES ('evt-r14-rst2', 'b-r14-rst2', 'req-r14-rst2', 'reset_baseline', 'dataset', 'ds-r14-sh',
                       3, 4, ?1, ?2, 'op', 'reset baseline 4->2 while draining', NULL, 0, ?3, ?4)",
            params![sh4_json, sh2_json, now_ms, exp_ms],
        )
        .unwrap();
        db.execute(
            "UPDATE dataset_tunable_configs
                SET config_revision = 4, tunables_json = ?1, updated_at_ms = ?2
              WHERE dataset_id = 'ds-r14-sh'",
            params![sh2_app, now_ms],
        )
        .unwrap();
        db.execute(
            "UPDATE tier1_tuning_scopes
                SET config_revision = 4,
                    active_tunables_json = ?1, active_digest_hex = ?2,
                    lkg_revision = 4, lkg_tunables_json = ?1, lkg_digest_hex = ?2,
                    synced_tunable_revision = 4,
                    observation_started_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                    last_bundle_id = 'b-r14-rst2', updated_at_ms = ?3
              WHERE scope_kind = 'dataset' AND scope_id = 'ds-r14-sh'",
            params![sh2_json, sh2_dig, now_ms],
        )
        .expect("R14-H7: reset_baseline 4->2 must succeed under sealed account cap even while draining");

        // ------------------------------------------------------------------
        // Part 2: R14-H1 post-R2-retirement `backup_repair_copy` grant + publication in full schema
        // ------------------------------------------------------------------
        let up_dl = now_ms + 300_000;
        let pub_dl = now_ms + 600_000;
        let late_end = now_ms + 900_000;
        let cipher_sha = "a".repeat(64);
        let grant_dig_0 = "1".repeat(64);
        let grant_dig_1 = "2".repeat(64);

        // Predecessor winner (repair_seq = 0) on sink-r14-a via `sink_copy_verify` grant.
        db.execute(
            "INSERT INTO v2_write_attempts (
                 attempt_id, attempt_kind, dataset_id, generation_seq, winner_scope_id,
                 logical_object_id, repair_seq, plan_binding_digest_hex, bucket, physical_key,
                 incarnation_id, state, created_at_ms, upload_deadline_ms,
                 publication_deadline_ms, late_write_window_ends_at_ms,
                 uploaded_at_ms, grant_ledger_epoch
             ) VALUES (
                 'att-r14-orig', 'sink_copy_verify', 'ds-r14-sh', 1, 'sink-r14-a',
                 'pack-1', 0, ?1, 'sink-r14-a', 'carrack-v2-pack-1-orig.enc',
                 'inc-orig', 'live_uploading', ?2, ?3, ?4, ?5, NULL, 1
             )",
            params![cipher_sha, now_ms, up_dl, pub_dl, late_end],
        )
        .unwrap();
        db.execute(
            "UPDATE v2_write_attempts SET state = 'live_uploaded', uploaded_at_ms = ?1 WHERE attempt_id = 'att-r14-orig'",
            params![now_ms],
        )
        .unwrap();
        // `sink_copy_verify` attempt MUST NOT accept a `backup_repair_copy` grant!
        assert!(
            db.execute(
                "INSERT INTO v2_attempt_grants (
                     attempt_id, grant_operation, grant_schema_version, attempt_grant_digest_hex,
                     credential_grant_id, credential_grant_revision,
                     issued_at_ms, grant_expires_at_ms, expires_at_ms
                 ) VALUES (
                     'att-r14-orig', 'backup_repair_copy', 2, ?1, 'grant-a', 1, ?2, ?3, ?4
                 )",
                params![grant_dig_0, now_ms, pub_dl, late_end + 86_400_000],
            )
            .is_err(),
            "R14-H1: sink_copy_verify attempt must reject backup_repair_copy grant"
        );
        db.execute(
            "INSERT INTO v2_attempt_grants (
                 attempt_id, grant_operation, grant_schema_version, attempt_grant_digest_hex,
                 credential_grant_id, credential_grant_revision,
                 issued_at_ms, grant_expires_at_ms, expires_at_ms
             ) VALUES (
                 'att-r14-orig', 'sink_copy_verify', 2, ?1, 'grant-a', 1, ?2, ?3, ?4
             )",
            params![grant_dig_0, now_ms, pub_dl, late_end + 86_400_000],
        )
        .unwrap();
        db.execute(
            "INSERT INTO v2_publication_winners (
                 dataset_id, generation_seq, winner_scope_id, logical_object_id, repair_seq,
                 winning_attempt_id, bucket, physical_key, incarnation_id,
                 remote_drive_id, remote_file_id, remote_revision_id, remote_content_hash,
                 cipher_sha256_hex, encoded_bytes, published_at_ms,
                 verified_attempt_grant_digest_hex, verified_receipt_completed_at_ms,
                 verified_credential_grant_revision
             ) VALUES (
                 'ds-r14-sh', 1, 'sink-r14-a', 'pack-1', 0,
                 'att-r14-orig', 'sink-r14-a', 'carrack-v2-pack-1-orig.enc', 'inc-orig',
                 'drv-a', 'file-orig', 'rev-orig', ?1, ?1, 4096, ?2, ?3, ?2, 1
             )",
            params![cipher_sha, now_ms, grant_dig_0],
        )
        .unwrap();

        // Post-R2-retirement repair attempt (`repair_seq = 1`) authorized via `backup_repair_copy` grant!
        db.execute(
            "INSERT INTO v2_write_attempts (
                 attempt_id, attempt_kind, dataset_id, generation_seq, winner_scope_id,
                 logical_object_id, repair_seq, plan_binding_digest_hex, bucket, physical_key,
                 incarnation_id, state, created_at_ms, upload_deadline_ms,
                 publication_deadline_ms, late_write_window_ends_at_ms,
                 uploaded_at_ms, grant_ledger_epoch
             ) VALUES (
                 'att-r14-rep1', 'backup_repair_copy', 'ds-r14-sh', 1, 'sink-r14-a',
                 'pack-1', 1, ?1, 'sink-r14-a', 'carrack-v2-pack-1-rep1.enc',
                 'inc-rep1', 'live_uploading', ?2, ?3, ?4, ?5, NULL, 1
             )",
            params![cipher_sha, now_ms, up_dl, pub_dl, late_end],
        )
        .unwrap();
        db.execute(
            "UPDATE v2_write_attempts SET state = 'live_uploaded', uploaded_at_ms = ?1 WHERE attempt_id = 'att-r14-rep1'",
            params![now_ms],
        )
        .unwrap();
        db.execute(
            "INSERT INTO v2_attempt_grants (
                 attempt_id, grant_operation, grant_schema_version, attempt_grant_digest_hex,
                 credential_grant_id, credential_grant_revision,
                 issued_at_ms, grant_expires_at_ms, expires_at_ms
             ) VALUES (
                 'att-r14-rep1', 'backup_repair_copy', 2, ?1, 'grant-a', 2, ?2, ?3, ?4
             )",
            params![grant_dig_1, now_ms, pub_dl, late_end + 86_400_000],
        )
        .expect("R14-H1: backup_repair_copy grant must insert cleanly into v2_attempt_grants");
        db.execute(
            "INSERT INTO v2_publication_winners (
                 dataset_id, generation_seq, winner_scope_id, logical_object_id, repair_seq,
                 winning_attempt_id, bucket, physical_key, incarnation_id,
                 remote_drive_id, remote_file_id, remote_revision_id, remote_content_hash,
                 cipher_sha256_hex, encoded_bytes, published_at_ms,
                 verified_attempt_grant_digest_hex, verified_receipt_completed_at_ms,
                 verified_credential_grant_revision
             ) VALUES (
                 'ds-r14-sh', 1, 'sink-r14-a', 'pack-1', 1,
                 'att-r14-rep1', 'sink-r14-a', 'carrack-v2-pack-1-rep1.enc', 'inc-rep1',
                 'drv-a', 'file-rep1', 'rev-rep1', ?1, ?1, 4096, ?2, ?3, ?2, 2
             )",
            params![cipher_sha, now_ms, grant_dig_1],
        )
        .expect(
            "R14-H1: backup_repair_copy attempt with backup_repair_copy grant must publish cleanly",
        );
    }
}
