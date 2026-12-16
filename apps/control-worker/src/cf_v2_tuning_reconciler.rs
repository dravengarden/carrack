//! Wave 2 shadow tuning. P2-02 owns metric ingestion and the committed final
//! copy denominator. This module only mutates isolated tuning audit authority.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use carrack_backup_contract::ai_tuning::ScopeValidationContext;
use carrack_backup_contract::ai_tuning::shadow::{
    SHADOW_AUTO_OPERATION_PREFIX, SHADOW_TUNING_WEEK_MS, ShadowTunables, ShadowTuningAction,
    ShadowTuningChange, ShadowTuningFreezeChange, ShadowTuningKind, ShadowTuningPreview,
    ShadowTuningReceipt, ShadowTuningStatus, ShadowTuningTarget, shadow_dataset_context,
};
use carrack_backup_contract::dataset_policy::{
    CompiledShadowPolicy, MAX_D1_SAFE_INTEGER, SHADOW_POLICY_SCHEMA,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use worker::wasm_bindgen::JsValue;
use worker::{D1Database, Env, Response, Result};

use crate::cf_v2_meter_ingest::{LaneMeters, ObservationScope};
use crate::cf_v2_phase1_common::{DAY_MS, digest, invalid};
use crate::cf_v2_rollout_budget::shadow::complete_meter_map;
use crate::d1_compat::{batch_changes, run_changes};
use crate::dataset_policy_support::{
    json_response, sha256_hex, value_opt_string, value_string, value_u64,
};
use crate::http::error_response;

const WEEK_MS: u64 = SHADOW_TUNING_WEEK_MS;
const MONTH_MS: u64 = 30 * DAY_MS;
const TUNING_ACTOR: &str = "shadow-tuning-reconciler";

pub(crate) fn enabled(env: &Env) -> bool {
    env.var("CARRACK_V2_SHADOW_TUNING_ENABLED")
        .is_ok_and(|value| explicitly_enabled(Some(&value.to_string())))
}

fn explicitly_enabled(value: Option<&str>) -> bool {
    value == Some("true")
}

// Recovery follows the migration's live-scope authority. Candidate writes
// additionally require current inventory, account bounds and destination isolation.
#[derive(Clone, Copy)]
enum ScopeAccess {
    Candidate,
    Recovery,
    Inspect,
}

fn scope_ctes(access: ScopeAccess) -> String {
    let (account_cap, inventory_join, eligibility) = match access {
        ScopeAccess::Candidate => (
            "(SELECT MIN(CASE WHEN json_extract(sibling.tags_json,'$.cf_account_max_concurrent_shards')
                        IN ('1','2','3','4','5','6','7','8')
                     THEN CAST(json_extract(sibling.tags_json,'$.cf_account_max_concurrent_shards') AS INTEGER)
                     ELSE 0 END)
       FROM v2_archive_sink_inventory sibling
       WHERE sibling.account_id=a.account_id
         AND sibling.status IN ('active','draining','quarantined'))",
            "JOIN v2_archive_sink_inventory sink ON sink.sink_id=a.sink_id AND sink.account_id=a.account_id
       AND sink.physical_destination_key=a.physical_destination_key
       AND sink.endpoint_generation=a.endpoint_generation AND sink.capability_revision=a.capability_revision",
            "AND sink.status='active' AND sink.transport_class='cloud_api'
    AND json_extract(sink.tags_json,'$.cf_provider_kind')='google_drive'
    AND ((q.kind='shadow_dataset' AND q.id=e.dataset_id) OR
         (q.kind='dedicated_sink' AND q.id=a.sink_id AND q.id!='gdrive-canary'
          AND sink.source_backup_destination_id IS NULL
          AND EXISTS (SELECT 1 FROM v2_shadow_dedicated_sinks d
                       WHERE d.sink_id=q.id AND d.enrollment_id=q.enrollment AND d.activation_seq=q.activation)
          AND NOT EXISTS (SELECT 1 FROM v2_shadow_policy_activations other
                          WHERE other.physical_destination_key=a.physical_destination_key
                            AND other.enrollment_id!=q.enrollment)
          AND NOT EXISTS (
            SELECT 1 FROM dataset_active_policies legacy
            JOIN policy_and_topology_revisions r ON r.content_digest_hex=legacy.active_policy_content_digest_hex
            JOIN json_each(r.payload_json,'$.approved_sink_principals') principal
            WHERE json_extract(principal.value,'$.physical_destination_key')=a.physical_destination_key)))",
        ),
        ScopeAccess::Inspect => (
            "NULL",
            "",
            "AND ((q.kind='shadow_dataset' AND q.id=e.dataset_id) OR
                (q.kind='dedicated_sink' AND EXISTS (
                    SELECT 1 FROM v2_shadow_dedicated_sinks d WHERE d.sink_id=q.id
                      AND d.enrollment_id=q.enrollment AND d.activation_seq=q.activation)))",
        ),
        ScopeAccess::Recovery => (
            "NULL",
            "",
            "AND EXISTS (SELECT 1 FROM v2_shadow_live_tuning_scopes live
              WHERE live.scope_kind=q.kind AND live.scope_id=q.id AND live.enrollment_id=q.enrollment
                AND live.activation_seq=q.activation AND live.allowed_envelope_digest_hex=q.envelope
                AND live.baseline_digest_hex=q.baseline)",
        ),
    };
    format!("
WITH requested(kind,id,enrollment,activation,envelope,release,profile,baseline,now_ms,alert_prefix)
  AS (VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)),
authority AS (
  SELECT q.*, a.policy_content_digest_hex, a.compiled_policy_json, a.sink_id,
    a.max_encoded_object_bytes,
    MAX(a.activated_at_ms,campaign.start_at_ms) AS initial_start,
{account_cap} AS account_cap
  FROM requested q
  JOIN v2_shadow_enrollments e ON e.enrollment_id=q.enrollment
  JOIN v2_shadow_current_policies p ON p.enrollment_id=q.enrollment AND p.activation_seq=q.activation
  JOIN v2_shadow_policy_activations a USING(enrollment_id,activation_seq)
  JOIN v2_shadow_capabilities c USING(enrollment_id,activation_seq)
  JOIN v2_shadow_campaign_enrollments ce USING(enrollment_id)
  JOIN v2_shadow_campaigns campaign USING(campaign_id)
{inventory_join}
  WHERE p.state='active' AND c.wave=2 AND c.tuning_enabled=1
    AND a.allowed_envelope_digest_hex=q.envelope AND campaign.baseline_sha256_hex=q.baseline
{eligibility}
),
scope AS (
  SELECT a.*, t.active_tunables_json,t.active_digest_hex,t.lkg_tunables_json,t.lkg_digest_hex,t.last_event_id,
    COALESCE(t.config_revision,0) AS config_revision, COALESCE(t.lkg_revision,0) AS lkg_revision,
    COALESCE(t.last_applied_at_ms,a.initial_start) AS last_applied_at_ms,
    MAX(a.initial_start, COALESCE((
      SELECT MAX(s.observation_started_at_ms) FROM v2_shadow_tuning_scopes s
      WHERE s.enrollment_id=a.enrollment AND s.activation_seq=a.activation
    ),0)) AS observation_floor,
    f.freeze_epoch, f.frozen,
    EXISTS (SELECT 1 FROM v2_shadow_tuning_scopes sibling
            WHERE sibling.enrollment_id=a.enrollment AND sibling.activation_seq=a.activation
              AND (sibling.scope_kind,sibling.scope_id)!=(a.kind,a.id)
              AND sibling.active_digest_hex!=sibling.lkg_digest_hex) AS other_trial,
    (EXISTS (SELECT 1 FROM v2_shadow_integrity_holds h
             WHERE h.enrollment_id=a.enrollment AND h.open_incidents>0)
     OR EXISTS (SELECT 1 FROM v2_shadow_open_holds h WHERE h.kind='integrity'
                AND (h.enrollment_id IS NULL OR h.enrollment_id=a.enrollment))
     OR EXISTS (SELECT 1 FROM control_alerts alert
                WHERE alert.resource_kind='shadow_cost_perf' AND alert.resource_id=a.enrollment
                  AND alert.resource_generation=a.activation AND alert.state IN ('open','acknowledged')
                  AND substr(alert.dedupe_key,1,length(a.alert_prefix))=a.alert_prefix)) AS breach
  FROM authority a CROSS JOIN v2_shadow_tuning_freeze f
  LEFT JOIN v2_shadow_tuning_scopes t ON t.scope_kind=a.kind AND t.scope_id=a.id
  WHERE f.singleton=1 AND (t.scope_id IS NULL OR
    (t.enrollment_id=a.enrollment AND t.activation_seq=a.activation
     AND t.allowed_envelope_digest_hex=a.envelope AND t.baseline_digest_hex=a.baseline))
)")
}

const OBSERVATION_CTE: &str = ",
observations AS (
  SELECT r.rollup_id, r.rollup_sha256_hex, r.period, r.window_start_ms, r.window_end_ms,
    r.evaluated_at_ms, r.expires_at_ms, o.observed_at_ms, o.expires_at_ms AS sample_expires_at_ms,
    r.useful_verified_encoded_bytes AS useful_bytes, r.cost_nano_usd, r.abandoned_retry_bytes,
    o.meters_json, json_extract(o.availability_json,'$._attribution.lane_meters') AS lanes_json,
    json_extract(o.meters_json,'$.worker_cpu_ms') AS worker_cpu_ms,
    json_extract(o.availability_json,'$._attribution.traffic.http_429_count') AS http_429_count,
    json_extract(o.availability_json,'$._attribution.traffic.total_sink_requests') AS total_sink_requests,
    CASE WHEN r.complete=1 AND o.complete=1 AND r.cost_nano_usd IS o.cost_nano_usd
      AND json_type(o.availability_json,'$._attribution.lane_meters')='object'
      AND json_type(o.availability_json,'$._attribution.incomplete')='array'
      AND json_array_length(o.availability_json,'$._attribution.incomplete')=0
      THEN 1 ELSE 0 END AS complete,
    s.enrollment, s.activation, s.observation_floor, s.now_ms, s.last_event_id
  FROM scope s JOIN v2_shadow_cost_rollups r ON r.enrollment_id=s.enrollment
  JOIN v2_shadow_meter_observations o ON o.observation_id=r.observation_id
  WHERE o.enrollment_id=s.enrollment AND o.activation_seq=s.activation
    AND o.policy_content_digest_hex=s.policy_content_digest_hex AND o.baseline_sha256_hex=s.baseline
    AND o.release_digest_hex=s.release AND o.profile_digest_hex=s.profile
    AND r.window_start_ms=o.window_start_ms AND r.window_end_ms=o.window_end_ms
    AND r.period IN ('weekly','monthly')
)";

fn latest_cte(only_complete: bool) -> String {
    let completeness = if only_complete { "AND complete=1" } else { "" };
    format!(
        ",
latest AS (
  SELECT * FROM observations
  WHERE window_start_ms>=observation_floor AND window_end_ms<=now_ms
    AND (?11 IS NULL OR period=?11) {completeness}
  ORDER BY window_end_ms DESC, complete DESC, observed_at_ms DESC, rollup_id DESC LIMIT 1
)"
    )
}

const AUTHORITATIVE_BYTES_SQL: &str = "
  COALESCE((SELECT SUM(e.encoded_bytes) FROM v2_shadow_useful_final_copy_bytes e
     WHERE e.enrollment_id=o.enrollment AND e.activation_seq=o.activation
       AND e.committed_at_ms>=o.window_start_ms AND e.committed_at_ms<o.window_end_ms),0)";

fn target_bindings(
    target: &ShadowTuningTarget,
    pinned: &ObservationScope,
    now: u64,
) -> Result<Vec<JsValue>> {
    Ok(vec![
        value_string(target.scope_kind.as_str()),
        value_string(&target.scope_id),
        value_string(&target.enrollment_id),
        value_u64(target.activation_seq)?,
        value_string(&target.allowed_envelope_digest_hex),
        value_string(&pinned.release_digest_hex),
        value_string(&pinned.profile_digest_hex),
        value_string(&pinned.baseline_sha256_hex),
        value_u64(now)?,
        value_string(&format!(
            "shadow-cost-perf:{}:",
            sha256_hex(serde_json::to_vec(pinned)?)
        )),
    ])
}

#[derive(Deserialize)]
struct ScopeRow {
    policy_content_digest_hex: String,
    compiled_policy_json: String,
    sink_id: String,
    max_encoded_object_bytes: u64,
    account_cap: Option<u16>,
    config_revision: u64,
    active_tunables_json: Option<String>,
    active_digest_hex: Option<String>,
    lkg_revision: u64,
    lkg_tunables_json: Option<String>,
    lkg_digest_hex: Option<String>,
    last_applied_at_ms: u64,
    last_event_id: Option<String>,
    freeze_epoch: u64,
    frozen: u8,
    other_trial: u8,
    breach: u8,
}

struct ScopeState {
    row: ScopeRow,
    active: Snapshot,
    lkg: Snapshot,
}

#[derive(Clone)]
struct Snapshot {
    config: ShadowTunables,
    json: String,
    digest: String,
}

impl Snapshot {
    fn from_config(config: ShadowTunables) -> Result<Self> {
        let (json, digest) = config.canonical_json_and_digest().map_err(invalid)?;
        Ok(Self {
            config,
            json,
            digest,
        })
    }

    fn load(kind: ShadowTuningKind, raw: Option<&String>, digest: Option<&String>) -> Result<Self> {
        match (raw, digest) {
            (None, None) => Self::from_config(ShadowTunables::empty(kind)),
            (Some(raw), Some(digest)) => Ok(Self {
                config: ShadowTunables::decode(kind, raw, digest).map_err(invalid)?,
                json: raw.clone(),
                digest: digest.clone(),
            }),
            _ => Err(invalid(
                "Shadow scope config is missing a stored value or digest",
            )),
        }
    }
}

impl ScopeState {
    fn trial_running(&self) -> bool {
        self.active.digest != self.lkg.digest
    }

    fn status(self, target: ShadowTuningTarget) -> ShadowTuningStatus {
        ShadowTuningStatus {
            target,
            config_revision: self.row.config_revision,
            active: self.active.config,
            active_digest_hex: self.active.digest,
            lkg_revision: self.row.lkg_revision,
            lkg: self.lkg.config,
            lkg_digest_hex: self.lkg.digest,
            freeze_epoch: self.row.freeze_epoch,
            frozen: self.row.frozen != 0,
        }
    }

    fn context(&self, target: &ShadowTuningTarget) -> Result<ScopeValidationContext> {
        if target.scope_kind == ShadowTuningKind::DedicatedSink {
            return Ok(ScopeValidationContext::default());
        }
        let mut policy: CompiledShadowPolicy = serde_json::from_str(&self.row.compiled_policy_json)
            .map_err(|_| invalid("Invalid compiled shadow policy"))?;
        let pinned_policy_digest = std::mem::take(&mut policy.policy_content_digest_hex);
        if policy.spec.identity.dataset_id != target.scope_id
            || policy.destination.sink_id != self.row.sink_id
            || policy.effective_max_encoded_pack_bytes != self.row.max_encoded_object_bytes
            || policy.allowed_envelope_digest_hex != target.allowed_envelope_digest_hex
            || policy.allowed_envelope_digest_hex
                != artifact_digest(
                    "carrack-shadow-envelope/v1",
                    &policy.resolved_tunable_bounds,
                )?
            || pinned_policy_digest != self.row.policy_content_digest_hex
            || pinned_policy_digest != artifact_digest(SHADOW_POLICY_SCHEMA, &policy)?
        {
            return Err(invalid(
                "Compiled shadow policy differs from the pinned activation",
            ));
        }
        shadow_dataset_context(&policy, target.activation_seq, self.row.account_cap)
            .map_err(invalid)
    }
}

fn artifact_digest(domain: &str, artifact: &impl Serialize) -> Result<String> {
    let mut bytes = domain.as_bytes().to_vec();
    bytes.push(0);
    serde_json::to_writer(&mut bytes, artifact)?;
    Ok(sha256_hex(bytes))
}

fn exact_observation_pin(target: &ShadowTuningTarget, pinned: &ObservationScope) -> bool {
    target.valid()
        && pinned.valid()
        && target.enrollment_id == pinned.enrollment_id
        && target.activation_seq == pinned.activation_seq
}

async fn load_scope(
    db: &D1Database,
    target: &ShadowTuningTarget,
    pinned: &ObservationScope,
    now: u64,
    access: ScopeAccess,
) -> Result<Option<ScopeState>> {
    if !exact_observation_pin(target, pinned) {
        return Ok(None);
    }
    let row: Option<ScopeRow> = db
        .prepare(format!(
            "{} SELECT * FROM scope WHERE policy_content_digest_hex=?11",
            scope_ctes(access)
        ))
        .bind(
            &[
                target_bindings(target, pinned, now)?,
                vec![value_string(&pinned.policy_content_digest_hex)],
            ]
            .concat(),
        )?
        .first(None)
        .await?;
    row.map(|row| {
        let active = Snapshot::load(
            target.scope_kind,
            row.active_tunables_json.as_ref(),
            row.active_digest_hex.as_ref(),
        )?;
        let lkg = Snapshot::load(
            target.scope_kind,
            row.lkg_tunables_json.as_ref(),
            row.lkg_digest_hex.as_ref(),
        )?;
        Ok(ScopeState { row, active, lkg })
    })
    .transpose()
}

#[derive(Clone, Debug, Deserialize)]
struct Observation {
    rollup_id: String,
    rollup_sha256_hex: String,
    period: String,
    complete: u8,
    window_start_ms: u64,
    window_end_ms: u64,
    observed_at_ms: u64,
    evaluated_at_ms: u64,
    expires_at_ms: u64,
    sample_expires_at_ms: u64,
    useful_bytes: u64,
    final_bytes: u64,
    cost_nano_usd: Option<u64>,
    worker_cpu_ms: Option<u64>,
    abandoned_retry_bytes: u64,
    http_429_count: Option<u64>,
    total_sink_requests: Option<u64>,
    meters_json: String,
    lanes_json: Option<String>,
}

impl Observation {
    fn duration(&self) -> Option<u64> {
        match self.period.as_str() {
            "weekly" => Some(WEEK_MS),
            "monthly" => Some(MONTH_MS),
            _ => None,
        }
    }

    fn is_complete(&self) -> bool {
        self.complete == 1
            && self
                .rollup_id
                .strip_prefix("shadow-rollup:")
                .is_some_and(digest)
            && digest(&self.rollup_sha256_hex)
            && self.window_end_ms.checked_sub(self.window_start_ms) == self.duration()
            && self.window_end_ms <= self.observed_at_ms
            && self.observed_at_ms <= self.evaluated_at_ms
            && self.evaluated_at_ms - self.observed_at_ms <= DAY_MS
            && self.observed_at_ms.saturating_sub(self.window_end_ms) <= WEEK_MS
            && self.useful_bytes == self.final_bytes
            && self.useful_bytes > 0
            && self.ratios().is_some()
            && self.has_full_attribution()
    }

    fn has_full_attribution(&self) -> bool {
        let Ok(totals) = serde_json::from_str::<BTreeMap<String, u64>>(&self.meters_json) else {
            return false;
        };
        let Some(lanes) = self
            .lanes_json
            .as_ref()
            .and_then(|json| serde_json::from_str::<LaneMeters>(json).ok())
        else {
            return false;
        };
        let maps = [
            &lanes.stage,
            &lanes.marker,
            &lanes.repair,
            &lanes.abandoned_retry,
            &lanes.ordinary_and_coordination,
        ];
        complete_meter_map(&totals)
            && maps.iter().all(|map| complete_meter_map(map))
            && totals.iter().all(|(key, total)| {
                maps.iter()
                    .try_fold(0u64, |sum, map| sum.checked_add(*map.get(key)?))
                    == Some(*total)
            })
    }

    fn is_fresh(&self, now: u64) -> bool {
        self.is_complete()
            && self.evaluated_at_ms <= now
            && now < self.expires_at_ms.min(self.sample_expires_at_ms)
            && now - self.window_end_ms <= WEEK_MS
    }

    fn ratios(&self) -> Option<[(u64, u64); 4]> {
        let cost = self.cost_nano_usd?;
        let cpu = self.worker_cpu_ms?;
        let requests = self.total_sink_requests?;
        let limited = self.http_429_count?;
        (cost > 0
            && cpu > 0
            && requests > 0
            && limited <= requests
            && [
                cost,
                cpu,
                requests,
                self.abandoned_retry_bytes,
                self.useful_bytes,
            ]
            .into_iter()
            .all(|value| value <= MAX_D1_SAFE_INTEGER))
        .then_some([
            (cost, self.useful_bytes),
            (cpu, self.useful_bytes),
            (limited, requests),
            // Equivalent ordering to abandoned/(useful + abandoned), without a sum.
            (self.abandoned_retry_bytes, self.useful_bytes),
        ])
    }

    fn trial_outcome(&self, reference: &Self, now: u64) -> TrialOutcome {
        if self.period != reference.period
            || self.window_start_ms < reference.window_end_ms
            || !self.is_fresh(now)
            || !reference.is_complete()
        {
            return TrialOutcome::Pending;
        }
        let mut outcome = TrialOutcome::Unchanged;
        for ((new, new_volume), (old, old_volume)) in self
            .ratios()
            .into_iter()
            .flatten()
            .zip(reference.ratios().into_iter().flatten())
        {
            match (u128::from(new) * u128::from(old_volume))
                .cmp(&(u128::from(old) * u128::from(new_volume)))
            {
                Ordering::Greater => return TrialOutcome::Regressed,
                Ordering::Less => outcome = TrialOutcome::Improved,
                Ordering::Equal => {}
            }
        }
        outcome
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TrialOutcome {
    Pending,
    Unchanged,
    Improved,
    Regressed,
}

async fn latest_observation(
    db: &D1Database,
    bindings: &[JsValue],
    period: Option<&str>,
    only_complete: bool,
    access: ScopeAccess,
) -> Result<Option<Observation>> {
    let mut bindings = bindings.to_vec();
    bindings.push(value_opt_string(period));
    db.prepare(format!(
        "{}{OBSERVATION_CTE}{}
        SELECT o.*, {AUTHORITATIVE_BYTES_SQL} AS final_bytes FROM latest o",
        scope_ctes(access),
        latest_cte(only_complete)
    ))
    .bind(&bindings)?
    .first(None)
    .await
}

async fn trial_reference(
    db: &D1Database,
    bindings: &[JsValue],
    access: ScopeAccess,
) -> Result<Option<Observation>> {
    db.prepare(format!("{}{OBSERVATION_CTE}
        SELECT o.*, {AUTHORITATIVE_BYTES_SQL} AS final_bytes
        FROM observations o JOIN v2_shadow_tuning_audit_events a
          ON a.event_id=o.last_event_id AND a.rollup_id=o.rollup_id AND a.rollup_sha256_hex=o.rollup_sha256_hex
        WHERE a.action='apply'", scope_ctes(access)))
        .bind(bindings)?
        .first(None)
        .await
}

fn scope_unavailable() -> Result<Response> {
    error_response(
        "shadow_tuning_scope_unavailable",
        "Exact live Wave 2 tuning scope required",
        409,
    )
}

fn conflict(reason: &str) -> Result<Response> {
    error_response("shadow_tuning_conflict", reason, 409)
}

pub(crate) async fn status(
    db: &D1Database,
    target: ShadowTuningTarget,
    pinned: &ObservationScope,
    now: u64,
) -> Result<Response> {
    let Some(state) = load_scope(db, &target, pinned, now, ScopeAccess::Inspect).await? else {
        return scope_unavailable();
    };
    let mut context = state.context(&target)?;
    // Report the stored configuration even while account inventory is unavailable.
    // Candidate transitions recheck the live cap.
    context.cf_proxy_leg_account_caps = None;
    for config in [&state.active.config, &state.lkg.config] {
        if let Err(report) = config.validate_snapshot(&target.scope_id, &context) {
            return json_response(&json!(report), 409);
        }
    }
    json_response(&json!(state.status(target)), 200)
}

const FREEZE_SQL: &str = "INSERT INTO v2_shadow_tuning_freeze_events(
    freeze_epoch,expected_epoch,frozen,actor,audit_reason,created_at_ms)
 SELECT ?11+1,?11,?12,?13,?14,?9 FROM scope
 WHERE freeze_epoch=?11 AND policy_content_digest_hex=?15";

pub(crate) async fn set_freeze(
    db: &D1Database,
    request: &ShadowTuningFreezeChange,
    pinned: &ObservationScope,
    frozen: bool,
    actor: &str,
    now: u64,
) -> Result<Response> {
    if !exact_observation_pin(&request.target, pinned) {
        return scope_unavailable();
    }
    let mut bindings = target_bindings(&request.target, pinned, now)?;
    bindings.extend([
        value_u64(request.expected_freeze_epoch)?,
        value_u64(u64::from(frozen))?,
        value_string(actor),
        value_string(&request.reason),
        value_string(&pinned.policy_content_digest_hex),
    ]);
    let mut changes = run_changes(
        &db.prepare(format!(
            "{} {FREEZE_SQL}",
            scope_ctes(ScopeAccess::Recovery)
        ))
        .bind(&bindings)?,
    )
    .await?;
    if changes == 0 && !frozen {
        // Initial unfreeze must be possible before the first candidate creates the scope.
        changes = run_changes(
            &db.prepare(format!(
                "{} {FREEZE_SQL} AND active_digest_hex IS NULL",
                scope_ctes(ScopeAccess::Inspect)
            ))
            .bind(&bindings)?,
        )
        .await?;
    }
    if changes == 0 {
        return conflict("Shadow freeze requires the exact live scope and epoch");
    }
    json_response(
        &json!({"target":request.target,"freeze_epoch":request.expected_freeze_epoch+1,"frozen":frozen}),
        200,
    )
}

#[derive(Deserialize)]
struct PriorAudit {
    request_sha256_hex: String,
    new_active_digest_hex: String,
    rollup_id: Option<String>,
    rollup_sha256_hex: Option<String>,
}

struct Change<'a> {
    request: &'a ShadowTuningChange,
    action: ShadowTuningAction,
    actor: &'a str,
}

impl Change<'_> {
    fn request_digest(&self) -> Result<String> {
        Ok(sha256_hex(serde_json::to_vec(&(
            self.action.as_str(),
            self.actor,
            self.request,
        ))?))
    }

    fn receipt(
        &self,
        digest: String,
        rollup_id: Option<String>,
        rollup_sha256_hex: Option<String>,
    ) -> ShadowTuningReceipt {
        ShadowTuningReceipt {
            target: self.request.target.clone(),
            operation_id: self.request.operation_id.clone(),
            action: self.action.as_str().to_owned(),
            previous_revision: self.request.expected_revision,
            config_revision: self.request.expected_revision + 1,
            freeze_epoch: self.request.expected_freeze_epoch,
            active_digest_hex: digest,
            rollup_id,
            rollup_sha256_hex,
        }
    }

    async fn prior_audit(&self, db: &D1Database) -> Result<Option<PriorAudit>> {
        db.prepare(
            "SELECT request_sha256_hex,new_active_digest_hex,rollup_id,rollup_sha256_hex
             FROM v2_shadow_tuning_audit_events WHERE operation_id=?1",
        )
        .bind(&[value_string(&self.request.operation_id)])?
        .first(None)
        .await
    }

    async fn replay(&self, db: &D1Database) -> Result<Option<Response>> {
        let previous = self.prior_audit(db).await?;
        previous
            .map(|p| {
                if p.request_sha256_hex != self.request_digest()? {
                    return conflict(
                        "Shadow tuning operation ID already binds a different request",
                    );
                }
                json_response(
                    &json!(self.receipt(p.new_active_digest_hex, p.rollup_id, p.rollup_sha256_hex)),
                    200,
                )
            })
            .transpose()
    }
}

struct PlannedChange {
    active: Snapshot,
    lkg: Snapshot,
    lkg_revision: u64,
    evidence: Option<Observation>,
}

enum PlanError {
    Conflict(&'static str),
    Invalid(carrack_backup_contract::ai_tuning::TuningValidationReport),
    Worker(worker::Error),
}

impl From<worker::Error> for PlanError {
    fn from(error: worker::Error) -> Self {
        Self::Worker(error)
    }
}

async fn plan(
    db: &D1Database,
    change: &Change<'_>,
    state: &ScopeState,
    bindings: &[JsValue],
    now: u64,
) -> std::result::Result<PlannedChange, PlanError> {
    let req = change.request;
    if state.row.config_revision != req.expected_revision
        || state.row.freeze_epoch != req.expected_freeze_epoch
    {
        return Err(PlanError::Conflict(
            "Shadow revision or freeze epoch changed",
        ));
    }
    if change.action == ShadowTuningAction::Rollback {
        if !state.trial_running() {
            return Err(PlanError::Conflict(
                "Shadow scope already uses its last-known-good config",
            ));
        }
        return Ok(PlannedChange {
            active: state.lkg.clone(),
            lkg: state.lkg.clone(),
            lkg_revision: state.row.lkg_revision,
            evidence: None,
        });
    }
    if state.row.frozen != 0 || state.row.breach != 0 || state.row.other_trial != 0 {
        return Err(PlanError::Conflict(
            "Shadow tuning is frozen, breached, or another trial is active",
        ));
    }
    let context = state.context(&req.target)?;
    let (active, lkg, lkg_revision, reference) = if change.action == ShadowTuningAction::Promote {
        let reference = trial_reference(db, bindings, ScopeAccess::Candidate)
            .await?
            .filter(|_| state.trial_running())
            .ok_or(PlanError::Conflict(
                "Shadow promotion requires the active trial reference",
            ))?;
        state
            .active
            .config
            .validate_snapshot(&req.target.scope_id, &context)
            .map_err(PlanError::Invalid)?;
        (
            state.active.clone(),
            state.active.clone(),
            state.row.config_revision,
            Some(reference),
        )
    } else {
        if state.trial_running() || now.saturating_sub(state.row.last_applied_at_ms) < WEEK_MS {
            return Err(PlanError::Conflict(
                "Shadow apply requires LKG and a full observation cooldown",
            ));
        }
        state
            .active
            .config
            .validate_snapshot(&req.target.scope_id, &context)
            .map_err(PlanError::Invalid)?;
        let candidate = state
            .active
            .config
            .validate_candidate(&req.target.scope_id, &req.patch, &context)
            .map_err(PlanError::Invalid)?;
        if candidate == state.active.config {
            return Err(PlanError::Conflict(
                "Shadow candidate must change the active scalars",
            ));
        }
        (
            Snapshot::from_config(candidate)?,
            state.lkg.clone(),
            state.row.lkg_revision,
            None,
        )
    };
    let evidence = latest_observation(
        db,
        bindings,
        reference.as_ref().map(|r| r.period.as_str()),
        false,
        ScopeAccess::Candidate,
    )
    .await?
    .filter(|o| o.is_fresh(now))
    .ok_or(PlanError::Conflict(
        "Fresh complete nonzero attributable shadow observation required",
    ))?;
    if let Some(reference) = reference
        && evidence.trial_outcome(&reference, now) != TrialOutcome::Improved
    {
        return Err(PlanError::Conflict(
            "Shadow promotion requires measured improvement without regression",
        ));
    }
    Ok(PlannedChange {
        active,
        lkg,
        lkg_revision,
        evidence: Some(evidence),
    })
}

const SCOPE_BIRTH_SQL: &str = "INSERT INTO v2_shadow_tuning_scopes(
    scope_kind,scope_id,enrollment_id,activation_seq,allowed_envelope_digest_hex,
    config_revision,active_tunables_json,active_digest_hex,lkg_revision,lkg_tunables_json,lkg_digest_hex,
    baseline_digest_hex,observation_started_at_ms,last_applied_at_ms)
 SELECT kind,id,enrollment,activation,envelope,0,?11,?12,0,?11,?12,baseline,initial_start,initial_start
 FROM scope WHERE active_digest_hex IS NULL";

// A failed live guard inserts NULL into the NOT NULL event ID, aborting the
// batch even if it included the first config row. D1's audit trigger then
// checks live freeze/revision and atomically applies the config transition.
const AUDIT_SQL: &str = "INSERT INTO v2_shadow_tuning_audit_events(
    event_id,operation_id,request_sha256_hex,scope_kind,scope_id,enrollment_id,activation_seq,
    allowed_envelope_digest_hex,expected_config_revision,expected_freeze_epoch,action,
    new_tunables_json,new_active_digest_hex,new_lkg_revision,new_lkg_tunables_json,new_lkg_digest_hex,
    rollup_id,rollup_sha256_hex,actor,audit_reason,created_at_ms)
 VALUES(CASE WHEN EXISTS(
     SELECT 1 FROM scope s WHERE s.policy_content_digest_hex=?12
      AND s.config_revision=?16 AND s.freeze_epoch=?17
      AND (?18='rollback' OR (s.frozen=0 AND s.breach=0 AND s.other_trial=0 AND s.account_cap IS ?28
        AND (s.active_digest_hex=s.lkg_digest_hex)=(?18='apply')
        AND EXISTS (SELECT 1 FROM latest o WHERE o.rollup_id=?24 AND o.rollup_sha256_hex=?25
            AND o.complete=1 AND o.useful_bytes>0 AND o.evaluated_at_ms<=?9
            AND o.sample_expires_at_ms>?9 AND o.expires_at_ms>?9 AND o.useful_bytes=";

fn audit_sql(access: ScopeAccess) -> String {
    format!(
        "{}{OBSERVATION_CTE}{} {AUDIT_SQL}{AUTHORITATIVE_BYTES_SQL}))))
     THEN ?13 ELSE NULL END,?14,?15,?1,?2,?3,?4,?5,?16,?17,?18,
     ?19,?20,?21,?22,?23,?24,?25,?26,?27,?9)",
        scope_ctes(access),
        latest_cte(false)
    )
}

// The event is immutable. If a later revision already committed, the exact
// event still proves the requested transition committed.
const COMMITTED_AUDIT_SQL: &str = "SELECT EXISTS(
    SELECT 1 FROM v2_shadow_tuning_audit_events a
    JOIN v2_shadow_tuning_scopes t USING(scope_kind,scope_id)
    WHERE a.event_id=?1 AND a.expected_config_revision+1=?2
      AND (t.config_revision>?2 OR (t.config_revision=?2 AND t.last_event_id=a.event_id))
) AS committed";

async fn verify_committed(db: &D1Database, event_id: &str, revision: u64) -> Result<()> {
    let committed: Option<u8> = db
        .prepare(COMMITTED_AUDIT_SQL)
        .bind(&[value_string(event_id), value_u64(revision)?])?
        .first(Some("committed"))
        .await?;
    if committed != Some(1) {
        return Err(invalid(
            "Shadow tuning audit did not commit its scope revision",
        ));
    }
    Ok(())
}

fn audit_changed(changes: &[u64]) -> bool {
    // D1 may count the audit INSERT and its trigger-driven scope UPDATE.
    changes.last().is_some_and(|count| *count > 0)
}

async fn persist(
    db: &D1Database,
    pinned: &ObservationScope,
    change: &Change<'_>,
    state: &ScopeState,
    plan: &PlannedChange,
    now: u64,
) -> Result<()> {
    let req = change.request;
    let mut bindings = target_bindings(&req.target, pinned, now)?;
    let mut writes = Vec::with_capacity(2);
    if state.row.active_tunables_json.is_none() {
        let mut birth = bindings.clone();
        birth.extend([
            value_string(&state.active.json),
            value_string(&state.active.digest),
        ]);
        writes.push(
            db.prepare(format!(
                "{} {SCOPE_BIRTH_SQL}",
                scope_ctes(ScopeAccess::Candidate)
            ))
            .bind(&birth)?,
        );
    }
    let request_digest = change.request_digest()?;
    let event_id = format!("shadow-tune:{request_digest}");
    let evidence = plan.evidence.as_ref();
    // Preview/apply select the newest weekly/monthly evidence. A promotion
    // selects the newest window of the trial reference's cadence.
    let period = evidence
        .filter(|_| change.action == ShadowTuningAction::Promote)
        .map(|o| o.period.as_str());
    bindings.extend([
        value_opt_string(period),
        value_string(&pinned.policy_content_digest_hex),
        value_string(&event_id),
        value_string(&req.operation_id),
        value_string(&request_digest),
        value_u64(req.expected_revision)?,
        value_u64(req.expected_freeze_epoch)?,
        value_string(change.action.as_str()),
        value_string(&plan.active.json),
        value_string(&plan.active.digest),
        value_u64(plan.lkg_revision)?,
        value_string(&plan.lkg.json),
        value_string(&plan.lkg.digest),
        value_opt_string(evidence.map(|o| o.rollup_id.as_str())),
        value_opt_string(evidence.map(|o| o.rollup_sha256_hex.as_str())),
        value_string(change.actor),
        value_string(&req.reason),
        state
            .row
            .account_cap
            .map_or(Ok(JsValue::NULL), |cap| value_u64(u64::from(cap)))?,
    ]);
    let access = if change.action == ShadowTuningAction::Rollback {
        ScopeAccess::Recovery
    } else {
        ScopeAccess::Candidate
    };
    writes.push(db.prepare(audit_sql(access)).bind(&bindings)?);
    let changes = batch_changes(db, writes).await?;
    if !audit_changed(&changes) {
        return Err(invalid("Shadow tuning audit inserted no event"));
    }
    verify_committed(db, &event_id, req.expected_revision + 1).await
}

pub(crate) async fn execute(
    db: &D1Database,
    pinned: &ObservationScope,
    request: &ShadowTuningChange,
    action: ShadowTuningAction,
    actor: &str,
    now: u64,
) -> Result<Response> {
    let access = if action == ShadowTuningAction::Rollback {
        ScopeAccess::Recovery
    } else {
        ScopeAccess::Candidate
    };
    let Some(state) = load_scope(db, &request.target, pinned, now, access).await? else {
        return scope_unavailable();
    };
    let change = Change {
        request,
        action,
        actor,
    };
    if action != ShadowTuningAction::Preview
        && let Some(replay) = change.replay(db).await?
    {
        return Ok(replay);
    }
    let bindings = target_bindings(&request.target, pinned, now)?;
    let plan = match plan(db, &change, &state, &bindings, now).await {
        Ok(plan) => plan,
        Err(PlanError::Invalid(report)) => return json_response(&json!(report), 400),
        Err(PlanError::Conflict(reason)) => return conflict(reason),
        Err(PlanError::Worker(error)) => return Err(error),
    };
    let receipt = change.receipt(
        plan.active.digest.clone(),
        plan.evidence.as_ref().map(|o| o.rollup_id.clone()),
        plan.evidence.as_ref().map(|o| o.rollup_sha256_hex.clone()),
    );
    if action == ShadowTuningAction::Preview {
        return json_response(
            &json!(ShadowTuningPreview {
                receipt,
                candidate: plan.active.config
            }),
            200,
        );
    }
    if let Err(error) = persist(db, pinned, &change, &state, &plan, now).await {
        if let Some(replay) = change.replay(db).await? {
            return Ok(replay);
        }
        worker::console_error!("Shadow tuning audit failed: {error}");
        return conflict("Shadow tuning authority or observation changed before commit");
    }
    json_response(&json!(receipt), 200)
}

fn automatic_rollback(
    breach: bool,
    applied_at_ms: u64,
    reference: Option<&Observation>,
    latest: Option<&Observation>,
    now: u64,
) -> Option<&'static str> {
    if breach {
        return Some("Shadow B5 or live integrity breach");
    }
    let Some(reference) = reference.filter(|r| r.is_complete()) else {
        return Some("Shadow trial lost its complete reference");
    };
    if let Some(latest) = latest
        && latest.trial_outcome(reference, now) == TrialOutcome::Regressed
    {
        return Some("Shadow trial regressed against its LKG observation");
    }
    // Give the candidate one full matching window and its allowed delivery
    // lag. Expiry also ends unchanged/unpromoted trials deterministically.
    if now.saturating_sub(applied_at_ms) >= reference.duration()? + WEEK_MS {
        return Some("Shadow trial observation or promotion deadline elapsed");
    }
    None
}

fn automatic_operation_id(
    target: &ShadowTuningTarget,
    revision: u64,
    epoch: u64,
    last_event_id: &str,
) -> Result<String> {
    let digest = sha256_hex(serde_json::to_vec(&(
        TUNING_ACTOR,
        target,
        revision,
        epoch,
        last_event_id,
    ))?);
    Ok(format!("{SHADOW_AUTO_OPERATION_PREFIX}{digest}"))
}

// Only historical rows can occupy this namespace with a different payload.
// Skip every existing numbered retry in one bounded prefix lookup.
const NEXT_AUTO_SUFFIX_SQL: &str = "WITH RECURSIVE occupied(suffix) AS (
    VALUES(1)
    UNION ALL
    SELECT suffix+1 FROM occupied
    JOIN v2_shadow_tuning_audit_events a ON a.operation_id=?1||'-'||suffix
)
SELECT MAX(suffix) AS suffix FROM occupied";

async fn persist_automatic(
    db: &D1Database,
    pinned: &ObservationScope,
    mut request: ShadowTuningChange,
    state: &ScopeState,
    plan: &PlannedChange,
    now: u64,
) -> Result<()> {
    let operation_base = request.operation_id.clone();
    // Retry the occupied historical ID, with room for a concurrent reconciler.
    for _ in 0..3 {
        let change = Change {
            request: &request,
            action: ShadowTuningAction::Rollback,
            actor: TUNING_ACTOR,
        };
        match persist(db, pinned, &change, state, plan, now).await {
            Ok(()) => return Ok(()),
            Err(error) => {
                let Some(prior) = change.prior_audit(db).await? else {
                    return Err(error);
                };
                let digest = change.request_digest()?;
                if prior.request_sha256_hex == digest {
                    return verify_committed(
                        db,
                        &format!("shadow-tune:{digest}"),
                        request.expected_revision + 1,
                    )
                    .await;
                }
                let suffix: Option<u64> = db
                    .prepare(NEXT_AUTO_SUFFIX_SQL)
                    .bind(&[value_string(&operation_base)])?
                    .first(Some("suffix"))
                    .await?;
                let suffix =
                    suffix.ok_or_else(|| invalid("Shadow rollback retry suffix unavailable"))?;
                request.operation_id = format!("{operation_base}-{suffix}");
            }
        }
    }
    Err(invalid("Concurrent shadow rollback operation collisions"))
}

async fn reconcile_scope(
    db: &D1Database,
    target: ShadowTuningTarget,
    pinned: &ObservationScope,
    now: u64,
) -> Result<()> {
    let Some(state) = load_scope(db, &target, pinned, now, ScopeAccess::Recovery).await? else {
        return Err(invalid("Live shadow tuning trial could not be loaded"));
    };
    if !state.trial_running() {
        return Ok(());
    }
    if state.row.config_revision >= MAX_D1_SAFE_INTEGER {
        return Err(invalid("Live shadow tuning trial has no rollback revision"));
    }
    let bindings = target_bindings(&target, pinned, now)?;
    let reference = if state.row.breach == 0 {
        trial_reference(db, &bindings, ScopeAccess::Recovery).await?
    } else {
        // A live breach can require rollback even if the meter history is unavailable.
        None
    };
    let latest = match &reference {
        // Incomplete later windows cannot mask a measured regression.
        Some(r) => {
            latest_observation(db, &bindings, Some(&r.period), true, ScopeAccess::Recovery).await?
        }
        None => None,
    };
    let Some(reason) = automatic_rollback(
        state.row.breach != 0,
        state.row.last_applied_at_ms,
        reference.as_ref(),
        latest.as_ref(),
        now,
    ) else {
        return Ok(());
    };
    let request = ShadowTuningChange {
        operation_id: automatic_operation_id(
            &target,
            state.row.config_revision,
            state.row.freeze_epoch,
            state
                .row
                .last_event_id
                .as_deref()
                .ok_or_else(|| invalid("Live shadow tuning trial has no audit event"))?,
        )?,
        target,
        expected_revision: state.row.config_revision,
        expected_freeze_epoch: state.row.freeze_epoch,
        reason: reason.to_owned(),
        patch: serde_json::Map::new(),
    };
    let plan = PlannedChange {
        active: state.lkg.clone(),
        lkg: state.lkg.clone(),
        lkg_revision: state.row.lkg_revision,
        evidence: latest.filter(|o| o.is_fresh(now)),
    };
    persist_automatic(db, pinned, request, &state, &plan, now).await
}

/// Run after the ordinary V1 work for the tick. Pass independently approved
/// release/policy/profile/baseline pins, the same inputs used by P2-02 ingestion.
#[allow(dead_code, reason = "P2-11 M2 wires Wave 2 shadow tuning")]
pub(crate) async fn tick(
    env: &Env,
    db: &D1Database,
    pins: &[ObservationScope],
    now: u64,
) -> Result<()> {
    if !enabled(env) {
        return Ok(());
    }
    // Migration 0126 bounds enrollment to two and each enrollment has at
    // most one live dataset and one dedicated-sink scope.
    if pins.len() > 2
        || matches!(pins, [a, b] if a.enrollment_id == b.enrollment_id)
        || pins.iter().any(|pin| !pin.valid())
    {
        return Err(invalid(
            "Invalid or duplicate pinned shadow tuning enrollment",
        ));
    }
    let mut first_error = None;
    for pinned in pins {
        let targets = db.prepare(
            "SELECT scope_kind,scope_id,enrollment_id,activation_seq,allowed_envelope_digest_hex
             FROM v2_shadow_live_tuning_scopes
             WHERE enrollment_id=?1 AND activation_seq=?2 AND baseline_digest_hex=?3
               AND active_digest_hex!=lkg_digest_hex ORDER BY scope_kind,scope_id LIMIT 2",
        ).bind(&[value_string(&pinned.enrollment_id),value_u64(pinned.activation_seq)?,value_string(&pinned.baseline_sha256_hex)])?
          .all().await?.results::<ShadowTuningTarget>()?;
        for target in targets {
            if let Err(error) = reconcile_scope(db, target, pinned, now).await {
                first_error.get_or_insert(error);
            }
        }
    }
    first_error.map_or(Ok(()), Err)
}

#[cfg(test)]
mod tests {
    use rusqlite::{Connection, OptionalExtension as _, params, params_from_iter, types::Value};

    use super::*;

    const NOW: u64 = 50 * DAY_MS;
    const DATASET: &str = "shadow-alpha";
    const SINK: &str = "shadow-drive";

    fn integer(value: u64) -> Value {
        Value::Integer(i64::try_from(value).unwrap())
    }

    fn tuning_db() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "PRAGMA foreign_keys=ON;
             CREATE TABLE test_clock(now_ms INTEGER);
             CREATE TABLE v2_shadow_enrollments(enrollment_id TEXT PRIMARY KEY,dataset_id TEXT);
             CREATE TABLE v2_shadow_current_policies(enrollment_id TEXT,activation_seq INTEGER,state TEXT);
             CREATE TABLE v2_shadow_policy_activations(enrollment_id TEXT,activation_seq INTEGER,
                 allowed_envelope_digest_hex TEXT,policy_content_digest_hex TEXT,compiled_policy_json TEXT,
                 sink_id TEXT,account_id TEXT,physical_destination_key TEXT,endpoint_generation TEXT,
                 capability_revision TEXT,max_encoded_object_bytes INTEGER,activated_at_ms INTEGER,
                 PRIMARY KEY(enrollment_id,activation_seq));
             CREATE TABLE v2_shadow_capabilities(enrollment_id TEXT,activation_seq INTEGER,wave INTEGER,tuning_enabled INTEGER);
             CREATE TABLE v2_shadow_campaign_enrollments(enrollment_id TEXT,campaign_id TEXT);
             CREATE TABLE v2_shadow_campaigns(campaign_id TEXT,start_at_ms INTEGER,baseline_sha256_hex TEXT);
             CREATE TABLE v2_archive_sink_inventory(sink_id TEXT,account_id TEXT,physical_destination_key TEXT,
                 endpoint_generation TEXT,capability_revision TEXT,status TEXT,transport_class TEXT,
                 source_backup_destination_id TEXT,tags_json TEXT);
             CREATE TABLE tier1_tuning_scopes(scope_kind TEXT,scope_id TEXT);
             CREATE TABLE dataset_active_policies(dataset_id TEXT,active_policy_content_digest_hex TEXT);
             CREATE TABLE dataset_tunable_configs(dataset_id TEXT,config_revision INTEGER);
             CREATE TABLE policy_and_topology_revisions(content_digest_hex TEXT,payload_json TEXT);
             CREATE TABLE v2_shadow_integrity_holds(enrollment_id TEXT,open_incidents INTEGER);
             CREATE TABLE v2_shadow_open_holds(enrollment_id TEXT,kind TEXT);
             CREATE TABLE control_alerts(resource_kind TEXT,resource_id TEXT,resource_generation INTEGER,dedupe_key TEXT,state TEXT);
             CREATE TABLE v2_shadow_generations(enrollment_id TEXT,reservation_id TEXT,generation_seq INTEGER,
                 kind TEXT,state TEXT,terminal_at_ms INTEGER,activation_seq INTEGER);
             CREATE TABLE v2_shadow_sink_evidence(reservation_id TEXT,ordinal TEXT,revision INTEGER,encoded_bytes INTEGER);
             INSERT INTO v2_shadow_enrollments VALUES('enrollment','shadow-alpha');
             INSERT INTO v2_shadow_current_policies VALUES('enrollment',1,'active');
             INSERT INTO v2_shadow_capabilities VALUES('enrollment',1,2,1);
             INSERT INTO v2_shadow_campaign_enrollments VALUES('enrollment','campaign');
             INSERT INTO v2_archive_sink_inventory VALUES('shadow-drive','account','physical','endpoint','cap',
               'active','cloud_api',NULL,'{\"cf_lookup_verify_datasets\":\"shadow-alpha\",
                 \"cf_provider_kind\":\"google_drive\",\"cf_account_max_concurrent_shards\":\"4\"}');
             INSERT INTO tier1_tuning_scopes VALUES('dataset','v1-source');
             INSERT INTO dataset_tunable_configs VALUES('v1-source',45);",
        ).unwrap();
        let migration = include_str!("../migrations/0130_v2_shadow_orchestration_and_tuning.sql");
        let start = migration
            .find("CREATE VIEW v2_shadow_useful_final_copy_bytes")
            .unwrap();
        let end = migration.find("-- Durable authority").unwrap();
        let apply = migration
            .find("CREATE TRIGGER v2_shadow_tuning_audit_apply")
            .unwrap();
        let apply_end = migration
            .find("CREATE TRIGGER v2_shadow_selected_attempt_birth")
            .unwrap();
        db.execute_batch(&migration[start..end].replace(
            "CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)",
            "(SELECT now_ms FROM test_clock)",
        ))
        .unwrap();
        db.execute_batch(&migration[apply..apply_end]).unwrap();
        db.execute("INSERT INTO test_clock VALUES(?1)", [integer(NOW)])
            .unwrap();
        db.execute("INSERT INTO v2_shadow_policy_activations VALUES(
            'enrollment',1,?1,?2,'{}','shadow-drive','account','physical','endpoint','cap',1073741824,?3)",
            params!["e".repeat(64), "a".repeat(64), integer(NOW - 2 * WEEK_MS)]).unwrap();
        db.execute(
            "INSERT INTO v2_shadow_campaigns VALUES('campaign',?1,?2)",
            params![integer(NOW - 2 * WEEK_MS), "d".repeat(64)],
        )
        .unwrap();
        db
    }

    fn bindings(kind: &str, id: &str, now: u64) -> Vec<Value> {
        vec![
            kind.to_owned().into(),
            id.to_owned().into(),
            "enrollment".to_owned().into(),
            integer(1),
            "e".repeat(64).into(),
            "b".repeat(64).into(),
            "c".repeat(64).into(),
            "d".repeat(64).into(),
            integer(now),
            "shadow-cost-perf:test:".to_owned().into(),
        ]
    }

    fn live(db: &Connection, bindings: &[Value]) -> bool {
        db.query_row(
            &format!("{} SELECT 1 FROM scope", scope_ctes(ScopeAccess::Candidate)),
            params_from_iter(bindings),
            |r| r.get::<_, i64>(0),
        )
        .optional()
        .unwrap()
        .is_some()
    }

    fn scope_values(db: &Connection) -> (i64, String, i64, String) {
        db.query_row(
            "SELECT config_revision,active_tunables_json,lkg_revision,lkg_tunables_json
            FROM v2_shadow_tuning_scopes WHERE scope_kind='dedicated_sink'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap()
    }

    #[test]
    fn exact_binding_and_dedicated_sink_exclusivity_default_off() {
        assert!(!explicitly_enabled(None));
        assert!(!explicitly_enabled(Some("1")));
        assert!(!explicitly_enabled(Some("false")));
        assert!(explicitly_enabled(Some("true")));
        let db = tuning_db();
        let dataset = bindings("shadow_dataset", DATASET, NOW);
        let sink = bindings("dedicated_sink", SINK, NOW);
        assert!(live(&db, &dataset));
        assert!(live(&db, &sink));
        assert!(!live(&db, &bindings("dataset", DATASET, NOW)));
        assert!(!live(&db, &bindings("shadow_dataset", "v1-source", NOW)));
        for (index, replacement) in [
            (2, Value::Text("other-enrollment".into())),
            (3, integer(2)),
            (4, Value::Text("f".repeat(64))),
            (7, Value::Text("f".repeat(64))),
        ] {
            let mut wrong = sink.clone();
            wrong[index] = replacement;
            assert!(!live(&db, &wrong));
        }
        db.execute_batch("UPDATE v2_shadow_capabilities SET tuning_enabled=0")
            .unwrap();
        assert!(!live(&db, &sink));
        db.execute_batch("UPDATE v2_shadow_capabilities SET tuning_enabled=1, activation_seq=2")
            .unwrap();
        assert!(!live(&db, &dataset));
        db.execute_batch("UPDATE v2_shadow_capabilities SET activation_seq=1;
            INSERT INTO dataset_active_policies VALUES('v1-source','legacy-policy');
            INSERT INTO policy_and_topology_revisions VALUES('legacy-policy',
              '{\"approved_sink_principals\":[{\"sink_id\":\"v1-alias\",\"physical_destination_key\":\"physical\"}]}');").unwrap();
        assert!(!live(&db, &sink));
        assert!(live(&db, &dataset));
        db.execute_batch(
            "DELETE FROM dataset_active_policies;
            UPDATE v2_archive_sink_inventory SET source_backup_destination_id='legacy-dest';",
        )
        .unwrap();
        assert!(!live(&db, &sink));
        db.execute_batch(
            "UPDATE v2_archive_sink_inventory SET source_backup_destination_id=NULL;
            INSERT INTO tier1_tuning_scopes VALUES('sink','shadow-drive');",
        )
        .unwrap();
        assert!(!live(&db, &sink));
        db.execute_batch(
            "DELETE FROM tier1_tuning_scopes WHERE scope_kind='sink';
            UPDATE v2_archive_sink_inventory SET tags_json=json_set(tags_json,
              '$.cf_lookup_verify_datasets','shadow-alpha,v1-source');",
        )
        .unwrap();
        assert!(!live(&db, &sink));
    }

    fn seed_rollup(db: &Connection, key: &str, end: u64, useful_bytes: u64) {
        let start = end - WEEK_MS;
        if useful_bytes > 0 {
            db.execute("INSERT INTO v2_shadow_generations VALUES('enrollment',?1,1,'ordinary','committed',?2,1)",
                params![key,integer(end-1)]).unwrap();
            db.execute(
                "INSERT INTO v2_shadow_sink_evidence VALUES(?1,'D0',1,?2),(?1,'D0',2,?2)",
                params![key, integer(useful_bytes)],
            )
            .unwrap();
        }
        let (meters, lanes) = attribution();
        let mut availability: serde_json::Map<String, serde_json::Value> = meters
            .keys()
            .map(|name| (name.clone(), json!("known")))
            .collect();
        availability.insert("_attribution".into(), json!({
            "lane_meters": lanes, "traffic": {"http_429_count":0,"total_sink_requests":10}, "incomplete":[]
        }));
        let expires = end + 60 * DAY_MS;
        db.execute(
            "INSERT INTO v2_shadow_meter_observations VALUES(
            ?1,'enrollment',1,?2,?3,?4,?5,?6,?7,?8,?9,?10,1,50,?8,?11)",
            params![
                key,
                key.repeat(64),
                "b".repeat(64),
                "a".repeat(64),
                "c".repeat(64),
                "d".repeat(64),
                integer(start),
                integer(end),
                serde_json::to_string(&meters).unwrap(),
                serde_json::to_string(&availability).unwrap(),
                integer(expires),
            ],
        )
        .unwrap();
        let rollup_id = format!("shadow-rollup:{}", key.repeat(64));
        let insert_rollup = |bytes| {
            db.execute(
                "INSERT INTO v2_shadow_cost_rollups VALUES(
             ?1,?2,'enrollment','weekly',?3,?4,?5,1000,1000,1000,0,50,1,?6,?4,?7)",
                params![
                    rollup_id,
                    key,
                    integer(start),
                    integer(end),
                    integer(bytes),
                    key.repeat(64),
                    integer(expires)
                ],
            )
        };
        assert!(insert_rollup(useful_bytes + 1).is_err());
        insert_rollup(useful_bytes).unwrap();
    }

    fn audit_bindings(
        scope: &[Value],
        action: &str,
        revision: u64,
        freeze_epoch: u64,
        evidence: Option<&str>,
    ) -> Vec<Value> {
        let old =
            Snapshot::from_config(ShadowTunables::empty(ShadowTuningKind::DedicatedSink)).unwrap();
        let trial = Snapshot::from_config(ShadowTunables::DedicatedSink(
            carrack_backup_contract::ai_tuning::SinkTier1Tunables {
                retry_backoff_base_ms: Some(4000),
                ..Default::default()
            },
        ))
        .unwrap();
        let active = if action == "rollback" { &old } else { &trial };
        let (lkg_revision, lkg) = if action == "promote" {
            (revision, &trial)
        } else {
            (0, &old)
        };
        let digest = sha256_hex(format!("{action}-{revision}-{freeze_epoch}"));
        let mut values = scope.to_vec();
        values.extend([
            if action == "promote" {
                "weekly".to_owned().into()
            } else {
                Value::Null
            },
            "a".repeat(64).into(),
            digest.clone().into(),
            format!("op-{digest}").into(),
            digest.into(),
            integer(revision),
            integer(freeze_epoch),
            action.to_owned().into(),
            active.json.clone().into(),
            active.digest.clone().into(),
            integer(lkg_revision),
            lkg.json.clone().into(),
            lkg.digest.clone().into(),
            evidence.map_or(Value::Null, |key| {
                format!("shadow-rollup:{}", key.repeat(64)).into()
            }),
            evidence.map_or(Value::Null, |key| key.repeat(64).into()),
            "test-actor".to_owned().into(),
            "Verified scoped tuning test".to_owned().into(),
            integer(4),
        ]);
        values
    }

    fn freeze(db: &Connection, bindings: &[Value], epoch: u64, frozen: bool) -> usize {
        let mut bindings = bindings.to_vec();
        bindings.extend([
            integer(epoch),
            integer(u64::from(frozen)),
            "test-operator".to_owned().into(),
            "Scoped emergency intervention".to_owned().into(),
            "a".repeat(64).into(),
        ]);
        db.execute(
            &format!(
                "{} {FREEZE_SQL}",
                scope_ctes(if epoch == 0 && !frozen {
                    ScopeAccess::Candidate
                } else {
                    ScopeAccess::Recovery
                })
            ),
            params_from_iter(bindings),
        )
        .unwrap()
    }

    fn first_apply(
        db: &mut Connection,
        bindings: &[Value],
        evidence: &str,
    ) -> rusqlite::Result<()> {
        let tx = db.transaction()?;
        let mut birth = bindings.to_vec();
        let empty =
            Snapshot::from_config(ShadowTunables::empty(ShadowTuningKind::DedicatedSink)).unwrap();
        birth.extend([empty.json.into(), empty.digest.into()]);
        tx.execute(
            &format!("{} {SCOPE_BIRTH_SQL}", scope_ctes(ScopeAccess::Candidate)),
            params_from_iter(birth),
        )?;
        tx.execute(
            &audit_sql(ScopeAccess::Candidate),
            params_from_iter(audit_bindings(bindings, "apply", 0, 1, Some(evidence))),
        )?;
        tx.commit()
    }

    fn running_trial() -> (Connection, Vec<Value>) {
        let mut db = tuning_db();
        let sink = bindings("dedicated_sink", SINK, NOW);
        assert_eq!(freeze(&db, &sink, 0, false), 1);
        seed_rollup(&db, "1", NOW - DAY_MS, 100);
        first_apply(&mut db, &sink, "1").unwrap();
        (db, sink)
    }

    fn target() -> ShadowTuningTarget {
        ShadowTuningTarget {
            scope_kind: ShadowTuningKind::DedicatedSink,
            scope_id: SINK.into(),
            enrollment_id: "enrollment".into(),
            activation_seq: 1,
            allowed_envelope_digest_hex: "e".repeat(64),
        }
    }

    #[test]
    fn reserved_automatic_id_and_historical_collision_allow_lkg_rollback() {
        let (db, sink) = running_trial();
        let apply_event: String = db
            .query_row(
                "SELECT last_event_id FROM v2_shadow_tuning_scopes",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let base = automatic_operation_id(&target(), 1, 1, &apply_event).unwrap();
        assert_ne!(
            base,
            automatic_operation_id(&target(), 1, 1, "other-event").unwrap()
        );
        let mut request = ShadowTuningChange {
            target: target(),
            operation_id: "ordinary-candidate".into(),
            expected_revision: 1,
            expected_freeze_epoch: 1,
            reason: "Verified rollback reservation".into(),
            patch: serde_json::from_value(json!({"retry_backoff_base_ms":3000})).unwrap(),
        };
        assert!(request.valid(ShadowTuningAction::Apply));
        request.operation_id.clone_from(&base);
        assert!(!request.valid(ShadowTuningAction::Apply));

        // Simulate a pre-fix caller claiming the predicted ID. The fixture
        // rewrites the historical ID only to install the collision.
        db.execute(
            "UPDATE v2_shadow_tuning_audit_events SET operation_id=?1",
            [&base],
        )
        .unwrap();
        let mut rollback = audit_bindings(&sink, "rollback", 1, 1, None);
        rollback[13] = base.clone().into();
        rollback[25] = TUNING_ACTOR.to_owned().into();
        let sql = audit_sql(ScopeAccess::Recovery);
        assert!(db.execute(&sql, params_from_iter(&rollback)).is_err());
        let suffix: i64 = db
            .query_row(NEXT_AUTO_SUFFIX_SQL, [&base], |row| row.get(0))
            .unwrap();
        assert_eq!(suffix, 1);
        rollback[13] = format!("{base}-{suffix}").into();
        db.execute(&sql, params_from_iter(rollback)).unwrap();
        assert_eq!(scope_values(&db), (2, "{}".into(), 0, "{}".into()));
    }

    #[test]
    fn freeze_and_both_rollback_actors_recover_draining_or_quarantined_sinks() {
        for status in ["draining", "quarantined"] {
            for actor in ["control-api-token", TUNING_ACTOR] {
                let (db, sink) = running_trial();
                db.execute("UPDATE v2_archive_sink_inventory SET status=?1", [status])
                    .unwrap();
                assert!(!live(&db, &sink));
                let recovery = scope_ctes(ScopeAccess::Recovery);
                let event: String = db.query_row(
                    &format!("{recovery} SELECT last_event_id FROM scope WHERE policy_content_digest_hex=?11"),
                    params_from_iter(sink.iter().cloned().chain(["a".repeat(64).into()])),
                    |row| row.get(0),
                ).unwrap();
                assert_eq!(freeze(&db, &sink, 1, true), 1);
                let mut rollback = audit_bindings(&sink, "rollback", 1, 2, None);
                rollback[25] = actor.to_owned().into();
                if actor == TUNING_ACTOR {
                    rollback[13] = automatic_operation_id(&target(), 1, 2, &event)
                        .unwrap()
                        .into();
                }
                db.execute(
                    &audit_sql(ScopeAccess::Recovery),
                    params_from_iter(rollback),
                )
                .unwrap();
                assert_eq!(scope_values(&db), (2, "{}".into(), 0, "{}".into()));
            }
        }
    }

    #[test]
    fn trigger_change_count_and_exact_committed_event_confirm_persist() {
        let (db, sink) = running_trial();
        let rollback = audit_bindings(&sink, "rollback", 1, 1, None);
        let event = rollback[12].clone();
        let committed = |event: &Value, revision: i64| {
            db.query_row(COMMITTED_AUDIT_SQL, params![event, revision], |row| {
                row.get::<_, bool>(0)
            })
            .unwrap()
        };
        assert!(!committed(&event, 2));
        let before = db.total_changes();
        db.execute(
            &audit_sql(ScopeAccess::Recovery),
            params_from_iter(rollback),
        )
        .unwrap();
        let count = db.total_changes() - before;
        assert_eq!(count, 2);
        assert!(audit_changed(&[count]));
        assert!(!audit_changed(&[0]));
        assert!(committed(&event, 2));
        assert!(!committed(&event, 3));
        assert!(!committed(&"unrelated-event".to_owned().into(), 2));
    }

    #[test]
    fn audit_cas_rolls_back_birth_and_restores_lkg_while_frozen() {
        let mut db = tuning_db();
        let sink = bindings("dedicated_sink", SINK, NOW);
        assert_eq!(freeze(&db, &sink, 0, false), 1);
        assert!(first_apply(&mut db, &sink, "1").is_err());
        let count: i64 = db
            .query_row("SELECT count(*) FROM v2_shadow_tuning_scopes", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(count, 0);
        seed_rollup(&db, "1", NOW - DAY_MS, 100);
        for index in [5, 6] {
            let mut wrong_pin = sink.clone();
            wrong_pin[index] = "f".repeat(64).into();
            assert!(first_apply(&mut db, &wrong_pin, "1").is_err());
        }
        first_apply(&mut db, &sink, "1").unwrap();
        assert_eq!(
            scope_values(&db),
            (1, "{\"retry_backoff_base_ms\":4000}".into(), 0, "{}".into())
        );
        assert!(
            db.execute(
                &audit_sql(ScopeAccess::Recovery),
                params_from_iter(audit_bindings(&sink, "rollback", 0, 1, None))
            )
            .is_err()
        );
        assert_eq!(freeze(&db, &sink, 1, true), 1);
        assert_eq!(freeze(&db, &sink, 1, false), 0);
        assert!(
            db.execute(
                &audit_sql(ScopeAccess::Recovery),
                params_from_iter(audit_bindings(&sink, "rollback", 1, 1, None))
            )
            .is_err()
        );
        db.execute(
            &audit_sql(ScopeAccess::Recovery),
            params_from_iter(audit_bindings(&sink, "rollback", 1, 2, None)),
        )
        .unwrap();
        assert_eq!(scope_values(&db), (2, "{}".into(), 0, "{}".into()));
        assert_eq!(
            db.query_row(
                "SELECT config_revision FROM dataset_tunable_configs WHERE dataset_id='v1-source'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            45
        );
        assert_eq!(
            db.query_row("SELECT scope_id FROM tier1_tuning_scopes", [], |r| r
                .get::<_, String>(0))
                .unwrap(),
            "v1-source"
        );
    }

    #[test]
    fn promote_cas_preserves_measured_active_values_as_lkg() {
        let mut db = tuning_db();
        let sink = bindings("dedicated_sink", SINK, NOW);
        assert_eq!(freeze(&db, &sink, 0, false), 1);
        seed_rollup(&db, "1", NOW - DAY_MS, 100);
        first_apply(&mut db, &sink, "1").unwrap();
        let promotion_time = NOW + WEEK_MS + DAY_MS;
        db.execute("UPDATE test_clock SET now_ms=?1", [integer(promotion_time)])
            .unwrap();
        let later = bindings("dedicated_sink", SINK, promotion_time);
        let promote = audit_bindings(&later, "promote", 1, 1, Some("2"));
        // Pre-trial samples cannot promote and a live integrity breach stops
        // even a correctly attributed improvement inside the CAS statement.
        assert!(
            db.execute(
                &audit_sql(ScopeAccess::Candidate),
                params_from_iter(audit_bindings(&later, "promote", 1, 1, Some("1")))
            )
            .is_err()
        );
        seed_rollup(&db, "2", promotion_time, 200);
        db.execute(
            "INSERT INTO v2_shadow_integrity_holds VALUES('enrollment',1)",
            [],
        )
        .unwrap();
        assert!(
            db.execute(
                &audit_sql(ScopeAccess::Candidate),
                params_from_iter(&promote)
            )
            .is_err()
        );
        db.execute("DELETE FROM v2_shadow_integrity_holds", [])
            .unwrap();
        db.execute(
            &audit_sql(ScopeAccess::Candidate),
            params_from_iter(&promote),
        )
        .unwrap();
        assert_eq!(
            scope_values(&db),
            (
                2,
                "{\"retry_backoff_base_ms\":4000}".into(),
                1,
                "{\"retry_backoff_base_ms\":4000}".into()
            )
        );
    }

    fn attribution() -> (BTreeMap<String, u64>, serde_json::Value) {
        let meters = |amount| {
            crate::cf_v2_rollout_budget::shadow::METER_NAMES
                .into_iter()
                .map(|name| (name.to_owned(), amount))
                .collect::<BTreeMap<_, _>>()
        };
        let known = meters(1);
        let zero = meters(0);
        let lanes = json!({
            "stage":zero, "marker":zero, "repair":zero,
            "abandoned_retry":zero, "ordinary_and_coordination":known
        });
        (known, lanes)
    }

    fn observation() -> Observation {
        let (meters, lanes) = attribution();
        Observation {
            rollup_id: format!("shadow-rollup:{}", "1".repeat(64)),
            rollup_sha256_hex: "2".repeat(64),
            period: "weekly".into(),
            complete: 1,
            window_start_ms: NOW - WEEK_MS,
            window_end_ms: NOW,
            observed_at_ms: NOW,
            evaluated_at_ms: NOW,
            expires_at_ms: NOW + WEEK_MS,
            sample_expires_at_ms: NOW + WEEK_MS,
            useful_bytes: 100,
            final_bytes: 100,
            cost_nano_usd: Some(50),
            worker_cpu_ms: Some(50),
            abandoned_retry_bytes: 0,
            http_429_count: Some(0),
            total_sink_requests: Some(100),
            meters_json: serde_json::to_string(&meters).unwrap(),
            lanes_json: Some(lanes.to_string()),
        }
    }

    #[test]
    fn observations_reject_missing_zero_stale_incomplete_and_overridden_values() {
        let good = observation();
        assert!(good.is_fresh(NOW));
        for bad in [
            Observation {
                useful_bytes: 0,
                final_bytes: 0,
                ..good.clone()
            },
            Observation {
                useful_bytes: 999,
                ..good.clone()
            },
            Observation {
                worker_cpu_ms: None,
                ..good.clone()
            },
            Observation {
                complete: 0,
                ..good.clone()
            },
            Observation {
                total_sink_requests: Some(0),
                ..good.clone()
            },
            Observation {
                cost_nano_usd: Some(0),
                ..good.clone()
            },
            Observation {
                lanes_json: Some("{}".into()),
                ..good.clone()
            },
        ] {
            assert!(!bad.is_fresh(NOW));
        }
        assert!(!good.is_fresh(NOW + WEEK_MS + 1));
    }

    #[test]
    fn normalized_candidate_regression_is_deterministic() {
        let reference = observation();
        let mut trial = Observation {
            window_start_ms: NOW,
            window_end_ms: NOW + WEEK_MS,
            observed_at_ms: NOW + WEEK_MS,
            evaluated_at_ms: NOW + WEEK_MS,
            expires_at_ms: NOW + 2 * WEEK_MS,
            sample_expires_at_ms: NOW + 2 * WEEK_MS,
            useful_bytes: 200,
            final_bytes: 200,
            ..reference.clone()
        };
        assert_eq!(
            trial.trial_outcome(&reference, NOW + WEEK_MS),
            TrialOutcome::Improved
        );
        trial.http_429_count = Some(1);
        assert_eq!(
            trial.trial_outcome(&reference, NOW + WEEK_MS),
            TrialOutcome::Regressed
        );
        assert_eq!(
            automatic_rollback(false, NOW, Some(&reference), Some(&trial), NOW + WEEK_MS),
            Some("Shadow trial regressed against its LKG observation")
        );
        assert_eq!(
            automatic_rollback(true, NOW, Some(&reference), None, NOW + 1),
            Some("Shadow B5 or live integrity breach")
        );
        trial.complete = 0;
        assert_eq!(
            trial.trial_outcome(&reference, NOW + WEEK_MS),
            TrialOutcome::Pending
        );
        assert!(
            automatic_rollback(false, NOW, Some(&reference), Some(&trial), NOW + WEEK_MS).is_none()
        );
        assert!(
            automatic_rollback(false, NOW, Some(&reference), None, NOW + 2 * WEEK_MS).is_some()
        );
    }
}
