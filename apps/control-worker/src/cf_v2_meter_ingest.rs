//! Phase 2 read-only billing observation ingestion. The only writes are
//! immutable observations, attributable spend, rollups and alert evidence.
//! No observation can grant a lease, a transfer, tuning or deletion authority.
//!
//! P2-11 wires the audited ingestion entry point; P2-10 consumes complete
//! rollups in its separate default-frozen tuning reconciler.
#![allow(
    dead_code,
    reason = "P2-11/P2-10 own the observation route and tuning call sites"
)]

use std::collections::BTreeMap;

use carrack_backup_contract::dataset_policy::MAX_D1_SAFE_INTEGER;
use serde::{Deserialize, Serialize};
use serde_json::json;
use worker::{
    Result,
    d1::{D1Database, D1PreparedStatement},
};

use crate::cf_cost_perf_observability::{
    CloudflarePricingSchedule, CostPerfBaseline, DriftAlertSeverity, GraphQlBillingMeters,
    RollupCadence, compute_cost_perf_rollup, evaluate_cost_perf_drift_alerts,
    shadow_final_copy_bytes,
};
use crate::cf_v2_phase1_common::{Presence, digest, invalid};
use crate::cf_v2_rollout_budget::{
    RolloutMeters,
    shadow::{
        CAMPAIGN_MS, DAY_MS, METER_NAMES, complete_meter_map, daily_actual_statement, unique_map,
        valid_meter_map,
    },
};
use crate::d1_compat::batch_changes;
use crate::dataset_policy_support::{sha256_hex, value_string, value_u64};

const SAMPLE_SCHEMA: &str = "carrack-v2-shadow-billing-sample/v1";
const OBSERVATION_RETENTION_MS: u64 = 90 * DAY_MS;
const MAX_SAMPLE_AGE_MS: u64 = DAY_MS;
const MAX_WINDOW_LAG_MS: u64 = 7 * DAY_MS;

#[derive(Clone, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ObservationScope {
    pub(crate) enrollment_id: String,
    pub(crate) activation_seq: u64,
    pub(crate) release_digest_hex: String,
    pub(crate) policy_content_digest_hex: String,
    pub(crate) profile_digest_hex: String,
    pub(crate) baseline_sha256_hex: String,
}

impl ObservationScope {
    pub(crate) fn valid(&self) -> bool {
        crate::http::valid_colon_control_id(&self.enrollment_id)
            && crate::cf_cost_perf_observability::validate_secret_free_label(
                &self.enrollment_id,
                128,
            )
            .is_ok()
            && self.activation_seq > 0
            && self.activation_seq <= MAX_D1_SAFE_INTEGER
            && [
                &self.release_digest_hex,
                &self.policy_content_digest_hex,
                &self.profile_digest_hex,
                &self.baseline_sha256_hex,
            ]
            .into_iter()
            .all(|value| digest(value))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Period {
    Daily,
    Weekly,
    Monthly,
}

impl Period {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Daily => "daily",
            Self::Weekly => "weekly",
            Self::Monthly => "monthly",
        }
    }

    const fn duration_ms(self) -> u64 {
        match self {
            Self::Daily => DAY_MS,
            Self::Weekly => 7 * DAY_MS,
            Self::Monthly => CAMPAIGN_MS,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Availability {
    Known,
    Unknown,
}

type MeterMap = BTreeMap<String, u64>;

/// Disjoint meter attribution from the read-only collector. No stage or
/// repair counters are ever used as the useful-byte denominator.
#[derive(Clone, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LaneMeters {
    #[serde(deserialize_with = "unique_map")]
    pub(crate) stage: MeterMap,
    #[serde(deserialize_with = "unique_map")]
    pub(crate) marker: MeterMap,
    #[serde(deserialize_with = "unique_map")]
    pub(crate) repair: MeterMap,
    #[serde(deserialize_with = "unique_map")]
    pub(crate) abandoned_retry: MeterMap,
    #[serde(deserialize_with = "unique_map")]
    pub(crate) ordinary_and_coordination: MeterMap,
}

impl LaneMeters {
    fn maps(&self) -> [&MeterMap; 5] {
        [
            &self.stage,
            &self.marker,
            &self.repair,
            &self.abandoned_retry,
            &self.ordinary_and_coordination,
        ]
    }

    // Partial lane coverage can be retained but cannot imply improved
    // cost/performance. Complete coverage must exactly partition every meter.
    fn check_partition(&self, totals: &MeterMap) -> Result<bool> {
        let maps = self.maps();
        if maps.iter().any(|map| !valid_meter_map(map)) {
            return Err(invalid("Invalid shadow meter attribution"));
        }
        for (meter, total) in totals {
            let mut sum = 0u64;
            let mut known = true;
            for map in maps {
                if let Some(value) = map.get(meter) {
                    sum = sum.checked_add(*value).ok_or_else(meter_overflow)?;
                } else {
                    known = false;
                }
            }
            if sum > *total || (known && sum != *total) {
                return Err(invalid(
                    "Shadow meter attribution does not partition observed totals",
                ));
            }
        }
        Ok(complete_meter_map(totals) && maps.iter().all(|map| complete_meter_map(map)))
    }

    fn prices(&self) -> Result<AttributedCosts> {
        let cost = |map: &MeterMap| {
            if complete_meter_map(map) {
                price(map).map(Some)
            } else {
                Ok(None)
            }
        };
        Ok(AttributedCosts {
            stage: cost(&self.stage)?,
            marker: cost(&self.marker)?,
            repair: cost(&self.repair)?,
            abandoned_retry: cost(&self.abandoned_retry)?,
            ordinary_and_coordination: cost(&self.ordinary_and_coordination)?,
        })
    }
}

/// Category costs are independently rounded up at the pinned tariff; the
/// category rounding is not added a second time to the total billed cost.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
struct AttributedCosts {
    stage: Option<u64>,
    marker: Option<u64>,
    repair: Option<u64>,
    abandoned_retry: Option<u64>,
    ordinary_and_coordination: Option<u64>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Traffic {
    pub(crate) stage_bytes: u64,
    pub(crate) marker_bytes: u64,
    pub(crate) repair_bytes: u64,
    pub(crate) abandoned_retry_bytes: u64,
    pub(crate) http_429_count: u64,
    pub(crate) total_sink_requests: u64,
}

impl Traffic {
    fn valid(self) -> bool {
        [
            self.stage_bytes,
            self.marker_bytes,
            self.repair_bytes,
            self.abandoned_retry_bytes,
            self.http_429_count,
            self.total_sink_requests,
        ]
        .into_iter()
        .all(|v| v <= MAX_D1_SAFE_INTEGER)
            && self.http_429_count <= self.total_sink_requests
    }
}

/// Closed wire constructed by the CLI from independently fetched billing
/// and Analytics Engine projections. Never deserialize arbitrary provider
/// strings, URLs or credential material into evidence. The pinned scope
/// comes from Control's approved configuration, separately from this body.
#[derive(Clone, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BillingSample {
    schema: String,
    pub(crate) scope: ObservationScope,
    pub(crate) period: Period,
    pub(crate) window_start_ms: u64,
    pub(crate) window_end_ms: u64,
    pub(crate) observed_at_ms: u64,
    #[serde(deserialize_with = "unique_map")]
    pub(crate) meters: MeterMap,
    #[serde(deserialize_with = "unique_map")]
    availability: BTreeMap<String, Availability>,
    pub(crate) lane_meters: Option<LaneMeters>,
    pub(crate) traffic: Option<Traffic>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ObservationInput {
    pub(crate) sample_sha256_hex: String,
    pub(crate) sample: BillingSample,
}

/// Bounded parser for the audited operator endpoint. Serde/provider error
/// strings may contain submitted values; return a closed error instead.
pub(crate) fn parse_observation(bytes: &[u8]) -> Result<ObservationInput> {
    if bytes.len() > 64 * 1024 {
        return Err(invalid("Shadow observation exceeds bounded sample size"));
    }
    serde_json::from_slice(bytes).map_err(|_| invalid("Invalid closed shadow observation"))
}

impl BillingSample {
    fn validate(&self, expected: &ObservationScope, now_ms: u64) -> Result<()> {
        if self.schema != SAMPLE_SCHEMA
            || !expected.valid()
            || &self.scope != expected
            || self.window_start_ms == 0
            || !self.window_start_ms.is_multiple_of(DAY_MS)
            || self.window_end_ms.checked_sub(self.window_start_ms)
                != Some(self.period.duration_ms())
            || self.observed_at_ms < self.window_end_ms
            || self.observed_at_ms > now_ms
            || self.observed_at_ms > MAX_D1_SAFE_INTEGER
            || !valid_meter_map(&self.meters)
            || self
                .availability
                .keys()
                .any(|key| !METER_NAMES.contains(&key.as_str()))
            || self.traffic.is_some_and(|t| !t.valid())
        {
            return Err(invalid("Invalid or unbound shadow billing observation"));
        }
        // An observed value is never accepted as unknown, and "known"
        // requires an actual integer (including an explicitly observed zero).
        for meter in METER_NAMES {
            if self.meters.contains_key(meter)
                != (self.availability.get(meter) == Some(&Availability::Known))
            {
                return Err(invalid("Shadow meter availability conflicts with values"));
            }
        }
        Ok(())
    }

    fn fresh(&self, now_ms: u64) -> bool {
        now_ms - self.observed_at_ms <= MAX_SAMPLE_AGE_MS
            && now_ms - self.window_end_ms <= MAX_WINDOW_LAG_MS
    }

    /// Every closed daily window participates in the spend ledger,
    /// including a wholly unavailable scope. Its empty map preserves
    /// estimates for missing usage instead of implying an observed zero.
    fn daily_actual_meters(&self) -> Option<&MeterMap> {
        (self.period == Period::Daily).then_some(&self.meters)
    }

    fn sample_digest(&self) -> Result<String> {
        Ok(sha256_hex(serde_json::to_vec(self)?))
    }
}

fn meter_overflow() -> worker::Error {
    invalid("Shadow meter arithmetic exceeds exact integer range")
}

fn price(map: &MeterMap) -> Result<u64> {
    let meters: RolloutMeters = serde_json::from_value(serde_json::to_value(map)?)?;
    meters
        .price_nano_usd()
        .filter(|cost| *cost <= MAX_D1_SAFE_INTEGER)
        .ok_or_else(meter_overflow)
}

/// Loaded from the pinned baseline artifact by Control, not from the
/// submitted sample or a caller's preferred improvement threshold.
pub(crate) struct ScopedBaseline {
    pub(crate) digest_hex: String,
    pub(crate) thresholds: CostPerfBaseline,
}

impl ScopedBaseline {
    fn validate(&self, scope: &ObservationScope) -> Result<()> {
        let b = &self.thresholds;
        if self.digest_hex != scope.baseline_sha256_hex
            || serde_json::to_value(b)?.as_object().is_none_or(|values| {
                values
                    .values()
                    .any(|v| v.as_f64().is_none_or(|x| !x.is_finite() || x <= 0.0))
            })
            || b.cpu_warn_multiplier >= b.cpu_critical_multiplier
            || b.usd_warn_multiplier >= b.usd_critical_multiplier
            || b.allowance_burn_warn_ratio >= b.allowance_burn_critical_ratio
            || b.rate_429_warn_ratio >= b.rate_429_critical_ratio
            || b.wasted_byte_warn_ratio >= b.wasted_byte_critical_ratio
        {
            return Err(invalid("Shadow baseline pin or thresholds differ"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Incomplete {
    MissingMeters,
    MissingAttribution,
    MissingPerformance,
    ZeroVolume,
    Stale,
    DuplicateWindow,
    IntegrityHold,
}

#[derive(Clone, Debug, Serialize)]
struct Evaluation {
    useful_verified_encoded_bytes: u64,
    traffic: Traffic,
    cost_nano_usd: Option<u64>,
    category_costs: AttributedCosts,
    incomplete: Vec<Incomplete>,
}

impl Evaluation {
    fn complete(&self) -> bool {
        self.incomplete.is_empty()
    }
}

// The useful-byte argument is private to the evaluator and is obtained
// solely via shadow_final_copy_bytes in the D1 ingestion path.
fn evaluate(
    sample: &BillingSample,
    useful_bytes: u64,
    duplicate_window: bool,
    integrity_hold: bool,
    now_ms: u64,
) -> Result<Evaluation> {
    if useful_bytes > MAX_D1_SAFE_INTEGER {
        return Err(meter_overflow());
    }
    let mut incomplete = Vec::new();
    let cost_nano_usd = if complete_meter_map(&sample.meters) {
        Some(price(&sample.meters)?)
    } else {
        incomplete.push(Incomplete::MissingMeters);
        None
    };
    let category_costs = if let Some(lanes) = &sample.lane_meters {
        if !lanes.check_partition(&sample.meters)? {
            incomplete.push(Incomplete::MissingAttribution);
        }
        lanes.prices()?
    } else {
        incomplete.push(Incomplete::MissingAttribution);
        AttributedCosts::default()
    };
    if sample
        .traffic
        .is_none_or(|traffic| traffic.total_sink_requests == 0)
    {
        incomplete.push(Incomplete::MissingPerformance);
    }
    if useful_bytes == 0 {
        incomplete.push(Incomplete::ZeroVolume);
    }
    if !sample.fresh(now_ms) {
        incomplete.push(Incomplete::Stale);
    }
    if duplicate_window {
        incomplete.push(Incomplete::DuplicateWindow);
    }
    if integrity_hold {
        incomplete.push(Incomplete::IntegrityHold);
    }
    Ok(Evaluation {
        useful_verified_encoded_bytes: useful_bytes,
        traffic: sample.traffic.unwrap_or_default(),
        cost_nano_usd,
        category_costs,
        incomplete,
    })
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Disposition {
    pub(crate) observation_id: String,
    pub(crate) rollup_id: String,
    pub(crate) rollup_sha256_hex: String,
    pub(crate) complete: u8,
}

const READ_REPLAY_SQL: &str = "SELECT o.observation_id,r.rollup_id,r.rollup_sha256_hex,r.complete
    FROM v2_shadow_meter_observations o JOIN v2_shadow_cost_rollups r USING(observation_id)
    WHERE o.enrollment_id=?1 AND o.sample_sha256_hex=?2";

const DUPLICATE_WINDOW_SQL: &str = "SELECT 1 AS allowed FROM v2_shadow_meter_observations
    WHERE enrollment_id=?1 AND activation_seq=?2 AND release_digest_hex=?3
      AND policy_content_digest_hex=?4 AND profile_digest_hex=?5 AND baseline_sha256_hex=?6
      AND window_start_ms=?7 AND window_end_ms=?8 AND complete=1 LIMIT 1";

const INTEGRITY_SQL: &str = "SELECT 1 AS allowed WHERE
    EXISTS(SELECT 1 FROM v2_shadow_integrity_holds WHERE enrollment_id=?1 AND open_incidents>0)
    OR EXISTS(SELECT 1 FROM v2_shadow_open_holds
       WHERE (enrollment_id IS NULL OR enrollment_id=?1) AND kind='integrity')
    OR EXISTS(SELECT 1 FROM v2_shadow_drill_mode_evidence d JOIN v2_shadow_generations g USING(reservation_id)
       WHERE g.enrollment_id=?1 AND d.disposition='failed' AND d.verified_at_ms>=?2 AND d.verified_at_ms<?3)
    OR EXISTS(SELECT 1 FROM v2_shadow_scrub_results r JOIN v2_shadow_scrub_executions e USING(scrub_id)
       JOIN v2_shadow_generations g USING(reservation_id)
       WHERE g.enrollment_id=?1 AND r.outcome!='verified' AND r.recorded_at_ms>=?2 AND r.recorded_at_ms<?3)";

/// Atomic idempotent record of a scoped observation and its B4 rollup. Exact
/// replays return their recorded disposition; a different sample for an
/// already complete window cannot become a second complete observation.
///
/// The expected scope and baseline are separately pinned by Control. This
/// function does not accept a byte override or a caller-chosen complete bit.
pub(crate) async fn ingest(
    db: &D1Database,
    expected_scope: &ObservationScope,
    baseline: &ScopedBaseline,
    input: &ObservationInput,
    now_ms: u64,
) -> Result<Disposition> {
    let sample = &input.sample;
    sample.validate(expected_scope, now_ms)?;
    baseline.validate(expected_scope)?;
    if sample.sample_digest()? != input.sample_sha256_hex {
        return Err(invalid("Shadow canonical sample digest differs"));
    }
    if let Some(replay) = read_replay(db, input).await? {
        return Ok(replay);
    }
    // The profile/release pin is checked above, and the immutable policy
    // activation and campaign baseline are checked again in the D1 trigger.
    let bound = db.prepare("SELECT 1 AS allowed FROM v2_shadow_policy_activations a
        JOIN v2_shadow_campaign_enrollments e USING(enrollment_id) JOIN v2_shadow_campaigns c USING(campaign_id)
        WHERE a.enrollment_id=?1 AND a.activation_seq=?2 AND a.policy_content_digest_hex=?3
          AND c.baseline_sha256_hex=?4 AND a.activated_at_ms<?6 AND c.start_at_ms<?6 AND c.end_at_ms>=?5")
        .bind(&[value_string(&expected_scope.enrollment_id),value_u64(expected_scope.activation_seq)?,
            value_string(&expected_scope.policy_content_digest_hex),value_string(&expected_scope.baseline_sha256_hex),
            value_u64(sample.window_start_ms)?,value_u64(sample.window_end_ms)?])?
        .first::<Presence>(None).await?.is_some();
    if !bound {
        return Err(invalid(
            "Shadow observation does not belong to the pinned campaign activation",
        ));
    }
    let duplicate = db
        .prepare(DUPLICATE_WINDOW_SQL)
        .bind(&scope_window_bindings(sample)?)?
        .first::<Presence>(None)
        .await?
        .is_some();
    let integrity = db
        .prepare(INTEGRITY_SQL)
        .bind(&[
            value_string(&expected_scope.enrollment_id),
            value_u64(sample.window_start_ms)?,
            value_u64(sample.window_end_ms)?,
        ])?
        .first::<Presence>(None)
        .await?
        .is_some();
    let useful = shadow_final_copy_bytes(
        db,
        &expected_scope.enrollment_id,
        expected_scope.activation_seq,
        sample.window_start_ms,
        sample.window_end_ms,
    )
    .await?;
    let evaluation = evaluate(sample, useful, duplicate, integrity, now_ms)?;
    let expires = sample
        .observed_at_ms
        .checked_add(OBSERVATION_RETENTION_MS)
        .filter(|expiry| *expiry > now_ms && *expiry <= MAX_D1_SAFE_INTEGER)
        .ok_or_else(|| invalid("Shadow observation retention horizon has elapsed"))?;
    let disposition = Disposition {
        observation_id: format!("shadow-observation:{}", input.sample_sha256_hex),
        rollup_id: format!("shadow-rollup:{}", input.sample_sha256_hex),
        rollup_sha256_hex: sha256_hex(serde_json::to_vec(&(
            &input.sample_sha256_hex,
            &evaluation,
        ))?),
        complete: u8::from(evaluation.complete()),
    };
    let mut writes = vec![
        observation_statement(db, input, &evaluation, &disposition, expires)?,
        rollup_statement(db, sample, &evaluation, &disposition, now_ms, expires)?,
    ];
    // Even an empty daily observation is a scope whose unknown usage must
    // retain its estimate. Only its use as improvement evidence is held.
    if let Some(actual) = sample.daily_actual_meters() {
        writes.push(
            daily_actual_statement(
                db,
                expected_scope,
                sample.window_start_ms,
                sample.observed_at_ms,
                &input.sample_sha256_hex,
                actual,
            )
            .await?,
        );
    }
    writes.extend(alert_statements(
        db,
        sample,
        &evaluation,
        baseline,
        &disposition,
        now_ms,
    )?);
    if let Err(error) = batch_changes(db, writes).await {
        // Concurrent identical replay can win the immutable insert. Other
        // races (capacity/receipt set, duplicate window, ledger watermark)
        // must be re-read and never silently accepted.
        return read_replay(db, input).await?.ok_or(error);
    }
    Ok(disposition)
}

async fn read_replay(db: &D1Database, input: &ObservationInput) -> Result<Option<Disposition>> {
    db.prepare(READ_REPLAY_SQL)
        .bind(&[
            value_string(&input.sample.scope.enrollment_id),
            value_string(&input.sample_sha256_hex),
        ])?
        .first(None)
        .await
}

fn scope_window_bindings(s: &BillingSample) -> Result<Vec<worker::wasm_bindgen::JsValue>> {
    Ok(vec![
        value_string(&s.scope.enrollment_id),
        value_u64(s.scope.activation_seq)?,
        value_string(&s.scope.release_digest_hex),
        value_string(&s.scope.policy_content_digest_hex),
        value_string(&s.scope.profile_digest_hex),
        value_string(&s.scope.baseline_sha256_hex),
        value_u64(s.window_start_ms)?,
        value_u64(s.window_end_ms)?,
    ])
}

fn availability_json(s: &BillingSample, evaluation: &Evaluation) -> Result<String> {
    // The required top-level availability names conform to 0130. Keep the
    // disjoint attribution and completeness evidence alongside them in the
    // same closed object (meters_json is reserved for exactly 17 counters).
    let mut doc = serde_json::Map::new();
    for meter in METER_NAMES {
        doc.insert(
            meter.to_owned(),
            json!(s.availability.get(meter).unwrap_or(&Availability::Unknown)),
        );
    }
    doc.insert(
        "_attribution".into(),
        json!({
            "lane_meters": s.lane_meters,
            "traffic": s.traffic,
            "cost_nano_usd": evaluation.category_costs,
            "incomplete": evaluation.incomplete,
        }),
    );
    Ok(serde_json::to_string(&doc)?)
}

fn optional_cost(cost: Option<u64>) -> Result<worker::wasm_bindgen::JsValue> {
    cost.map(value_u64)
        .transpose()
        .map(|v| v.unwrap_or(worker::wasm_bindgen::JsValue::NULL))
}

fn observation_statement(
    db: &D1Database,
    input: &ObservationInput,
    evaluation: &Evaluation,
    disposition: &Disposition,
    expires: u64,
) -> Result<D1PreparedStatement> {
    let s = &input.sample;
    let mut bindings = scope_window_bindings(s)?;
    bindings.extend([
        value_string(&disposition.observation_id),
        value_string(&input.sample_sha256_hex),
        value_string(&serde_json::to_string(&s.meters)?),
        value_string(&availability_json(s, evaluation)?),
        value_u64(u64::from(disposition.complete))?,
        optional_cost(evaluation.cost_nano_usd)?,
        value_u64(s.observed_at_ms)?,
        value_u64(expires)?,
    ]);
    // Fail the entire batch if another complete sample won this exact
    // scope/window in the meantime. A retry can record an incomplete
    // duplicate-window observation, but never a second complete one.
    db.prepare(observation_insert_sql()).bind(&bindings)
}

fn observation_insert_sql() -> String {
    let integrity = INTEGRITY_SQL.replace("?2", "?7").replace("?3", "?8");
    format!("INSERT INTO v2_shadow_meter_observations(
        enrollment_id,activation_seq,release_digest_hex,policy_content_digest_hex,profile_digest_hex,baseline_sha256_hex,
        window_start_ms,window_end_ms,observation_id,sample_sha256_hex,meters_json,availability_json,complete,
        cost_nano_usd,observed_at_ms,expires_at_ms)
      VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,
         CASE WHEN ?13=1 AND (EXISTS({DUPLICATE_WINDOW_SQL}) OR EXISTS({integrity})) THEN -1 ELSE ?13 END,?14,?15,?16)")
}

fn rollup_statement(
    db: &D1Database,
    s: &BillingSample,
    evaluation: &Evaluation,
    disposition: &Disposition,
    now_ms: u64,
    expires: u64,
) -> Result<D1PreparedStatement> {
    // The migration's rollup trigger recomputes the exact useful denominator
    // at write time. Any racing change rolls back the observation as well.
    db.prepare("INSERT INTO v2_shadow_cost_rollups(
        rollup_id,observation_id,enrollment_id,period,window_start_ms,window_end_ms,useful_verified_encoded_bytes,
        stage_bytes,marker_bytes,repair_bytes,abandoned_retry_bytes,cost_nano_usd,complete,rollup_sha256_hex,
        evaluated_at_ms,expires_at_ms)
      VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)")
        .bind(&[value_string(&disposition.rollup_id),value_string(&disposition.observation_id),
            value_string(&s.scope.enrollment_id),value_string(s.period.as_str()),value_u64(s.window_start_ms)?,
            value_u64(s.window_end_ms)?,value_u64(evaluation.useful_verified_encoded_bytes)?,
            value_u64(evaluation.traffic.stage_bytes)?,value_u64(evaluation.traffic.marker_bytes)?,
            value_u64(evaluation.traffic.repair_bytes)?,value_u64(evaluation.traffic.abandoned_retry_bytes)?,
            optional_cost(evaluation.cost_nano_usd)?,value_u64(u64::from(disposition.complete))?,
            value_string(&disposition.rollup_sha256_hex),value_u64(now_ms)?,value_u64(expires)?])
}

#[derive(Serialize)]
struct Alert {
    metric: &'static str,
    severity: DriftAlertSeverity,
    observed: f64,
    threshold: f64,
}

#[expect(
    clippy::cast_precision_loss,
    reason = "B5 display ratios, not integer spend or capacity authority"
)]
fn alerts_for(s: &BillingSample, e: &Evaluation, baseline: &ScopedBaseline) -> Result<Vec<Alert>> {
    let mut alerts = Vec::new();
    if e.incomplete.contains(&Incomplete::IntegrityHold) {
        alerts.push(Alert {
            metric: "integrity",
            severity: DriftAlertSeverity::Critical,
            observed: 1.0,
            threshold: 1.0,
        });
    }
    if !e.complete() {
        return Ok(alerts); // never treat partial/zero/old observations as improvement
    }
    let m: RolloutMeters = serde_json::from_value(serde_json::to_value(&s.meters)?)?;
    let meters = GraphQlBillingMeters {
        worker_cpu_ms: m.worker_cpu_ms,
        worker_requests: m.worker_requests,
        do_duration_gb_ms: Some(m.do_duration_gb_ms),
        do_requests: m.do_requests,
        r2_class_a_ops: m.r2_class_a_ops,
        r2_class_b_ops: m.r2_class_b_ops,
        r2_standard_daily_peak_byte_days: Some(m.r2_standard_daily_peak_byte_days),
        queues_ops: m.queue_ops,
        d1_rows_read: m.d1_rows_read,
        d1_rows_written: m.d1_rows_written,
        d1_storage_byte_months: Some(m.d1_storage_byte_months),
        do_rows_read: Some(m.do_rows_read),
        do_rows_written: Some(m.do_rows_written),
        do_storage_byte_months: Some(m.do_storage_byte_months),
        log_ingested_bytes: Some(m.log_ingested_bytes),
        log_retained_byte_days: Some(m.log_retained_byte_days),
        r2_egress_bytes: Some(m.r2_egress_bytes),
        ..Default::default()
    };
    let mut rollup = compute_cost_perf_rollup(
        if s.period == Period::Weekly {
            RollupCadence::Weekly
        } else {
            RollupCadence::Monthly
        },
        s.window_start_ms,
        s.window_end_ms,
        e.useful_verified_encoded_bytes,
        e.traffic.abandoned_retry_bytes,
        e.traffic.http_429_count,
        e.traffic.total_sink_requests,
        meters,
        CloudflarePricingSchedule::default(),
    );
    // Use the exact checked integral cost from the rollup, not optional
    // legacy float-price overrides. Scale the closed daily window correctly.
    rollup.derived_usd_per_tib =
        e.cost_nano_usd.ok_or_else(meter_overflow)? as f64 / 1_000_000_000.0 * (1_u64 << 40) as f64
            / e.useful_verified_encoded_bytes as f64;
    if s.period == Period::Daily {
        rollup.projected_monthly_cpu_burn_ratio *= 30.0;
    }
    alerts.extend(
        evaluate_cost_perf_drift_alerts(&rollup, &baseline.thresholds)
            .into_iter()
            .map(|a| Alert {
                metric: a.metric,
                severity: a.severity,
                observed: a.observed,
                threshold: a.threshold,
            }),
    );
    Ok(alerts)
}

const UPSERT_SHADOW_ALERT_SQL: &str = "INSERT INTO control_alerts(alert_id,alert_kind,severity,resource_kind,resource_id,
    resource_generation,resource_revision,dedupe_key,state,detail_json,first_observed_at_ms,last_observed_at_ms)
  VALUES(?1,?2,?3,'shadow_cost_perf',?4,?5,1,?6,'open',?7,?8,?8)
  ON CONFLICT(dedupe_key) DO UPDATE SET
    state=CASE WHEN control_alerts.state='acknowledged' THEN 'acknowledged' ELSE 'open' END,
    severity=excluded.severity,detail_json=excluded.detail_json,last_observed_at_ms=excluded.last_observed_at_ms,
    resolved_at_ms=NULL";

// The current rollup and its observation are inserted before this update
// in the same D1 batch. Recheck the newest complete scoped window inside
// that transaction, not just at preflight: a racing newer observation
// must not have its alerts cleared by an older but otherwise fresh sample.
// A newer incomplete integrity alert is also evidence that cannot be
// cleared by a complete observation of an earlier window.
const RESOLVE_SHADOW_ALERTS_SQL: &str = "UPDATE control_alerts
    SET state='resolved',resolved_at_ms=?1,
        acknowledged_at_ms=NULL,acknowledged_by=NULL,acknowledgement_reason=NULL
    WHERE resource_kind='shadow_cost_perf'
      AND resource_id=?2 AND resource_generation=?3
      AND substr(dedupe_key,1,length(?4))=?4
      AND state IN ('open','acknowledged')
      AND NOT EXISTS(SELECT 1 FROM json_each(?5) active WHERE active.value=control_alerts.dedupe_key)
      AND EXISTS(
        SELECT 1 FROM v2_shadow_cost_rollups r JOIN v2_shadow_meter_observations o USING(observation_id)
        WHERE r.rollup_id=?6 AND r.period=?7 AND r.enrollment_id=?2
          AND o.enrollment_id=?2 AND o.activation_seq=?3 AND r.complete=1 AND o.complete=1
          AND NOT EXISTS(
            SELECT 1 FROM v2_shadow_cost_rollups newer
            JOIN v2_shadow_meter_observations n USING(observation_id)
            WHERE newer.enrollment_id=r.enrollment_id AND newer.period=r.period
              AND n.enrollment_id=o.enrollment_id AND n.activation_seq=o.activation_seq
              AND n.release_digest_hex=o.release_digest_hex
              AND n.policy_content_digest_hex=o.policy_content_digest_hex
              AND n.profile_digest_hex=o.profile_digest_hex
              AND n.baseline_sha256_hex=o.baseline_sha256_hex
              AND n.complete=1
              AND newer.window_end_ms>=r.window_end_ms
              AND (newer.window_end_ms,n.observed_at_ms)>(r.window_end_ms,o.observed_at_ms))
          AND NOT EXISTS(
            SELECT 1 FROM v2_shadow_cost_rollups raised
            JOIN v2_shadow_meter_observations a USING(observation_id)
            WHERE raised.rollup_id=json_extract(control_alerts.detail_json,'$.rollup_id')
              AND (raised.window_end_ms,a.observed_at_ms)>(r.window_end_ms,o.observed_at_ms))
      )";

fn alert_scope_prefix(s: &BillingSample) -> Result<String> {
    let scope_digest = sha256_hex(serde_json::to_vec(&s.scope)?);
    Ok(format!(
        "shadow-cost-perf:{scope_digest}:{}:",
        s.period.as_str()
    ))
}

/// No resolution plan for incomplete samples (including samples stale by
/// collection age, duplicates, zero volume and integrity holds).
fn active_keys_for_resolution(
    evaluation: &Evaluation,
    prefix: &str,
    alerts: &[Alert],
) -> Result<Option<String>> {
    if !evaluation.complete() {
        return Ok(None);
    }
    let keys: Vec<_> = alerts
        .iter()
        .map(|alert| format!("{prefix}{}", alert.metric))
        .collect();
    Ok(Some(serde_json::to_string(&keys)?))
}

fn alert_statements(
    db: &D1Database,
    s: &BillingSample,
    evaluation: &Evaluation,
    baseline: &ScopedBaseline,
    disposition: &Disposition,
    now_ms: u64,
) -> Result<Vec<D1PreparedStatement>> {
    let prefix = alert_scope_prefix(s)?;
    let alerts = alerts_for(s, evaluation, baseline)?;
    let mut writes = Vec::with_capacity(alerts.len() + 1);
    // Existing control_alerts triggers enqueue delivery events inside
    // this same transaction for both breaches and their resolutions.
    for alert in &alerts {
        let dedupe = format!("{prefix}{}", alert.metric);
        let alert_id = format!("alert_{}", sha256_hex(&dedupe));
        let severity = match alert.severity {
            DriftAlertSeverity::Warning => "warning",
            DriftAlertSeverity::Critical => "critical",
        };
        let detail = serde_json::to_string(&json!({"rollup_id":disposition.rollup_id,
            "rollup_sha256_hex":disposition.rollup_sha256_hex,"alert":alert}))?;
        writes.push(db.prepare(UPSERT_SHADOW_ALERT_SQL).bind(&[
            value_string(&alert_id),
            value_string(&format!("cf_data_plane.shadow_{}", alert.metric)),
            value_string(severity),
            value_string(&s.scope.enrollment_id),
            value_u64(s.scope.activation_seq)?,
            value_string(&dedupe),
            value_string(&detail),
            value_u64(now_ms)?,
        ])?);
    }
    if let Some(active_keys) = active_keys_for_resolution(evaluation, &prefix, &alerts)? {
        writes.push(db.prepare(RESOLVE_SHADOW_ALERTS_SQL).bind(&[
            value_u64(now_ms)?,
            value_string(&s.scope.enrollment_id),
            value_u64(s.scope.activation_seq)?,
            value_string(&prefix),
            value_string(&active_keys),
            value_string(&disposition.rollup_id),
            value_string(s.period.as_str()),
        ])?);
    }
    Ok(writes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::{Connection, OptionalExtension, params};

    fn meters(value: u64) -> MeterMap {
        METER_NAMES
            .into_iter()
            .map(|key| (key.to_owned(), value))
            .collect()
    }

    fn complete_sample() -> BillingSample {
        BillingSample {
            schema: SAMPLE_SCHEMA.into(),
            scope: ObservationScope {
                enrollment_id: "shadow-alpha".into(),
                activation_seq: 1,
                release_digest_hex: "a".repeat(64),
                policy_content_digest_hex: "b".repeat(64),
                profile_digest_hex: "c".repeat(64),
                baseline_sha256_hex: "d".repeat(64),
            },
            period: Period::Weekly,
            window_start_ms: DAY_MS,
            window_end_ms: 8 * DAY_MS,
            observed_at_ms: 8 * DAY_MS + 1000,
            meters: meters(1),
            availability: METER_NAMES
                .into_iter()
                .map(|m| (m.to_owned(), Availability::Known))
                .collect(),
            lane_meters: Some(LaneMeters {
                stage: meters(0),
                marker: meters(0),
                repair: meters(0),
                abandoned_retry: meters(0),
                ordinary_and_coordination: meters(1),
            }),
            traffic: Some(Traffic {
                stage_bytes: 10,
                marker_bytes: 20,
                repair_bytes: 30,
                abandoned_retry_bytes: 40,
                http_429_count: 1,
                total_sink_requests: 10,
            }),
        }
    }

    fn observation_db() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("
            PRAGMA foreign_keys=ON;
            CREATE TABLE v2_shadow_enrollments(enrollment_id TEXT PRIMARY KEY);
            CREATE TABLE v2_shadow_policy_activations(enrollment_id TEXT,activation_seq INTEGER,
               policy_content_digest_hex TEXT,PRIMARY KEY(enrollment_id,activation_seq));
            CREATE TABLE v2_shadow_campaign_enrollments(enrollment_id TEXT,campaign_id TEXT);
            CREATE TABLE v2_shadow_campaigns(campaign_id TEXT,baseline_sha256_hex TEXT);
            CREATE TABLE v2_shadow_generations(enrollment_id TEXT,reservation_id TEXT,generation_seq INTEGER,
               kind TEXT,state TEXT,terminal_at_ms INTEGER,activation_seq INTEGER);
            CREATE TABLE v2_shadow_sink_evidence(reservation_id TEXT,ordinal TEXT,revision INTEGER,encoded_bytes INTEGER);
            CREATE TABLE v2_shadow_integrity_holds(enrollment_id TEXT,open_incidents INTEGER);
            CREATE TABLE v2_shadow_open_holds(enrollment_id TEXT,kind TEXT);
            CREATE TABLE v2_shadow_drill_mode_evidence(reservation_id TEXT,disposition TEXT,verified_at_ms INTEGER);
            CREATE TABLE v2_shadow_scrub_results(scrub_id TEXT,outcome TEXT,recorded_at_ms INTEGER);
            CREATE TABLE v2_shadow_scrub_executions(scrub_id TEXT,reservation_id TEXT);
        ").unwrap();
        let migration = include_str!("../migrations/0130_v2_shadow_orchestration_and_tuning.sql");
        let body = migration
            .split_once("CREATE VIEW v2_shadow_useful_final_copy_bytes AS")
            .unwrap()
            .1
            .split_once("-- Tuning is separately")
            .unwrap()
            .0;
        db.execute_batch(&format!(
            "CREATE VIEW v2_shadow_useful_final_copy_bytes AS{body}"
        ))
        .unwrap();
        db
    }

    fn seed_scope(db: &Connection, scope: &ObservationScope) {
        db.execute(
            "INSERT INTO v2_shadow_enrollments VALUES(?1)",
            [&scope.enrollment_id],
        )
        .unwrap();
        db.execute(
            "INSERT INTO v2_shadow_policy_activations VALUES(?1,1,?2)",
            params![scope.enrollment_id, scope.policy_content_digest_hex],
        )
        .unwrap();
        db.execute(
            "INSERT INTO v2_shadow_campaign_enrollments VALUES(?1,'campaign')",
            [&scope.enrollment_id],
        )
        .unwrap();
        db.execute(
            "INSERT INTO v2_shadow_campaigns VALUES('campaign',?1)",
            [&scope.baseline_sha256_hex],
        )
        .unwrap();
    }

    #[test]
    fn observation_sql_rechecks_duplicate_window_integrity_and_denominator() {
        let db = observation_db();
        let s = complete_sample();
        let scope = &s.scope;
        seed_scope(&db, scope);
        db.execute(
            "INSERT INTO v2_shadow_generations VALUES(?1,'w',1,'ordinary','committed',?2,1)",
            params![
                scope.enrollment_id,
                i64::try_from(s.window_start_ms + 1).unwrap()
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO v2_shadow_sink_evidence VALUES('w','D0',1,1000),('w','D0',2,1000)",
            [],
        )
        .unwrap();
        let e = evaluate(&s, 1000, false, false, s.observed_at_ms).unwrap();
        let sql = observation_insert_sql();
        let start = i64::try_from(s.window_start_ms).unwrap();
        let end = i64::try_from(s.window_end_ms).unwrap();
        let observed = i64::try_from(s.observed_at_ms).unwrap();
        let expiry = i64::try_from(s.observed_at_ms + OBSERVATION_RETENTION_MS).unwrap();
        let cost = i64::try_from(e.cost_nano_usd.unwrap()).unwrap();
        let meters = serde_json::to_string(&s.meters).unwrap();
        let availability = availability_json(&s, &e).unwrap();
        let insert = |id: &str, sample: &str, complete: i64| {
            db.execute(
                &sql,
                params![
                    scope.enrollment_id,
                    1,
                    scope.release_digest_hex,
                    scope.policy_content_digest_hex,
                    scope.profile_digest_hex,
                    scope.baseline_sha256_hex,
                    start,
                    end,
                    id,
                    sample,
                    meters,
                    availability,
                    complete,
                    cost,
                    observed,
                    expiry
                ],
            )
        };
        db.execute(
            "INSERT INTO v2_shadow_integrity_holds VALUES(?1,1)",
            [&scope.enrollment_id],
        )
        .unwrap();
        assert!(insert("a", &"f".repeat(64), 1).is_err());
        db.execute("UPDATE v2_shadow_integrity_holds SET open_incidents=0", [])
            .unwrap();
        let digest = s.sample_digest().unwrap();
        assert_eq!(insert("a", &digest, 1).unwrap(), 1);
        assert!(insert("b", &"f".repeat(64), 1).is_err());
        assert_eq!(insert("b", &"f".repeat(64), 0).unwrap(), 1);
        let roll = |bytes: i64| {
            db.execute(
                "INSERT INTO v2_shadow_cost_rollups VALUES(
            'roll','a',?1,'weekly',?2,?3,?4,10,20,30,40,?5,1,?6,?7,?8)",
                params![
                    scope.enrollment_id,
                    start,
                    end,
                    bytes,
                    cost,
                    "e".repeat(64),
                    observed,
                    expiry
                ],
            )
        };
        assert!(roll(1001).is_err());
        assert_eq!(roll(1000).unwrap(), 1);
        assert_eq!(
            db.query_row(READ_REPLAY_SQL, params![scope.enrollment_id, digest], |r| r
                .get::<_, String>(1))
                .unwrap(),
            "roll"
        );
    }

    #[test]
    fn wholly_unavailable_daily_sample_still_participates_in_actual_spend() {
        let mut sample = complete_sample();
        sample.period = Period::Daily;
        sample.window_end_ms = sample.window_start_ms + DAY_MS;
        sample.observed_at_ms = sample.window_end_ms + 1000;
        sample.meters.clear();
        sample
            .availability
            .values_mut()
            .for_each(|v| *v = Availability::Unknown);
        sample.lane_meters = None;
        sample
            .validate(&sample.scope, sample.observed_at_ms)
            .unwrap();
        assert!(sample.daily_actual_meters().unwrap().is_empty());
        let evaluation = evaluate(&sample, 1000, false, false, sample.observed_at_ms).unwrap();
        assert!(!evaluation.complete());
        assert!(evaluation.incomplete.contains(&Incomplete::MissingMeters));
        // Weekly/monthly observations must not be added to the daily ledger.
        sample.period = Period::Weekly;
        assert!(sample.daily_actual_meters().is_none());
        sample.period = Period::Monthly;
        assert!(sample.daily_actual_meters().is_none());
    }

    fn sql_int(value: u64) -> i64 {
        i64::try_from(value).unwrap()
    }

    fn alert_db(sample: &BillingSample) -> Connection {
        let db = observation_db();
        for migration in [
            include_str!("../migrations/0017_control_alerts.sql"),
            include_str!("../migrations/0018_alert_acknowledgements.sql"),
            include_str!("../migrations/0033_alert_delivery_outbox.sql"),
        ] {
            db.execute_batch(migration).unwrap();
        }
        seed_scope(&db, &sample.scope);
        // One committed final copy lies inside all of the overlapping
        // weekly windows used below.
        db.execute(
            "INSERT INTO v2_shadow_generations VALUES(?1,'alert-window',1,'ordinary','committed',?2,1)",
            params![sample.scope.enrollment_id, sql_int(6 * DAY_MS + 1)],
        ).unwrap();
        db.execute(
            "INSERT INTO v2_shadow_sink_evidence VALUES('alert-window','D0',1,1073741824)",
            [],
        )
        .unwrap();
        db
    }

    fn shift_window(sample: &BillingSample, days: u64) -> BillingSample {
        let mut sample = sample.clone();
        sample.window_start_ms += days * DAY_MS;
        sample.window_end_ms += days * DAY_MS;
        sample.observed_at_ms += days * DAY_MS;
        sample
    }

    fn healthy(sample: &mut BillingSample) {
        sample.traffic.as_mut().unwrap().http_429_count = 0;
        sample.traffic.as_mut().unwrap().abandoned_retry_bytes = 0;
    }

    fn baseline_for(sample: &BillingSample) -> ScopedBaseline {
        ScopedBaseline {
            digest_hex: sample.scope.baseline_sha256_hex.clone(),
            thresholds: CostPerfBaseline::default(),
        }
    }

    fn record_alert_rollup(
        db: &Connection,
        s: &BillingSample,
        now_ms: u64,
    ) -> (Evaluation, Disposition) {
        s.validate(&s.scope, now_ms).unwrap();
        let scope = &s.scope;
        let start = sql_int(s.window_start_ms);
        let end = sql_int(s.window_end_ms);
        let observed = sql_int(s.observed_at_ms);
        let expires = sql_int(s.observed_at_ms + OBSERVATION_RETENTION_MS);
        let integrity = db
            .query_row(
                INTEGRITY_SQL,
                params![scope.enrollment_id, start, end],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .unwrap()
            .is_some();
        let duplicate = db
            .query_row(
                DUPLICATE_WINDOW_SQL,
                params![
                    scope.enrollment_id,
                    sql_int(scope.activation_seq),
                    scope.release_digest_hex,
                    scope.policy_content_digest_hex,
                    scope.profile_digest_hex,
                    scope.baseline_sha256_hex,
                    start,
                    end
                ],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .unwrap()
            .is_some();
        let useful = db
            .query_row(
                "SELECT COALESCE(SUM(encoded_bytes),0)
            FROM v2_shadow_useful_final_copy_bytes WHERE enrollment_id=?1 AND activation_seq=?2
            AND committed_at_ms>=?3 AND committed_at_ms<?4",
                params![
                    scope.enrollment_id,
                    sql_int(scope.activation_seq),
                    start,
                    end
                ],
                |row| row.get::<_, i64>(0),
            )
            .unwrap();
        let e = evaluate(
            s,
            u64::try_from(useful).unwrap(),
            duplicate,
            integrity,
            now_ms,
        )
        .unwrap();
        let digest = s.sample_digest().unwrap();
        let disposition = Disposition {
            observation_id: format!("shadow-observation:{digest}"),
            rollup_id: format!("shadow-rollup:{digest}"),
            rollup_sha256_hex: sha256_hex(serde_json::to_vec(&(&digest, &e)).unwrap()),
            complete: u8::from(e.complete()),
        };
        let cost = e.cost_nano_usd.map(sql_int);
        db.execute(
            &observation_insert_sql(),
            params![
                scope.enrollment_id,
                sql_int(scope.activation_seq),
                scope.release_digest_hex,
                scope.policy_content_digest_hex,
                scope.profile_digest_hex,
                scope.baseline_sha256_hex,
                start,
                end,
                disposition.observation_id,
                digest,
                serde_json::to_string(&s.meters).unwrap(),
                availability_json(s, &e).unwrap(),
                i64::from(disposition.complete),
                cost,
                observed,
                expires,
            ],
        )
        .unwrap();
        db.execute("INSERT INTO v2_shadow_cost_rollups VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16)",
            params![disposition.rollup_id,disposition.observation_id,scope.enrollment_id,s.period.as_str(),
                start,end,useful,sql_int(e.traffic.stage_bytes),sql_int(e.traffic.marker_bytes),
                sql_int(e.traffic.repair_bytes),sql_int(e.traffic.abandoned_retry_bytes),cost,
                i64::from(disposition.complete),disposition.rollup_sha256_hex,sql_int(now_ms),expires,
            ]).unwrap();
        (e, disposition)
    }

    fn raise_alerts(
        db: &Connection,
        sample: &BillingSample,
        alerts: &[Alert],
        disposition: &Disposition,
        now_ms: u64,
    ) {
        let prefix = alert_scope_prefix(sample).unwrap();
        for alert in alerts {
            let dedupe = format!("{prefix}{}", alert.metric);
            let severity = match alert.severity {
                DriftAlertSeverity::Warning => "warning",
                DriftAlertSeverity::Critical => "critical",
            };
            let detail = json!({"rollup_id":disposition.rollup_id,
                "rollup_sha256_hex":disposition.rollup_sha256_hex,"alert":alert})
            .to_string();
            db.execute(
                UPSERT_SHADOW_ALERT_SQL,
                params![
                    format!("alert_{}", sha256_hex(&dedupe)),
                    format!("cf_data_plane.shadow_{}", alert.metric),
                    severity,
                    sample.scope.enrollment_id,
                    sql_int(sample.scope.activation_seq),
                    dedupe,
                    detail,
                    sql_int(now_ms),
                ],
            )
            .unwrap();
        }
    }

    // Exercise the production resolution predicate and active-key planner
    // against migrated SQLite, in the same transaction as the observation.
    fn ingest_alert_sample(db: &Connection, sample: &BillingSample, now_ms: u64) -> Evaluation {
        let tx = db.unchecked_transaction().unwrap();
        let (evaluation, disposition) = record_alert_rollup(&tx, sample, now_ms);
        let alerts = alerts_for(sample, &evaluation, &baseline_for(sample)).unwrap();
        raise_alerts(&tx, sample, &alerts, &disposition, now_ms);
        let prefix = alert_scope_prefix(sample).unwrap();
        if let Some(active) = active_keys_for_resolution(&evaluation, &prefix, &alerts).unwrap() {
            tx.execute(
                RESOLVE_SHADOW_ALERTS_SQL,
                params![
                    sql_int(now_ms),
                    sample.scope.enrollment_id,
                    sql_int(sample.scope.activation_seq),
                    prefix,
                    active,
                    disposition.rollup_id,
                    sample.period.as_str(),
                ],
            )
            .unwrap();
        }
        tx.commit().unwrap();
        evaluation
    }

    fn alert_key(sample: &BillingSample, metric: &str) -> String {
        format!("{}{metric}", alert_scope_prefix(sample).unwrap())
    }

    fn alert_state(db: &Connection, sample: &BillingSample, metric: &str) -> String {
        db.query_row(
            "SELECT state FROM control_alerts WHERE dedupe_key=?1",
            [alert_key(sample, metric)],
            |row| row.get(0),
        )
        .unwrap()
    }

    #[test]
    fn later_complete_healthy_sample_resolves_acknowledged_drift_but_keeps_reraised_keys() {
        let sample = complete_sample();
        let db = alert_db(&sample);
        assert!(ingest_alert_sample(&db, &sample, sample.observed_at_ms).complete());
        let key = alert_key(&sample, "rate_429_ratio");
        assert_eq!(alert_state(&db, &sample, "rate_429_ratio"), "open");
        db.execute(
            "UPDATE control_alerts SET state='acknowledged',acknowledged_at_ms=?1,
            acknowledged_by='operator',acknowledgement_reason='investigating' WHERE dedupe_key=?2",
            params![sql_int(sample.observed_at_ms), key],
        )
        .unwrap();

        let repeated = shift_window(&sample, 1);
        assert!(ingest_alert_sample(&db, &repeated, repeated.observed_at_ms).complete());
        // The still-breached key is excluded from resolution even when
        // re-raised in this very same complete transaction.
        assert_eq!(alert_state(&db, &sample, "rate_429_ratio"), "acknowledged");

        let mut recovered = shift_window(&sample, 2);
        healthy(&mut recovered);
        let e = ingest_alert_sample(&db, &recovered, recovered.observed_at_ms);
        assert!(e.complete());
        assert!(
            alerts_for(&recovered, &e, &baseline_for(&recovered))
                .unwrap()
                .is_empty()
        );
        let resolved: (String, Option<i64>, Option<i64>, Option<String>, Option<String>) =
            db.query_row("SELECT state,resolved_at_ms,acknowledged_at_ms,acknowledged_by,acknowledgement_reason
                FROM control_alerts WHERE dedupe_key=?1",[&key],
                |row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?))).unwrap();
        assert_eq!(
            resolved,
            (
                "resolved".to_owned(),
                Some(sql_int(recovered.observed_at_ms)),
                None,
                None,
                None
            )
        );
        let delivered = db.query_row("SELECT COUNT(*) FROM alert_delivery_outbox d
            JOIN control_alerts a USING(alert_id) WHERE a.dedupe_key=?1 AND d.event_kind='resolved'",
            [&key],|row|row.get::<_,i64>(0)).unwrap();
        assert_eq!(delivered, 1);
    }

    #[test]
    fn integrity_alert_stays_open_on_incomplete_or_stale_samples_until_complete_recovery() {
        let sample = complete_sample();
        let db = alert_db(&sample);
        db.execute(
            "INSERT INTO v2_shadow_integrity_holds VALUES(?1,1)",
            [&sample.scope.enrollment_id],
        )
        .unwrap();
        let first = ingest_alert_sample(&db, &sample, sample.observed_at_ms);
        assert!(first.incomplete.contains(&Incomplete::IntegrityHold));
        assert_eq!(alert_state(&db, &sample, "integrity"), "open");
        db.execute("UPDATE v2_shadow_integrity_holds SET open_incidents=0", [])
            .unwrap();

        let mut partial = shift_window(&sample, 1);
        partial.meters.clear();
        partial
            .availability
            .values_mut()
            .for_each(|v| *v = Availability::Unknown);
        partial.lane_meters = None;
        let incomplete = ingest_alert_sample(&db, &partial, partial.observed_at_ms);
        assert!(incomplete.incomplete.contains(&Incomplete::MissingMeters));
        assert_eq!(alert_state(&db, &sample, "integrity"), "open");

        let mut stale = shift_window(&sample, 1);
        healthy(&mut stale);
        let delayed = ingest_alert_sample(&db, &stale, stale.observed_at_ms + DAY_MS + 1);
        assert!(delayed.incomplete.contains(&Incomplete::Stale));
        assert_eq!(alert_state(&db, &sample, "integrity"), "open");

        let mut recovered = shift_window(&sample, 2);
        healthy(&mut recovered);
        recovered.observed_at_ms += 2;
        assert!(ingest_alert_sample(&db, &recovered, recovered.observed_at_ms).complete());
        assert_eq!(alert_state(&db, &sample, "integrity"), "resolved");
    }

    #[test]
    fn older_complete_window_cannot_resolve_alerts_and_other_scope_or_period_stays_open() {
        let sample = complete_sample();
        let db = alert_db(&sample);
        assert!(ingest_alert_sample(&db, &sample, sample.observed_at_ms).complete());

        // Simulate records written by the previous implementation: a new
        // complete window raised a different breach without resolving the
        // older one. Both must survive a delayed, otherwise-complete sample.
        let mut newer = shift_window(&sample, 2);
        healthy(&mut newer);
        newer.traffic.as_mut().unwrap().abandoned_retry_bytes = 1 << 30;
        let (e, disposition) = record_alert_rollup(&db, &newer, newer.observed_at_ms);
        assert!(e.complete());
        let raised = alerts_for(&newer, &e, &baseline_for(&newer)).unwrap();
        raise_alerts(&db, &newer, &raised, &disposition, newer.observed_at_ms);
        assert_eq!(alert_state(&db, &sample, "rate_429_ratio"), "open");
        assert_eq!(alert_state(&db, &sample, "wasted_byte_ratio"), "open");

        let mut other_profile = shift_window(&sample, 4);
        other_profile.scope.profile_digest_hex = "e".repeat(64);
        assert!(ingest_alert_sample(&db, &other_profile, other_profile.observed_at_ms).complete());
        // A daily window is also newer than the recovery below. Give it
        // separate committed volume outside the weekly windows so neither
        // its denominator nor its freshness can influence the weekly scope.
        db.execute(
            "INSERT INTO v2_shadow_generations VALUES(?1,'other-period',2,'ordinary','committed',?2,1)",
            params![sample.scope.enrollment_id, sql_int(12 * DAY_MS + 1)],
        ).unwrap();
        db.execute(
            "INSERT INTO v2_shadow_sink_evidence VALUES('other-period','D0',1,1073741824)",
            [],
        )
        .unwrap();
        let mut other_period = sample.clone();
        other_period.period = Period::Daily;
        other_period.window_start_ms = 12 * DAY_MS;
        other_period.window_end_ms = 13 * DAY_MS;
        other_period.observed_at_ms = other_period.window_end_ms + 1000;
        assert!(ingest_alert_sample(&db, &other_period, other_period.observed_at_ms).complete());

        let mut older = shift_window(&sample, 1);
        healthy(&mut older);
        older.observed_at_ms = other_period.observed_at_ms + 1;
        // Fresh by age, but older than the already committed complete
        // window. The SQL freshness guard must no-op, even for the
        // old rate alert whose own evidence predates this sample.
        assert!(ingest_alert_sample(&db, &older, older.observed_at_ms).complete());
        assert_eq!(alert_state(&db, &sample, "rate_429_ratio"), "open");
        assert_eq!(alert_state(&db, &sample, "wasted_byte_ratio"), "open");

        let mut recovered = shift_window(&sample, 3);
        healthy(&mut recovered);
        recovered.observed_at_ms = older.observed_at_ms + 1;
        assert!(ingest_alert_sample(&db, &recovered, recovered.observed_at_ms).complete());
        assert_eq!(alert_state(&db, &sample, "rate_429_ratio"), "resolved");
        assert_eq!(alert_state(&db, &sample, "wasted_byte_ratio"), "resolved");
        assert_eq!(alert_state(&db, &other_profile, "rate_429_ratio"), "open");
        assert_eq!(alert_state(&db, &other_period, "rate_429_ratio"), "open");
    }

    #[test]
    fn older_complete_window_cannot_clear_newer_incomplete_integrity_evidence() {
        let sample = complete_sample();
        let db = alert_db(&sample);
        let newer = shift_window(&sample, 2);
        db.execute(
            "INSERT INTO v2_shadow_integrity_holds VALUES(?1,1)",
            [&sample.scope.enrollment_id],
        )
        .unwrap();
        assert!(!ingest_alert_sample(&db, &newer, newer.observed_at_ms).complete());
        db.execute("UPDATE v2_shadow_integrity_holds SET open_incidents=0", [])
            .unwrap();

        let mut older = shift_window(&sample, 1);
        healthy(&mut older);
        older.observed_at_ms = newer.observed_at_ms + 1;
        assert!(ingest_alert_sample(&db, &older, older.observed_at_ms).complete());
        assert_eq!(alert_state(&db, &sample, "integrity"), "open");

        let mut recovered = shift_window(&sample, 3);
        healthy(&mut recovered);
        assert!(ingest_alert_sample(&db, &recovered, recovered.observed_at_ms).complete());
        assert_eq!(alert_state(&db, &sample, "integrity"), "resolved");
    }

    #[test]
    fn complete_observation_prices_all_meters_and_binds_scope() {
        let s = complete_sample();
        s.validate(&s.scope, s.observed_at_ms).unwrap();
        let e = evaluate(&s, 1000, false, false, s.observed_at_ms).unwrap();
        assert!(e.complete());
        assert_eq!(e.useful_verified_encoded_bytes, 1000);
        assert_eq!(e.traffic.stage_bytes, 10);
        assert_eq!(e.traffic.marker_bytes, 20);
        assert_eq!(e.traffic.repair_bytes, 30);
        assert_eq!(e.traffic.abandoned_retry_bytes, 40);
        assert_eq!(e.category_costs.ordinary_and_coordination, e.cost_nano_usd);
        assert_eq!(e.category_costs.stage, Some(0));
        let availability: serde_json::Value =
            serde_json::from_str(&availability_json(&s, &e).unwrap()).unwrap();
        assert_eq!(availability["worker_cpu_ms"], "known");
        assert_eq!(availability["_attribution"]["traffic"]["repair_bytes"], 30);
        let digest = s.sample_digest().unwrap();
        // Same canonical sample fixture in CLI/src/v2_billing.rs.
        assert_eq!(
            digest,
            "aecfa9f0d7cd951263bcd0037636b39b5d3181dc4f98c8bc1de658e144176e99"
        );
        let mut wrong = s.clone();
        wrong.scope.profile_digest_hex = "e".repeat(64);
        assert!(wrong.validate(&s.scope, s.observed_at_ms).is_err());
        assert_ne!(digest, wrong.sample_digest().unwrap());
    }

    #[test]
    fn incomplete_stale_duplicate_and_zero_volume_can_never_be_complete() {
        let mut s = complete_sample();
        let now = s.observed_at_ms;
        for (useful, duplicate, integrity, time, why) in [
            (0, false, false, now, Incomplete::ZeroVolume),
            (1, true, false, now, Incomplete::DuplicateWindow),
            (1, false, false, now + DAY_MS + 1, Incomplete::Stale),
            (1, false, true, now, Incomplete::IntegrityHold),
        ] {
            let e = evaluate(&s, useful, duplicate, integrity, time).unwrap();
            assert!(!e.complete());
            assert!(e.incomplete.contains(&why));
        }
        s.meters.remove("d1_rows_read");
        // Claiming an unobserved meter as known is rejected outright.
        assert!(s.validate(&s.scope, now).is_err());
        s.availability
            .insert("d1_rows_read".into(), Availability::Unknown);
        s.validate(&s.scope, now).unwrap();
        let e = evaluate(&s, 1000, false, false, now).unwrap();
        assert!(!e.complete());
        assert!(e.cost_nano_usd.is_none());
        assert!(e.incomplete.contains(&Incomplete::MissingMeters));

        let baseline = ScopedBaseline {
            digest_hex: s.scope.baseline_sha256_hex.clone(),
            thresholds: CostPerfBaseline::default(),
        };
        assert!(alerts_for(&s, &e, &baseline).unwrap().is_empty());
        // Mandatory integrity alerts remain live even under unknown costs.
        let e = evaluate(&s, 0, false, true, now).unwrap();
        let alerts = alerts_for(&s, &e, &baseline).unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].metric, "integrity");
        assert_eq!(alerts[0].severity, DriftAlertSeverity::Critical);
    }

    #[test]
    fn duplicate_meter_keys_and_caller_byte_overrides_are_rejected() {
        let sample = complete_sample();
        let text = serde_json::to_string(&sample).unwrap();
        let duplicate = text.replacen(
            "\"worker_cpu_ms\":1",
            "\"worker_cpu_ms\":1,\"worker_cpu_ms\":2",
            1,
        );
        assert!(serde_json::from_str::<BillingSample>(&duplicate).is_err());
        let mut doc = serde_json::to_value(&sample).unwrap();
        doc["useful_verified_encoded_bytes"] = json!(1_000_000);
        assert!(serde_json::from_value::<BillingSample>(doc).is_err());
        let mut overlapping = sample;
        overlapping.lane_meters.as_mut().unwrap().stage = meters(1);
        assert!(evaluate(&overlapping, 1000, false, false, overlapping.observed_at_ms).is_err());
    }

    #[test]
    fn complete_b5_drift_is_scoped_and_uses_integral_tariff_not_legacy_price_override() {
        let s = complete_sample();
        let baseline = ScopedBaseline {
            digest_hex: s.scope.baseline_sha256_hex.clone(),
            thresholds: CostPerfBaseline::default(),
        };
        baseline.validate(&s.scope).unwrap();
        let e = evaluate(&s, 1000, false, false, s.observed_at_ms).unwrap();
        let alerts = alerts_for(&s, &e, &baseline).unwrap();
        assert!(
            alerts
                .iter()
                .any(|alert| alert.metric == "derived_usd_per_tib"
                    && alert.severity == DriftAlertSeverity::Critical)
        );
        assert!(alerts.iter().any(|alert| alert.metric == "rate_429_ratio"
            && alert.severity == DriftAlertSeverity::Critical));
        let mut wrong = s.scope.clone();
        wrong.baseline_sha256_hex = "e".repeat(64);
        assert!(baseline.validate(&wrong).is_err());
    }
}
