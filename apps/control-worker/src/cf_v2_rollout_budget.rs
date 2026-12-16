//! Production V2 Cloudflare admission preflight for the Google-only rollout.

use carrack_backup_contract::ai_tuning::{
    TIER1_CRYPTO_STREAMING_PART_BYTES_MAX, TIER1_GLOBAL_CRYPTO_PART_BYTES_MAX,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use worker::d1::{D1Database, D1PreparedStatement};
use worker::wasm_bindgen::JsValue;
use worker::{Env, Request, Response, Result};

use crate::cf_v2_phase1_common::{
    CANARY_ID, Mutation, Presence, development, digest, enabled, invalid,
};
use crate::d1_compat::batch_changes;
use crate::dataset_policy_support::{
    json_response, sha256_hex, valid_audit_reason, value_opt_string, value_string, value_u64,
};
use crate::http::error_response;

pub(crate) const TARIFF_ID: &str = "cloudflare-standard-2026-12-05";
#[cfg(test)]
const R2_CLASS_A_NANO_USD: u64 = 4_500;
const ROLLOUT_CEILING_NANO_USD: u64 = 1_000_000_000;
const ADMISSION_STOP_NANO_USD: u64 = 800_000_000;
const CANARY_CEILING_NANO_USD: u64 = 50_000_000;
const MAX_STAGING_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const MIGRATION_BYTES: u64 = (34_u64 * (1 << 40)).div_ceil(10);
#[cfg(test)]
const MIN_CIPHERTEXT_CLASS_A_OPS: u64 =
    MIGRATION_BYTES.div_ceil(TIER1_GLOBAL_CRYPTO_PART_BYTES_MAX);
#[cfg(test)]
const MIN_CIPHERTEXT_COST_NANO_USD: u64 = MIN_CIPHERTEXT_CLASS_A_OPS * R2_CLASS_A_NANO_USD;

const ROLLOUT_STOP_CODE: &str = "v2_rollout_admission_closed";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExposureLimit {
    RolloutCeiling,
    AdmissionStop,
    CanaryCeiling,
    StagingCapacity,
}

impl ExposureLimit {
    const fn code(self) -> &'static str {
        match self {
            Self::RolloutCeiling => "rollout_ceiling_exceeded",
            Self::AdmissionStop => "admission_stop_reached",
            Self::CanaryCeiling => "canary_ceiling_reached",
            Self::StagingCapacity => "staging_capacity_exceeded",
        }
    }
}

fn exposure_limit(
    rollout_nano_usd: u64,
    canary_nano_usd: u64,
    staging_bytes: u64,
) -> Option<ExposureLimit> {
    if rollout_nano_usd > ROLLOUT_CEILING_NANO_USD {
        Some(ExposureLimit::RolloutCeiling)
    } else if rollout_nano_usd >= ADMISSION_STOP_NANO_USD {
        Some(ExposureLimit::AdmissionStop)
    } else if canary_nano_usd >= CANARY_CEILING_NANO_USD {
        Some(ExposureLimit::CanaryCeiling)
    } else if staging_bytes > MAX_STAGING_BYTES {
        Some(ExposureLimit::StagingCapacity)
    } else {
        None
    }
}

/// Conservative, checked list-price meters. All units are integral. Unknown
/// account headroom is not credited here. In particular, this projection is
/// not a reservation and cannot open production dispatch.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct RolloutMeters {
    pub(crate) r2_class_a_ops: u64,
    pub(crate) r2_class_b_ops: u64,
    pub(crate) r2_standard_daily_peak_byte_days: u64,
    pub(crate) worker_cpu_ms: u64,
    pub(crate) worker_requests: u64,
    pub(crate) do_requests: u64,
    pub(crate) do_duration_gb_ms: u64,
    pub(crate) d1_rows_read: u64,
    pub(crate) d1_rows_written: u64,
    pub(crate) d1_storage_byte_months: u64,
    pub(crate) do_rows_read: u64,
    pub(crate) do_rows_written: u64,
    pub(crate) do_storage_byte_months: u64,
    pub(crate) log_ingested_bytes: u64,
    pub(crate) log_retained_byte_days: u64,
    pub(crate) queue_ops: u64,
    pub(crate) r2_egress_bytes: u64,
}

impl RolloutMeters {
    pub(crate) fn price_nano_usd(self) -> Option<u64> {
        let v = u128::from;
        let price = v(self.r2_class_a_ops) * 4_500
            + v(self.r2_class_b_ops) * 360
            + v(self.r2_standard_daily_peak_byte_days).div_ceil(2_000)
            + v(self.worker_cpu_ms) * 20
            + v(self.worker_requests) * 300
            + v(self.do_requests) * 150
            + (v(self.do_duration_gb_ms) * 25).div_ceil(2)
            + v(self.d1_rows_read)
            + v(self.d1_rows_written) * 1_000
            + (v(self.d1_storage_byte_months) * 3).div_ceil(4)
            + v(self.do_rows_read)
            + v(self.do_rows_written) * 1_000
            + v(self.do_storage_byte_months).div_ceil(5)
            + v(self.log_ingested_bytes).div_ceil(4)
            + v(self.log_retained_byte_days).div_ceil(300)
            + v(self.queue_ops) * 400;
        // R2 Standard egress is not charged. Do not credit any included
        // allowance, cancelled reservation, falling V1 usage or negative meter.
        u64::try_from(price).ok()
    }
}

#[derive(Serialize)]
struct GoogleStreamingProjection {
    staging_multipart: bool,
    assumed_plaintext_bytes: u64,
    pack_target_bytes: u64,
    pack_count: u64,
    retry_slots: u64,
    ciphertext_part_bytes: u64,
    seal_cpu_micros_per_mib: u64,
    staging_verify_cpu_micros_per_mib: u64,
    meters: RolloutMeters,
    migration_nano_usd: u64,
    canary_reserve_nano_usd: u64,
    rollout_nano_usd: u64,
    projected_admission: &'static str,
}

const PACK_TARGET_BYTES: u64 = 960 * 1024 * 1024;
const STREAMING_PART_BYTES: u64 = TIER1_CRYPTO_STREAMING_PART_BYTES_MAX;
const GOOGLE_CHUNK_BYTES: u64 = 64 * 1024 * 1024;
const CANARY_RESERVE_NANO_USD: u64 = 35_000_000;
// Upper local sample was 2700 ms for ~1023 MiB, across both restricted-heap
// 256 MiB no-MD5 runs. This deliberately rounds that PROCESS CPU proxy up;
// it is not a production billed Worker observation.
const SEAL_CPU_MICROS_PER_MIB: u64 = 3_000;
const STAGING_HASH_CPU_MICROS_PER_MIB: u64 = 1_800;

fn canary_meter_bound() -> RolloutMeters {
    RolloutMeters {
        r2_class_a_ops: 100,
        r2_class_b_ops: 300,
        r2_standard_daily_peak_byte_days: MAX_STAGING_BYTES * 4,
        worker_cpu_ms: 200_000,
        worker_requests: 400,
        do_requests: 100,
        do_duration_gb_ms: 64_000,
        d1_rows_read: 200_000,
        d1_rows_written: 6_000,
        d1_storage_byte_months: 2 * 1024 * 1024,
        do_rows_read: 15_000,
        do_rows_written: 1_000,
        do_storage_byte_months: 1024 * 1024,
        log_ingested_bytes: 4 * 1024 * 1024,
        log_retained_byte_days: 4 * 1024 * 1024 * 7,
        queue_ops: 0,
        r2_egress_bytes: 20 * 1024 * 1024 * 1024,
    }
}

fn project_google_streaming(staging_multipart: bool) -> Option<GoogleStreamingProjection> {
    let pack_count = MIGRATION_BYTES.div_ceil(PACK_TARGET_BYTES);
    let retry_slots = pack_count.div_ceil(50); // explicit 2% full retry reserve
    let attempts = pack_count.checked_add(retry_slots)?;
    let full_attempts = attempts.checked_sub(1)?;
    let tail =
        MIGRATION_BYTES.checked_sub(pack_count.checked_sub(1)?.checked_mul(PACK_TARGET_BYTES)?)?;
    let full_encoded = carrack_backup_pack::carrenc1_encoded_bytes(PACK_TARGET_BYTES).ok()?;
    let tail_encoded = carrack_backup_pack::carrenc1_encoded_bytes(tail).ok()?;
    let encoded = full_attempts
        .checked_mul(full_encoded)?
        .checked_add(tail_encoded)?;
    let plain = MIGRATION_BYTES.checked_add(retry_slots.checked_mul(PACK_TARGET_BYTES)?)?;
    let staging_ops = |bytes: u64| {
        if staging_multipart {
            bytes.div_ceil(STREAMING_PART_BYTES).checked_add(2)
        } else {
            Some(1)
        }
    };
    let ciphertext_ops = |bytes: u64| {
        if bytes <= TIER1_GLOBAL_CRYPTO_PART_BYTES_MAX {
            Some(1)
        } else {
            bytes.div_ceil(STREAMING_PART_BYTES).checked_add(2)
        }
    };
    let pack_class_a = |plain, enc| staging_ops(plain)?.checked_add(ciphertext_ops(enc)?);
    let class_a = full_attempts
        .checked_mul(pack_class_a(PACK_TARGET_BYTES, full_encoded)?)?
        .checked_add(pack_class_a(tail, tail_encoded)?)?
        .checked_add(retry_slots.checked_mul(2)?)?
        .checked_add(100)?;
    let drive_ranges = full_attempts
        .checked_mul(full_encoded.div_ceil(GOOGLE_CHUNK_BYTES))?
        .checked_add(tail_encoded.div_ceil(GOOGLE_CHUNK_BYTES))?;
    // Stage/publication heads, pinned full seal source/read-back, lookup
    // envelope, exact pre/post delete heads and reconciliation margin.
    let class_b = attempts
        .checked_mul(if staging_multipart { 21 } else { 20 })?
        .checked_add(drive_ranges)?
        .checked_add(200)?;
    let staging_cpu = if staging_multipart {
        STAGING_HASH_CPU_MICROS_PER_MIB
    } else {
        0
    };
    let worker_cpu = plain
        .div_ceil(1_048_576)
        .checked_mul(
            SEAL_CPU_MICROS_PER_MIB
                .checked_add(staging_cpu)?
                .checked_add(50)?,
        )?
        .div_ceil(1_000)
        .checked_add(attempts.checked_mul(250)?)?
        .checked_add(2_000)?;
    let log_bytes = attempts.checked_mul(16_384)?.checked_add(20_000)?;
    let meters = RolloutMeters {
        r2_class_a_ops: class_a,
        r2_class_b_ops: class_b,
        // Conditional on bounded cleanup and a seven-day run, NOT the
        // currently blocked published-object retirement path.
        r2_standard_daily_peak_byte_days: MAX_STAGING_BYTES.checked_mul(7)?,
        worker_cpu_ms: worker_cpu,
        worker_requests: attempts.checked_mul(18)?.checked_add(100)?,
        do_requests: attempts.checked_mul(10)?.checked_add(40)?,
        do_duration_gb_ms: attempts
            .checked_mul(7)?
            .checked_mul(128)?
            .checked_add(10_000)?,
        d1_rows_read: attempts.checked_mul(120)?.checked_add(1_000)?,
        d1_rows_written: attempts.checked_mul(40)?.checked_add(100)?,
        d1_storage_byte_months: attempts.checked_mul(8_192)?,
        do_rows_read: attempts.checked_mul(35)?.checked_add(1_000)?,
        do_rows_written: attempts.checked_mul(8)?.checked_add(25)?,
        do_storage_byte_months: attempts.checked_mul(2_048)?,
        log_ingested_bytes: log_bytes,
        log_retained_byte_days: log_bytes.checked_mul(7)?,
        queue_ops: 0,
        r2_egress_bytes: encoded.checked_mul(2)?.checked_add(plain)?,
    };
    let migration_nano_usd = meters.price_nano_usd()?;
    let rollout_nano_usd = migration_nano_usd.checked_add(CANARY_RESERVE_NANO_USD)?;
    Some(GoogleStreamingProjection {
        staging_multipart,
        assumed_plaintext_bytes: MIGRATION_BYTES,
        pack_target_bytes: PACK_TARGET_BYTES,
        pack_count,
        retry_slots,
        ciphertext_part_bytes: STREAMING_PART_BYTES,
        seal_cpu_micros_per_mib: SEAL_CPU_MICROS_PER_MIB,
        staging_verify_cpu_micros_per_mib: staging_cpu,
        meters,
        migration_nano_usd,
        canary_reserve_nano_usd: CANARY_RESERVE_NANO_USD,
        rollout_nano_usd,
        projected_admission: exposure_limit(
            rollout_nano_usd,
            CANARY_RESERVE_NANO_USD,
            MAX_STAGING_BYTES,
        )
        .map_or("within_list_price_stop_line", ExposureLimit::code),
    })
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Charge {
    pub meters: RolloutMeters,
    pub shared: RolloutMeters,
    generation_estimate: bool,
}

impl Charge {
    pub(crate) fn operation(dedicated: RolloutMeters) -> Result<Self> {
        // Every Control mutation includes its own bounded coordination and
        // durable evidence. Never attribute these shared meters from V1 traffic.
        let shared = RolloutMeters {
            worker_cpu_ms: 25,
            worker_requests: 1,
            d1_rows_read: 150,
            d1_rows_written: 12,
            d1_storage_byte_months: 4_096,
            log_ingested_bytes: 2_048,
            log_retained_byte_days: 14_336,
            ..Default::default()
        };
        Ok(Self {
            meters: dedicated.checked_add(shared)?,
            shared,
            generation_estimate: false,
        })
    }

    pub(crate) fn coordination() -> Result<Self> {
        Self::operation(RolloutMeters::default())
    }

    pub(crate) fn generation(objects: &[u64], occupancy_ceiling: u64) -> Result<Self> {
        let mut total = RolloutMeters {
            // Seven days at the exact ceiling, plus bounded ceremony/control
            // telemetry and authority. Every recovery pack counts.
            r2_standard_daily_peak_byte_days: occupancy_ceiling
                .checked_mul(7)
                .ok_or_else(overflow)?,
            worker_cpu_ms: 40_000,
            worker_requests: 100,
            do_requests: 40,
            d1_rows_read: 50_000,
            d1_rows_written: 1_000,
            d1_storage_byte_months: 1_048_576,
            do_rows_written: 500,
            do_rows_read: 2_000,
            do_storage_byte_months: 131_072,
            log_ingested_bytes: 1_048_576,
            log_retained_byte_days: 7_340_032,
            ..Default::default()
        };
        for &bytes in objects {
            total = total.checked_add(object_meters(bytes)?)?;
        }
        // Reserve 2% of the entire operation projection; no free allowance
        // credit and no assumption that Google checksum lookup is available.
        let mut retry = total;
        retry.r2_standard_daily_peak_byte_days = 0;
        let retry = retry.scale_ceil(1, 50)?;
        let total = total.checked_add(retry)?;
        Ok(Self {
            meters: total,
            shared: RolloutMeters::default(),
            generation_estimate: true,
        })
    }

    pub(crate) fn cost(&self) -> Result<u64> {
        self.meters.price_nano_usd().ok_or_else(overflow)
    }
}

fn overflow() -> worker::Error {
    invalid("Phase 1 budget meter arithmetic overflow")
}

impl RolloutMeters {
    fn checked_add(self, other: Self) -> Result<Self> {
        let a = serde_json::to_value(self)?;
        let b = serde_json::to_value(other)?;
        let mut sum = serde_json::Map::new();
        for (key, value) in a.as_object().ok_or_else(overflow)? {
            let v = value.as_u64().ok_or_else(overflow)?;
            let w = b[key].as_u64().ok_or_else(overflow)?;
            sum.insert(key.clone(), json!(v.checked_add(w).ok_or_else(overflow)?));
        }
        serde_json::from_value(Value::Object(sum)).map_err(Into::into)
    }

    fn scale_ceil(self, numerator: u64, denominator: u64) -> Result<Self> {
        let mut value = serde_json::to_value(self)?;
        for v in value.as_object_mut().ok_or_else(overflow)?.values_mut() {
            *v = json!(
                v.as_u64()
                    .ok_or_else(overflow)?
                    .checked_mul(numerator)
                    .ok_or_else(overflow)?
                    .div_ceil(denominator)
            );
        }
        serde_json::from_value(value).map_err(Into::into)
    }
}

fn object_meters(plain: u64) -> Result<RolloutMeters> {
    let cipher = carrack_backup_pack::carrenc1_encoded_bytes(plain)
        .map_err(|_| invalid("Invalid planned CARRENC1 geometry"))?;
    if plain == 0 || cipher > 1 << 30 {
        return Err(invalid("Invalid Phase 1 object length"));
    }
    // Minimum permitted Hawk part size is conservative for the whole plan.
    let staging_parts = plain.div_ceil(32 << 20);
    let cipher_parts = cipher.div_ceil(STREAMING_PART_BYTES);
    let chunks = cipher.div_ceil(GOOGLE_CHUNK_BYTES);
    Ok(RolloutMeters {
        r2_class_a_ops: staging_parts + cipher_parts + 6,
        r2_class_b_ops: chunks + 24,
        worker_cpu_ms: plain.div_ceil(1 << 20) * 8 + 1_000,
        worker_requests: staging_parts + chunks + 40,
        do_requests: chunks + 12,
        // Long full readback fallback; include duration while the DO
        // retains its OAuth boundary, even when Workers perform the hash.
        do_duration_gb_ms: cipher.div_ceil(1 << 20) * 400 + 64_000,
        d1_rows_read: 6_000,
        d1_rows_written: 400,
        d1_storage_byte_months: 262_144,
        do_rows_read: chunks * 8 + 100,
        do_rows_written: chunks * 4 + 100,
        do_storage_byte_months: 32_768,
        log_ingested_bytes: 65_536,
        log_retained_byte_days: 458_752,
        r2_egress_bytes: plain * 2 + cipher * 3,
        ..Default::default()
    })
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Health {
    pub keyring_clean: u8,
    pub sink_healthy: u8,
}

pub(crate) async fn health(db: &D1Database) -> Result<Health> {
    db.prepare("SELECT * FROM v2_phase1_health")
        .first(None)
        .await?
        .ok_or_else(|| invalid("Phase 1 health view is missing"))
}

#[derive(Clone, Deserialize, Serialize)]
struct Daily {
    utc_day: String,
    estimate: u64,
    estimated_meters: String,
    shared_estimated_meters: String,
    observed_meters: String,
    actual_meters: String,
    sample_sha256_hex: Option<String>,
    baseline_sha256_hex: Option<String>,
}

impl Daily {
    fn actual_cost(&self) -> Result<u64> {
        let m: RolloutMeters = serde_json::from_str(&self.actual_meters)?;
        m.price_nano_usd().ok_or_else(overflow)
    }

    fn report(&self) -> Result<Value> {
        let actual = self.actual_cost()?;
        Ok(json!({
            "utc_day":self.utc_day,"estimated_cost_nano_usd":self.estimate,
            "effective_actual_cost_nano_usd":actual,
            "spent_nano_usd":self.estimate.max(actual),
            "estimated_meters":serde_json::from_str::<Value>(&self.estimated_meters)?,
            "shared_estimated_meters":serde_json::from_str::<Value>(&self.shared_estimated_meters)?,
            "observed_meters":serde_json::from_str::<Value>(&self.observed_meters)?,
            "effective_actual_meters":serde_json::from_str::<Value>(&self.actual_meters)?,
            "source_sample_sha256_hex":self.sample_sha256_hex,"baseline_sha256_hex":self.baseline_sha256_hex,
            "drift_over_25_percent": self.drift()?,
        }))
    }

    fn drift(&self) -> Result<bool> {
        if self.sample_sha256_hex.is_none() {
            return Ok(false);
        }
        let actual = self.actual_cost()?;
        Ok(u128::from(actual.abs_diff(self.estimate)) * 4 > u128::from(self.estimate))
    }
}

#[derive(Deserialize)]
struct SnapshotRow {
    ledger_count: u64,
    days_json: String,
    outstanding: u64,
    generation_outstanding: u64,
    occupied_bytes: u64,
    protected_total_bytes: u64,
    shadow_exposure: u64,
    shadow_ledger_count: u64,
    headroom_known: u8,
    old_stop_count: u64,
}

struct Snapshot {
    row: SnapshotRow,
    days: Vec<Daily>,
    spent: u64,
}

// Once a shadow campaign exists, a legacy discretionary operation must
// observe the same latest account-wide headroom (and cannot open after the
// campaign's stop). With no shadow campaign, preserve Phase 1 behavior.
const CAMPAIGN_HEADROOM_SQL: &str = "NOT EXISTS(SELECT 1 FROM v2_shadow_campaigns)
    OR EXISTS(SELECT 1 FROM v2_shadow_campaigns c JOIN v2_shadow_headroom_observations h USING(campaign_id)
      WHERE h.observation_id=(SELECT observation_id FROM v2_shadow_headroom_observations x
        WHERE x.campaign_id=c.campaign_id ORDER BY observed_at_ms DESC,observation_id DESC LIMIT 1)
        AND h.status='known'
        AND h.observed_at_ms<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
        AND h.expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))";

impl Snapshot {
    async fn load(db: &D1Database, generation: Option<u64>) -> Result<Self> {
        // One D1 snapshot for the complete price calculation and immutable
        // ledger watermark. We bind that count when inserting the new charge.
        let row = db.prepare(format!(
            "SELECT (SELECT COUNT(*) FROM v2_spend_ledger) AS ledger_count,
                COALESCE((SELECT json_group_array(json_object(
                    'utc_day',utc_day,'estimate',estimate,'estimated_meters',estimated_meters,
                    'shared_estimated_meters',shared_estimated_meters,'observed_meters',observed_meters,
                    'actual_meters',actual_meters,'sample_sha256_hex',sample_sha256_hex,'baseline_sha256_hex',baseline_sha256_hex
                )) FROM v2_spend_daily),'[]') AS days_json,
                (SELECT COALESCE(SUM(amount),0) FROM v2_spend_outstanding) AS outstanding,
                (SELECT COALESCE(SUM(amount),0) FROM v2_spend_outstanding
                    WHERE dataset_id='canary-v2-google-001' AND generation_seq=?1) AS generation_outstanding,
                (SELECT COALESCE(SUM(reserved_bytes),0) FROM v2_occupancy WHERE released_at_ms IS NULL) AS occupied_bytes,
                (SELECT protected_total_bytes FROM v2_shadow_shared_capacity) AS protected_total_bytes,
                COALESCE((SELECT SUM(cost_nano_usd) FROM v2_shadow_enrollment_exposure),0) AS shadow_exposure,
                (SELECT COUNT(*) FROM v2_shadow_spend_ledger) AS shadow_ledger_count,
                ({CAMPAIGN_HEADROOM_SQL}) AS headroom_known,
                (SELECT COUNT(*) FROM v2_rollout_budget_stop) AS old_stop_count"
        )).bind(&[optional_u64(generation)?])?.first::<SnapshotRow>(None).await?
            .ok_or_else(|| invalid("Phase 1 spending snapshot is missing"))?;
        let days: Vec<Daily> = serde_json::from_str(&row.days_json)?;
        let mut spent = 0u64;
        for day in &days {
            spent = spent
                .checked_add(day.estimate.max(day.actual_cost()?))
                .ok_or_else(overflow)?;
        }
        Ok(Self { row, days, spent })
    }

    fn projected(&self, charge: Option<&Charge>) -> Result<u64> {
        let cost = charge.map_or(Ok(0), Charge::cost)?;
        let consumed = charge
            .filter(|c| !c.generation_estimate)
            .map_or(0, |_| cost.min(self.row.generation_outstanding));
        self.spent
            .checked_add(self.row.outstanding)
            .and_then(|v| v.checked_add(cost - consumed))
            .ok_or_else(overflow)
    }

    fn over_limit(&self, charge: Option<&Charge>) -> Result<bool> {
        let projected = self.projected(charge)?;
        Ok(self.row.old_stop_count != 0
            || exposure_limit(
                projected
                    .checked_add(self.row.shadow_exposure)
                    .ok_or_else(overflow)?,
                projected,
                self.row.protected_total_bytes,
            )
            .is_some())
    }
}

fn optional_u64(v: Option<u64>) -> Result<JsValue> {
    v.map(value_u64)
        .transpose()
        .map(|v| v.unwrap_or(JsValue::NULL))
}

fn ledger_statement(
    db: &D1Database,
    generation: Option<u64>,
    operation: &str,
    charge: &Charge,
    now: u64,
    admission: Option<(u64, u64, u64)>,
) -> Result<D1PreparedStatement> {
    let entry_kind = if charge.generation_estimate {
        "generation_estimate"
    } else {
        "operation_estimate"
    };
    db.prepare(format!(
        "INSERT INTO v2_spend_ledger(entry_id,dataset_id,generation_seq,operation_id,utc_day,entry_kind,
            meters_json,shared_meters_json,tariff_id,cost_nano_usd,observed_at_ms,admission_ledger_count,projected_exposure_nano_usd)
         VALUES (?1,'canary-v2-google-001',?2,?3,date(?4/1000,'unixepoch'),?5,?6,?7,?8,?9,?4,
            CASE WHEN ?10 IS NOT NULL AND ((SELECT COUNT(*) FROM v2_shadow_spend_ledger)!=?12
              OR NOT ({CAMPAIGN_HEADROOM_SQL})) THEN -1 ELSE ?10 END,?11)"
    )).bind(&[value_string(&format!("spend_{}",sha256_hex(format!("{entry_kind}\0{operation}")))),
        optional_u64(generation)?,value_string(operation),value_u64(now)?,value_string(entry_kind),
        value_string(&serde_json::to_string(&charge.meters)?),
        value_string(&serde_json::to_string(&charge.shared)?),value_string(TARIFF_ID),value_u64(charge.cost()?)?,
        optional_u64(admission.map(|a|a.0))?,optional_u64(admission.map(|a|a.1))?,optional_u64(admission.map(|a|a.2))?])
}

/// Called by the route performing or issuing an operation. Put the returned
/// charge FIRST in the same atomic batch as the admission mutation; a stale
/// ledger watermark or health/hold change rolls back the entire batch.
pub(crate) async fn admit(
    db: &D1Database,
    env: &Env,
    dataset: &str,
    generation: Option<u64>,
    operation: &str,
    charge: &Charge,
    now: u64,
) -> Result<std::result::Result<Option<D1PreparedStatement>, Response>> {
    if !enabled(env, dataset) {
        if dataset != CANARY_ID && development(env) {
            return Ok(Ok(None));
        }
        return Ok(Err(error_response(
            ROLLOUT_STOP_CODE,
            "Only the configured isolated Phase 1 dataset may be admitted",
            409,
        )?));
    }
    let snapshot = Snapshot::load(db, generation).await?;
    check_conditions(db, &snapshot, now, Some(charge)).await?;
    if snapshot.over_limit(Some(charge))?
        || snapshot.row.headroom_known != 1
        || db
            .prepare("SELECT allowed FROM v2_phase1_admission_open")
            .first::<Presence>(None)
            .await?
            .is_none()
    {
        return Ok(Err(error_response(
            ROLLOUT_STOP_CODE,
            "Phase 1 admission held; inspect rollout-budget and current holds",
            409,
        )?));
    }
    Ok(Ok(Some(ledger_statement(
        db,
        generation,
        operation,
        charge,
        now,
        Some((
            snapshot.row.ledger_count,
            snapshot.projected(Some(charge))?,
            snapshot.row.shadow_ledger_count,
        )),
    )?)))
}

/// Cleanup, publication verification, scrub and reconciliation charges never
/// require admission. These rows still consume outstanding projection.
pub(crate) fn operation_statement(
    db: &D1Database,
    generation: u64,
    operation: &str,
    meters: &Charge,
    now: u64,
) -> Result<D1PreparedStatement> {
    ledger_statement(db, Some(generation), operation, meters, now, None)
}

fn valid_hold_kind(kind: &str) -> bool {
    matches!(
        kind,
        "budget"
            | "keyring_audit"
            | "sink_health"
            | "scrub_failure"
            | "v1_regression"
            | "retirement_fence"
    )
}

/// Prepare failure evidence and its hold in the caller's atomic transaction.
pub(crate) fn hold_statements(
    db: &D1Database,
    kind: &str,
    dataset: Option<&str>,
    reason: &str,
    actor: &str,
    now: u64,
    observation: Option<&str>,
) -> Result<Vec<D1PreparedStatement>> {
    if !valid_hold_kind(kind) || dataset.is_some_and(|id| id != CANARY_ID) {
        return Err(invalid("Invalid Phase 1 hold scope"));
    }
    let scope = if dataset.is_some() {
        "dataset"
    } else {
        "global"
    };
    let id = format!("hold_v2_{}", sha256_hex(format!("{kind}\0{scope}\0{now}")));
    let hold = db.prepare(
        "INSERT INTO v2_admission_holds(hold_id,kind,scope,dataset_id,reason,opened_at_ms,opened_by)
         SELECT ?1,?2,?3,?4,?5,?6,?7 WHERE NOT EXISTS (
            SELECT 1 FROM v2_admission_holds WHERE kind=?2 AND scope=?3 AND dataset_id IS ?4 AND cleared_at_ms IS NULL)
         AND NOT EXISTS(SELECT 1 FROM v2_admission_hold_observations WHERE observation_id=?8)"
    ).bind(&[value_string(&id),value_string(kind),value_string(scope),value_opt_string(dataset),
        value_string(reason),value_u64(now)?,value_string(actor),value_opt_string(observation)])?;
    let alert = db.prepare(
        "INSERT INTO control_alerts(alert_id,alert_kind,severity,resource_kind,resource_id,dedupe_key,state,detail_json,first_observed_at_ms,last_observed_at_ms)
         SELECT 'alert_'||hold_id,'cf_data_plane.'||kind,'critical','v2_phase1',COALESCE(dataset_id,'google_only'),
            hold_id,'open',json_object('hold_id',hold_id,'reason',reason,'scope',scope),opened_at_ms,opened_at_ms
         FROM v2_admission_holds WHERE hold_id=?1 ON CONFLICT(dedupe_key) DO NOTHING"
    ).bind(&[value_string(&id)])?;
    let mut writes = vec![hold, alert];
    if let Some(observation) = observation {
        writes.push(db.prepare("INSERT INTO v2_admission_hold_observations(observation_id,hold_id,observed_at_ms,actor,reason)
            SELECT ?1,hold_id,?2,?3,?4 FROM v2_admission_holds WHERE kind=?5 AND scope=?6 AND dataset_id IS ?7
            AND cleared_at_ms IS NULL AND NOT EXISTS(SELECT 1 FROM v2_admission_hold_observations WHERE observation_id=?1)")
            .bind(&[value_string(observation),value_u64(now)?,value_string(actor),value_string(reason),value_string(kind),
                value_string(scope),value_opt_string(dataset)])?);
    }
    Ok(writes)
}

pub(crate) async fn open_hold(
    db: &D1Database,
    kind: &str,
    dataset: Option<&str>,
    reason: &str,
    actor: &str,
    now: u64,
) -> Result<String> {
    let scope = if dataset.is_some() {
        "dataset"
    } else {
        "global"
    };
    batch_changes(
        db,
        hold_statements(db, kind, dataset, reason, actor, now, None)?,
    )
    .await?;
    db.prepare("SELECT hold_id FROM v2_admission_holds WHERE kind=?1 AND scope=?2 AND dataset_id IS ?3 AND cleared_at_ms IS NULL")
        .bind(&[value_string(kind),value_string(scope),value_opt_string(dataset)])?
        .first::<String>(Some("hold_id")).await?.ok_or_else(||invalid("Phase 1 hold was not recorded"))
}

async fn check_conditions(
    db: &D1Database,
    snapshot: &Snapshot,
    now: u64,
    charge: Option<&Charge>,
) -> Result<()> {
    let h = health(db).await?;
    if h.keyring_clean != 1 {
        open_hold(
            db,
            "keyring_audit",
            Some(CANARY_ID),
            "Missing, stale or mismatched complete keyring audit",
            "control-cron",
            now,
        )
        .await?;
    }
    if h.sink_healthy != 1 {
        open_hold(
            db,
            "sink_health",
            Some(CANARY_ID),
            "Missing, stale or unhealthy pinned Google sink",
            "control-cron",
            now,
        )
        .await?;
    }
    if snapshot.over_limit(charge)? {
        open_hold(
            db,
            "budget",
            Some(CANARY_ID),
            "Projected and spent budget reached the Phase 1 stop threshold",
            "control-cron",
            now,
        )
        .await?;
    }
    Ok(())
}

pub(crate) async fn reconcile_tick(db: &D1Database, env: &Env, now: u64) -> Result<()> {
    if enabled(env, CANARY_ID)
        && db
            .prepare("SELECT 1 AS allowed FROM datasets WHERE dataset_id='canary-v2-google-001'")
            .first::<Presence>(None)
            .await?
            .is_some()
    {
        check_conditions(db, &Snapshot::load(db, None).await?, now, None).await?;
    }
    Ok(())
}

pub(crate) async fn report(db: &D1Database, env: &Env) -> Result<Response> {
    let snapshot = Snapshot::load(db, None).await?;
    let health = health(db).await?;
    let holds = db.prepare("SELECT * FROM v2_admission_holds WHERE cleared_at_ms IS NULL ORDER BY opened_at_ms,hold_id")
        .all().await?.results::<Value>()?;
    let days = snapshot
        .days
        .iter()
        .map(Daily::report)
        .collect::<Result<Vec<_>>>()?;
    let mut estimated = RolloutMeters::default();
    let mut actual = RolloutMeters::default();
    for day in &snapshot.days {
        estimated = estimated.checked_add(serde_json::from_str(&day.estimated_meters)?)?;
        actual = actual.checked_add(serde_json::from_str(&day.actual_meters)?)?;
    }
    let admitted = enabled(env, CANARY_ID)
        && snapshot.row.headroom_known == 1
        && !snapshot.over_limit(None)?
        && holds.is_empty()
        && health.keyring_clean == 1
        && health.sink_healthy == 1;
    json_response(
        &json!({
            "admission":if admitted {"open"} else {"held"},
            "tariff_id":TARIFF_ID,
        "baseline_sha256_hex":snapshot.days.iter().find_map(|d|d.baseline_sha256_hex.as_deref()),
            "rollout_target_nano_usd":ROLLOUT_CEILING_NANO_USD,
            "admission_stop_nano_usd":ADMISSION_STOP_NANO_USD,
            "canary_ceiling_exclusive_nano_usd":CANARY_CEILING_NANO_USD,
            "max_staging_bytes":MAX_STAGING_BYTES,
            "occupied_bytes":snapshot.row.occupied_bytes,
            "shared_protected_bytes":snapshot.row.protected_total_bytes,
            "shadow_exposure_nano_usd":snapshot.row.shadow_exposure,
            "combined_exposure_nano_usd":snapshot.projected(None)?.checked_add(snapshot.row.shadow_exposure).ok_or_else(overflow)?,
            "campaign_headroom_known":snapshot.row.headroom_known == 1,
            "spent_nano_usd":snapshot.spent,
            "outstanding_estimate_nano_usd":snapshot.row.outstanding,
            "projected_and_spent_nano_usd":snapshot.projected(None)?,
            "canary_subtotal_nano_usd":snapshot.projected(None)?,
            "estimated_meters":estimated,"effective_actual_meters":actual,
            "days":days,"holds":holds,"health":health,
            "legacy_stop_present":snapshot.row.old_stop_count!=0,
            "conditional_full_migration_projections":{
                "staging_single_put":project_google_streaming(false),
                "staging_multipart":project_google_streaming(true),
            },
            "conditional_canary_meter_bound":canary_meter_bound(),
        }),
        200,
    )
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReconcileRequest {
    utc_day: String,
    observed_at_ms: u64,
    source_sample_sha256_hex: String,
    baseline_sha256_hex: String,
    actual_meters: BTreeMap<String, u64>,
    audit_reason: String,
}

#[expect(
    clippy::too_many_lines,
    reason = "checked daily actual sample and drift/hold reconciliation are explicit"
)]
pub(crate) async fn reconcile(
    request: &mut Request,
    db: &D1Database,
    env: &Env,
    now: u64,
) -> Result<Response> {
    let (mutation, input) =
        match Mutation::read::<ReconcileRequest>(request, "v2:budget:reconcile", 32_768).await? {
            Ok(v) => v,
            Err(r) => return Ok(r),
        };
    if let Some(r) = mutation.replay(db).await? {
        if r.status_code() != 200 {
            return Ok(r);
        }
        check_conditions(db, &Snapshot::load(db, None).await?, now, None).await?;
        return report(db, env).await;
    }
    let meter_value = serde_json::to_value(&input.actual_meters)?;
    let meters = serde_json::from_value::<RolloutMeters>(meter_value);
    if !valid_audit_reason(&input.audit_reason)
        || !digest(&input.source_sample_sha256_hex)
        || !digest(&input.baseline_sha256_hex)
        || input.observed_at_ms > now
        || input.observed_at_ms == 0
        || input.actual_meters.is_empty()
        || input.actual_meters.keys().any(|k| k.starts_with("d1_"))
        || input.actual_meters.values().any(|v| value_u64(*v).is_err())
        || meters.is_err()
    {
        return error_response(
            "invalid_v2_cost_sample",
            "An exact attributable meter sample and pinned baseline are required",
            400,
        );
    }
    let valid_day = db
        .prepare("SELECT 1 AS allowed WHERE date(?1)=?1 AND date(?2/1000,'unixepoch')>=?1")
        .bind(&[
            value_string(&input.utc_day),
            value_u64(input.observed_at_ms)?,
        ])?
        .first::<Presence>(None)
        .await?
        .is_some();
    let wrong_baseline = db.prepare("SELECT 1 AS allowed FROM v2_spend_ledger WHERE entry_kind='daily_actual' AND baseline_sha256_hex!=?1 LIMIT 1")
        .bind(&[value_string(&input.baseline_sha256_hex)])?.first::<Presence>(None).await?.is_some();
    if !valid_day || wrong_baseline {
        return error_response("v2_cost_sample_conflict", "Day or baseline mismatch", 409);
    }
    let actual_json = serde_json::to_string(&input.actual_meters)?;
    let entry_id = format!(
        "actual_{}",
        sha256_hex(format!(
            "{}\0{}",
            input.utc_day, input.source_sample_sha256_hex
        ))
    );
    let prior = db
        .prepare("SELECT meters_json FROM v2_spend_ledger WHERE entry_id=?1")
        .bind(&[value_string(&entry_id)])?
        .first::<String>(Some("meters_json"))
        .await?;
    if let Some(prior) = prior {
        if prior != actual_json {
            return error_response(
                "v2_cost_sample_conflict",
                "Sample digest already binds different meters",
                409,
            );
        }
        return report(db, env).await;
    }
    let cost = meters
        .ok()
        .and_then(RolloutMeters::price_nano_usd)
        .ok_or_else(overflow)?;
    let insert = db.prepare("INSERT INTO v2_spend_ledger(entry_id,dataset_id,operation_id,utc_day,entry_kind,meters_json,tariff_id,cost_nano_usd,observed_at_ms,sample_sha256_hex,baseline_sha256_hex)
        VALUES (?1,'canary-v2-google-001',?2,?3,'daily_actual',?4,?5,?6,?7,?2,?8)")
        .bind(&[value_string(&entry_id),value_string(&input.source_sample_sha256_hex),value_string(&input.utc_day),
            value_string(&actual_json),value_string(TARIFF_ID),value_u64(cost)?,value_u64(input.observed_at_ms)?,value_string(&input.baseline_sha256_hex)])?;
    let result = mutation
        .complete(
            db,
            vec![insert],
            "v2_budget_reconciled",
            CANARY_ID,
            &input.audit_reason,
            now,
            &json!({"sample_id":entry_id}),
        )
        .await?;
    if result.status_code() != 200 {
        return Ok(result);
    }
    let snapshot = Snapshot::load(db, None).await?;
    check_conditions(db, &snapshot, now, None).await?;
    if let Some(day) = snapshot.days.iter().find(|d| d.utc_day == input.utc_day)
        && day.drift()?
    {
        let id = format!("alert_v2_cost_drift_{}", sha256_hex(&input.utc_day));
        crate::d1_compat::run_changes(&db.prepare(
            "INSERT INTO control_alerts(alert_id,alert_kind,severity,resource_kind,resource_id,dedupe_key,state,detail_json,first_observed_at_ms,last_observed_at_ms)
             VALUES(?1,'cf_data_plane.cost_drift','warning','v2_phase1','canary-v2-google-001',?1,'open',?2,?3,?3)
             ON CONFLICT(dedupe_key) DO NOTHING"
        ).bind(&[value_string(&id),value_string(&serde_json::to_string(&day.report()?)?),value_u64(now)?])?).await?;
    }
    report(db, env).await
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct HoldOpen {
    kind: String,
    scope: String,
    dataset_id: Option<String>,
    reason: String,
    audit_reason: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct HoldClear {
    hold_id: String,
    audit_reason: String,
}

pub(crate) async fn operator_open(
    request: &mut Request,
    db: &D1Database,
    now: u64,
) -> Result<Response> {
    let (mutation, input) = match Mutation::read::<HoldOpen>(request, "v2:holds:open", 8192).await?
    {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    if !valid_hold_kind(&input.kind)
        || !valid_audit_reason(&input.reason)
        || !valid_audit_reason(&input.audit_reason)
        || !matches!(
            (input.scope.as_str(), input.dataset_id.as_deref()),
            ("global", None) | ("dataset", Some(CANARY_ID))
        )
    {
        return error_response("invalid_v2_hold", "Invalid Phase 1 hold kind or scope", 400);
    }
    let observation_id = format!("operator-hold:{}", mutation.identity());
    // Even after the idempotency cache expires, a retry is the same historic
    // observation. A closed hold cannot be reopened by replaying old bytes.
    batch_changes(
        db,
        hold_statements(
            db,
            &input.kind,
            input.dataset_id.as_deref(),
            &input.reason,
            "control-api-token",
            now,
            Some(&observation_id),
        )?,
    )
    .await?;
    let hold_id=db.prepare("SELECT h.hold_id FROM v2_admission_hold_observations o JOIN v2_admission_holds h USING(hold_id)
        WHERE o.observation_id=?1 AND h.kind=?2 AND h.scope=?3 AND h.dataset_id IS ?4 AND o.reason=?5")
        .bind(&[value_string(&observation_id),value_string(&input.kind),value_string(&input.scope),
            value_opt_string(input.dataset_id.as_deref()),value_string(&input.reason)])?
        .first::<String>(Some("hold_id")).await?.ok_or_else(||invalid("Hold execution identity conflicts"))?;
    let active=db.prepare("SELECT 1 AS allowed FROM v2_admission_holds WHERE hold_id=?1 AND cleared_at_ms IS NULL")
        .bind(&[value_string(&hold_id)])?.first::<Presence>(None).await?.is_some();
    if !active {
        return error_response(
            "v2_hold_execution_closed",
            "Past hold observation is closed; use a new execution Idempotency-Key",
            409,
        );
    }
    if let Some(r) = mutation.replay(db).await? {
        return Ok(r);
    }
    mutation
        .complete(
            db,
            vec![],
            "v2_hold_opened",
            &hold_id,
            &input.audit_reason,
            now,
            &json!({"hold_id":hold_id,"observation_id":observation_id,"state":"active"}),
        )
        .await
}

#[derive(Deserialize)]
struct ActiveHold {
    kind: String,
    opened_at_ms: u64,
}

const KEYRING_REPAIRED: &str = "EXISTS(SELECT 1 FROM v2_phase1_health WHERE keyring_clean=1)
    AND EXISTS(SELECT 1 FROM v2_keyring_audits a WHERE a.status='clean' AND a.recorded_at_ms>?4
        AND a.audit_id=(SELECT audit_id FROM v2_keyring_audits ORDER BY recorded_at_ms DESC,audit_id DESC LIMIT 1)
        AND NOT EXISTS(SELECT 1 FROM v2_admission_hold_observations o WHERE o.hold_id=?1 AND o.observed_at_ms>=a.recorded_at_ms))";

const SCRUB_REPAIRED: &str = "EXISTS (SELECT 1 FROM v2_replica_scrub_schedule)
    AND NOT EXISTS(SELECT 1 FROM v2_replica_scrub_schedule q
    JOIN archive_generations_v2 g USING(dataset_id,generation_seq) WHERE g.state='committed'
    AND NOT EXISTS(SELECT 1 FROM v2_scrub_current s WHERE s.dataset_id=q.dataset_id AND s.generation_seq=q.generation_seq AND s.ordinal=q.ordinal
        AND s.last_lookup_at_ms+1800000>?2 AND s.last_full_at_ms+86400000>?2
        AND s.lookup_recorded_at_ms>?4 AND s.full_recorded_at_ms>?4
        AND NOT EXISTS(SELECT 1 FROM v2_admission_hold_observations o WHERE o.hold_id=?1
            AND (o.observed_at_ms>=s.lookup_recorded_at_ms OR o.observed_at_ms>=s.full_recorded_at_ms))))";

pub(crate) async fn operator_clear(
    request: &mut Request,
    db: &D1Database,
    env: &Env,
    now: u64,
) -> Result<Response> {
    let (mutation, input) =
        match Mutation::read::<HoldClear>(request, "v2:holds:clear", 8192).await? {
            Ok(v) => v,
            Err(r) => return Ok(r),
        };
    if let Some(r) = mutation.replay(db).await? {
        return Ok(r);
    }
    if !valid_audit_reason(&input.audit_reason) {
        return error_response("invalid_v2_hold", "Audit reason required", 400);
    }
    let Some(hold)=db.prepare("SELECT kind,opened_at_ms FROM v2_admission_holds WHERE hold_id=?1 AND cleared_at_ms IS NULL")
        .bind(&[value_string(&input.hold_id)])?.first::<ActiveHold>(None).await? else {
        return error_response("v2_hold_conflict","Active hold not found",409);
    };
    // The live predicates below are checked a second time by the atomic
    // update. A budget reconciliation cannot race past its ledger watermark.
    let mut watermark = 0;
    let mut shadow_watermark = 0;
    let clear = match hold.kind.as_str() {
        "budget" => {
            let snapshot = Snapshot::load(db, None).await?;
            watermark = snapshot.row.ledger_count;
            shadow_watermark = snapshot.row.shadow_ledger_count;
            !snapshot.over_limit(None)?
        }
        "keyring_audit" => db
            .prepare(format!(
                "SELECT 1 AS allowed WHERE ?2>=?3 AND ({KEYRING_REPAIRED})"
            ))
            .bind(&[
                value_string(&input.hold_id),
                value_u64(now)?,
                value_u64(0)?,
                value_u64(hold.opened_at_ms)?,
            ])?
            .first::<Presence>(None)
            .await?
            .is_some(),
        "sink_health" => health(db).await?.sink_healthy == 1,
        "scrub_failure" => db
            .prepare(format!(
                "SELECT 1 AS allowed WHERE (?3=0) AND ({SCRUB_REPAIRED})"
            ))
            .bind(&[
                value_string(&input.hold_id),
                value_u64(now)?,
                value_u64(0)?,
                value_u64(hold.opened_at_ms)?,
            ])?
            .first::<Presence>(None)
            .await?
            .is_some(),
        "v1_regression" => crate::cf_v2_phase1_identity::v1_health(db, now)
            .await?
            .clear(),
        "retirement_fence" => crate::cf_v2_phase1_retirement::fence_clearable(env, db).await?,
        _ => false,
    };
    if !clear {
        return error_response(
            "v2_hold_still_required",
            "Live condition still requires this hold",
            409,
        );
    }
    let v1_health = crate::cf_v2_phase1_identity::V1_HEALTH_SQL.replace("?1", "?2");
    // No WHERE cleared_at filter: a concurrently cleared durable row must
    // abort via v2_admission_hold_clear_only, not return a zero-row success.
    let update=db.prepare(format!("UPDATE v2_admission_holds SET cleared_at_ms=CASE WHEN cleared_at_ms IS NULL AND
        CASE kind
          WHEN 'budget' THEN (SELECT COUNT(*) FROM v2_spend_ledger)=?5
              AND (SELECT COUNT(*) FROM v2_shadow_spend_ledger)=?6 AND NOT EXISTS(SELECT 1 FROM v2_rollout_budget_stop)
          WHEN 'keyring_audit' THEN ({KEYRING_REPAIRED})
          WHEN 'sink_health' THEN EXISTS(SELECT 1 FROM v2_phase1_health WHERE sink_healthy=1)
          WHEN 'scrub_failure' THEN ({SCRUB_REPAIRED})
          WHEN 'v1_regression' THEN EXISTS(SELECT 1 FROM ({v1_health}) WHERE reconcile_telemetry_age_ms<=900000
              AND v1_automation_failures_2h=0 AND oldest_queued_v1_task_age_ms<=1800000 AND v1_deadline_at_risk_count=0)
          WHEN 'retirement_fence' THEN NOT EXISTS(SELECT 1 FROM v2_temp_copy_retirements WHERE state='quarantined')
              AND NOT EXISTS(SELECT 1 FROM v2_temp_fence_transitions WHERE completed_at_ms IS NULL)
          ELSE 0 END
        THEN ?2 ELSE NULL END,cleared_by='control-api-token',clear_reason=?3 WHERE hold_id=?1"))
        .bind(&[value_string(&input.hold_id),value_u64(now)?,value_string(&input.audit_reason),
            value_u64(hold.opened_at_ms)?,value_u64(watermark)?,value_u64(shadow_watermark)?])?;
    let alert = db
        .prepare(
            "UPDATE control_alerts SET state='resolved',resolved_at_ms=?2,last_observed_at_ms=?2
        WHERE dedupe_key=?1 AND state!='resolved'",
        )
        .bind(&[value_string(&input.hold_id), value_u64(now)?])?;
    mutation
        .complete(
            db,
            vec![update, alert],
            "v2_hold_cleared",
            &input.hold_id,
            &input.audit_reason,
            now,
            &json!({"hold_id":input.hold_id,"state":"cleared"}),
        )
        .await
}
// Capacity and spend are checked independently, then committed together in
// the reservation/attempt owner's D1 batch. These helpers do not dispatch,
// authorize transfers, release physical copies or write a permanent stop.
#[allow(
    dead_code,
    reason = "P2-03/P2-05/P2-08 wire the frozen shadow authority interfaces"
)]
pub(crate) mod shadow {
    use super::{
        ADMISSION_STOP_NANO_USD, Charge, RolloutMeters, Snapshot, TARIFF_ID, object_meters,
        optional_u64, overflow,
    };
    use crate::cf_v2_meter_ingest::ObservationScope;
    use crate::cf_v2_phase1_common::{Presence, digest, invalid};
    use crate::dataset_policy_support::{sha256_hex, value_opt_string, value_string, value_u64};
    use carrack_backup_contract::dataset_policy::{
        MAX_D1_SAFE_INTEGER, SHADOW_CAPACITY_BYTES, SHADOW_MAX_GENERATION_OBJECTS,
        shadow_generation_ceiling, shadow_shared_capacity_fits,
    };
    use serde::{Deserialize, Deserializer, Serialize, de::MapAccess};
    use serde_json::json;
    use std::collections::BTreeMap;
    use worker::{
        Result,
        d1::{D1Database, D1PreparedStatement},
    };

    pub(crate) const MARKER_PLAINTEXT_BYTES: u64 = 2 << 20;
    /// Exactly the plaintext plus maximum CARRENC1 encoding of the marker.
    pub(crate) const MARKER_ALLOWANCE_BYTES: u64 = 4_194_416;
    pub(crate) const DAY_MS: u64 = 86_400_000;
    pub(crate) const CAMPAIGN_MS: u64 = 30 * DAY_MS;
    pub(crate) const METER_NAMES: [&str; 17] = [
        "r2_class_a_ops",
        "r2_class_b_ops",
        "r2_standard_daily_peak_byte_days",
        "worker_cpu_ms",
        "worker_requests",
        "do_requests",
        "do_duration_gb_ms",
        "d1_rows_read",
        "d1_rows_written",
        "d1_storage_byte_months",
        "do_rows_read",
        "do_rows_written",
        "do_storage_byte_months",
        "log_ingested_bytes",
        "log_retained_byte_days",
        "queue_ops",
        "r2_egress_bytes",
    ];

    fn add(a: u64, b: u64) -> Result<u64> {
        a.checked_add(b).ok_or_else(overflow)
    }

    // Maps are canonical in sorted key order. serde's default map decoder can
    // silently overwrite duplicate keys; do not accept such billing evidence.
    pub(crate) fn unique_map<'de, D, V>(
        deserializer: D,
    ) -> std::result::Result<BTreeMap<String, V>, D::Error>
    where
        D: Deserializer<'de>,
        V: Deserialize<'de>,
    {
        struct Visitor<V>(std::marker::PhantomData<V>);
        impl<'de, V: Deserialize<'de>> serde::de::Visitor<'de> for Visitor<V> {
            type Value = BTreeMap<String, V>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("unique meter names")
            }

            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut values = BTreeMap::new();
                while let Some((key, value)) = map.next_entry()? {
                    if values.insert(key, value).is_some() {
                        return Err(serde::de::Error::custom("duplicate observation key"));
                    }
                }
                Ok(values)
            }
        }
        deserializer.deserialize_map(Visitor(std::marker::PhantomData))
    }

    pub(crate) fn complete_meter_map(values: &BTreeMap<String, u64>) -> bool {
        values.len() == METER_NAMES.len() && valid_meter_map(values)
    }

    pub(crate) fn valid_meter_map(values: &BTreeMap<String, u64>) -> bool {
        values.iter().all(|(name, value)| {
            METER_NAMES.contains(&name.as_str()) && *value <= MAX_D1_SAFE_INTEGER
        })
    }

    /// Unknown is not zero. An observed zero is permitted only as an exact
    /// attributable counter; estimates for other meters remain in the cost.
    pub(crate) fn effective_actual(
        estimate: RolloutMeters,
        observed: &BTreeMap<String, u64>,
    ) -> Result<RolloutMeters> {
        if !valid_meter_map(observed) {
            return Err(invalid("Invalid attributable shadow meters"));
        }
        let mut meters = serde_json::to_value(estimate)?;
        for (name, value) in observed {
            meters[name] = json!(value);
        }
        Ok(serde_json::from_value(meters)?)
    }

    /// Full immutable D/R footprint, including the separate marker allowance.
    /// Sizes include recovery packs; a sink retry never contributes to this plan.
    #[derive(Clone, Debug, Eq, PartialEq)]
    pub(crate) struct GenerationPlan {
        objects: Vec<u64>,
        stored_bytes: u64,
        footprint_bytes: u64,
        max_ordinal_bytes: u64,
        ordinary_ceiling_bytes: u64,
    }

    impl GenerationPlan {
        pub(crate) fn from_plaintext(objects: &[u64]) -> Result<Self> {
            if !(2..=SHADOW_MAX_GENERATION_OBJECTS).contains(&(objects.len() as u64)) {
                return Err(invalid("Invalid shadow D/R object count"));
            }
            let mut stored_bytes = 0;
            let mut footprint_bytes = MARKER_ALLOWANCE_BYTES;
            let mut max_ordinal_bytes = 0;
            for &plain in objects {
                let cipher = encoded_bytes(plain)?;
                stored_bytes = add(stored_bytes, plain)?;
                footprint_bytes = add(footprint_bytes, add(plain, cipher)?)?;
                max_ordinal_bytes = max_ordinal_bytes.max(plain.max(cipher));
            }
            let ordinary_ceiling_bytes = shadow_generation_ceiling(stored_bytes, 0)
                .ok_or_else(|| invalid("Invalid shadow stored-byte bound"))?;
            if footprint_bytes > ordinary_ceiling_bytes {
                return Err(invalid(
                    "Shadow plan and worst-case successor do not fit the frozen envelope",
                ));
            }
            Ok(Self {
                objects: objects.to_vec(),
                stored_bytes,
                footprint_bytes,
                max_ordinal_bytes,
                ordinary_ceiling_bytes,
            })
        }

        pub(crate) const fn stored_bytes(&self) -> u64 {
            self.stored_bytes
        }

        pub(crate) const fn footprint_bytes(&self) -> u64 {
            self.footprint_bytes
        }

        pub(crate) const fn max_ordinal_bytes(&self) -> u64 {
            self.max_ordinal_bytes
        }

        pub(crate) const fn ceiling_bytes(&self) -> u64 {
            self.ordinary_ceiling_bytes
        }
    }

    fn encoded_bytes(plain: u64) -> Result<u64> {
        let cipher = carrack_backup_pack::carrenc1_encoded_bytes(plain)
            .map_err(|_| invalid("Invalid shadow CARRENC1 geometry"))?;
        if plain == 0 || cipher > 1 << 30 {
            return Err(invalid("Shadow object exceeds exact ciphertext bound"));
        }
        Ok(cipher)
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) enum CapacityLane {
        Ordinary,
        Successor,
    }

    /// Nothing enables reconstruction in Wave 1, even if a caller has free
    /// capacity. The environment switch and exact capability are both needed.
    #[derive(Clone, Copy, Debug, Default)]
    pub(crate) struct RepairGate {
        pub(crate) wave: u64,
        pub(crate) capability_enabled: bool,
        pub(crate) switch_enabled: bool,
    }

    impl RepairGate {
        fn require(self) -> Result<()> {
            if self.wave != 2 || !self.capability_enabled || !self.switch_enabled {
                return Err(invalid("Shadow repair capacity is disabled"));
            }
            Ok(())
        }
    }

    /// One read of the authoritative 0127 views. All active physical
    /// reservations (including uncertain/abandoned copies) and unconverted
    /// plan allocations have already been charged exactly once.
    #[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
    pub(crate) struct CapacitySnapshot {
        pub(crate) revision: u64,
        pub(crate) charged_bytes: u64,
        pub(crate) headroom_bytes: u64,
        pub(crate) successor_bytes: u64,
        pub(crate) slot_reservation_id: Option<String>,
        pub(crate) slot_revision: u64,
        pub(crate) slot_ceiling_bytes: u64,
        pub(crate) ordinary_ceiling_bytes: u64,
        pub(crate) ordinary_lineage_bytes: u64,
        pub(crate) successor_lineage_bytes: u64,
        unknown_legacy: u8,
        slot_drained: u8,
    }

    const CAPACITY_SNAPSHOT_SQL: &str = "
        SELECT c.revision,c.charged_bytes,c.headroom_bytes,c.successor_bytes,
          s.reservation_id AS slot_reservation_id,s.revision AS slot_revision,
          COALESCE(k.slot_ceiling_bytes,0) AS slot_ceiling_bytes,
          COALESCE((SELECT ordinary_ceiling_bytes FROM v2_shadow_lineage_capacity
            WHERE archive_id=?1 AND generation_seq=?2),0) AS ordinary_ceiling_bytes,
          COALESCE((SELECT bytes FROM v2_shadow_lineage_charges
            WHERE archive_id=?1 AND generation_seq=?2 AND kind='ordinary'),0) AS ordinary_lineage_bytes,
          COALESCE((SELECT bytes FROM v2_shadow_lineage_charges
            WHERE archive_id=?1 AND generation_seq=?2 AND kind='successor_repair'),0) AS successor_lineage_bytes,
          EXISTS(SELECT 1 FROM v2_shadow_unknown_legacy_occupancy) AS unknown_legacy,
          EXISTS(SELECT 1 FROM v2_shadow_generations g WHERE g.reservation_id=s.reservation_id
            AND (g.state='abandoned' OR (g.state='committed' AND EXISTS(
              SELECT 1 FROM v2_shadow_marker_evidence m WHERE m.reservation_id=g.reservation_id)))
            AND NOT EXISTS(SELECT 1 FROM v2_shadow_occupancy o
              WHERE o.reservation_id=g.reservation_id AND o.released_at_ms IS NULL)
            AND NOT EXISTS(SELECT 1 FROM v2_shadow_attempts a
              WHERE a.reservation_id=g.reservation_id AND a.state='live')) AS slot_drained
        FROM v2_shadow_shared_capacity c
        CROSS JOIN v2_shadow_successor_capacity s
        LEFT JOIN v2_shadow_successor_claims k USING(reservation_id)";

    impl CapacitySnapshot {
        pub(crate) async fn load(
            db: &D1Database,
            archive_id: &str,
            generation_seq: u64,
        ) -> Result<Self> {
            db.prepare(CAPACITY_SNAPSHOT_SQL)
                .bind(&[value_string(archive_id), value_u64(generation_seq)?])?
                .first(None)
                .await?
                .ok_or_else(|| invalid("Missing shared capacity snapshot"))
        }

        fn require_known(&self) -> Result<()> {
            if self.unknown_legacy != 0 {
                return Err(invalid("Legacy R2 occupancy is not fully accounted"));
            }
            Ok(())
        }

        /// The caller binds the returned revision to the atomic D1 write.
        /// Old snapshots cannot authorize another reservation or attempt.
        fn project_fits(
            &self,
            add_bytes: u64,
            new_headroom: u64,
            lane: CapacityLane,
            ordinary_ceiling: u64,
            slot_ceiling: u64,
        ) -> Result<Option<u64>> {
            let charged = add(self.charged_bytes, add_bytes)?;
            let (successor, ordinary_lineage, successor_lineage) = match lane {
                CapacityLane::Ordinary => (
                    self.successor_bytes,
                    add(self.ordinary_lineage_bytes, add_bytes)?,
                    self.successor_lineage_bytes,
                ),
                CapacityLane::Successor => (
                    add(self.successor_bytes, add_bytes)?,
                    self.ordinary_lineage_bytes,
                    add(self.successor_lineage_bytes, add_bytes)?,
                ),
            };
            let combined_ceiling = add(ordinary_ceiling, new_headroom)?.min(SHADOW_CAPACITY_BYTES);
            if !shadow_shared_capacity_fits(charged, new_headroom, successor)
                || successor > slot_ceiling
                || ordinary_lineage > ordinary_ceiling
                || add(ordinary_lineage, successor_lineage)? > combined_ceiling
            {
                return Ok(None);
            }
            Ok(Some(self.revision))
        }

        fn project(
            &self,
            add_bytes: u64,
            new_headroom: u64,
            lane: CapacityLane,
            ordinary_ceiling: u64,
            slot_ceiling: u64,
        ) -> Result<u64> {
            self.project_fits(
                add_bytes,
                new_headroom,
                lane,
                ordinary_ceiling,
                slot_ceiling,
            )?
            .ok_or_else(|| invalid("Shared, protected or same-sequence shadow capacity exceeded"))
        }

        /// Proposed original window contributes to H even before its first
        /// object is staged. Retained residues of all reservation IDs at this
        /// sequence remain in the frozen lineage envelope B.
        pub(crate) fn ordinary(&self, plan: &GenerationPlan) -> Result<u64> {
            self.require_known()?;
            self.project(
                plan.footprint_bytes,
                self.headroom_bytes.max(plan.ordinary_ceiling_bytes),
                CapacityLane::Ordinary,
                self.ordinary_ceiling_bytes.max(plan.ordinary_ceiling_bytes),
                self.slot_ceiling_bytes,
            )
        }

        /// Used for preflight of additional legacy canary bytes. The 0127
        /// legacy INSERT trigger enforces this same predicate at commit;
        /// it does not release or recalculate existing canary reservations.
        pub(crate) fn canary(&self, additional_bytes: u64) -> Result<u64> {
            if !shadow_shared_capacity_fits(
                add(self.charged_bytes, additional_bytes)?,
                self.headroom_bytes,
                self.successor_bytes,
            ) || self.successor_bytes > self.slot_ceiling_bytes
            {
                return Err(invalid("Canary charge exceeds shared protected capacity"));
            }
            Ok(self.revision)
        }

        /// Capacity-only preflight for the typed successor. D1 independently
        /// checks the eligible incident, head, source pin and capability in
        /// the generation insert and claims the slot in that same transaction.
        pub(crate) fn successor(
            &self,
            plan: &GenerationPlan,
            original_stored_bytes: u64,
            gate: RepairGate,
        ) -> Result<u64> {
            gate.require()?;
            self.require_known()?;
            let slot_ceiling = shadow_generation_ceiling(original_stored_bytes, 0)
                .ok_or_else(|| invalid("Invalid original successor envelope"))?;
            if self.slot_reservation_id.is_some()
                || self.successor_bytes != 0
                || self.successor_lineage_bytes != 0
                || slot_ceiling > self.headroom_bytes
                || plan.footprint_bytes > slot_ceiling
            {
                return Err(invalid("Protected successor slot is unavailable"));
            }
            self.project(
                plan.footprint_bytes,
                self.headroom_bytes,
                CapacityLane::Successor,
                self.ordinary_ceiling_bytes,
                slot_ceiling,
            )
        }

        fn require_lane(&self, lane: CapacityLane, reservation_id: &str) -> Result<()> {
            if lane == CapacityLane::Successor
                && self.slot_reservation_id.as_deref() != Some(reservation_id)
            {
                return Err(invalid("Attempt does not own the protected successor slot"));
            }
            Ok(())
        }

        /// Convert an exact initial allocation once. A second physical attempt
        /// for the same ordinal/bucket still adds its full charge unless it
        /// really converts previously unallocated bytes. D/R and marker
        /// allocations are separate, so one cannot consume the other's floor.
        pub(crate) fn initial_attempt(
            &self,
            reservation_id: &str,
            lane: CapacityLane,
            allowance: InitialAllowance,
            reserved_bytes: u64,
        ) -> Result<u64> {
            self.require_lane(lane, reservation_id)?;
            if allowance.capacity_revision != self.revision {
                return Err(invalid("Initial allocation snapshot is stale"));
            }
            self.project(
                allowance.additional_bytes(reserved_bytes)?,
                self.headroom_bytes,
                lane,
                self.ordinary_ceiling_bytes,
                self.slot_ceiling_bytes,
            )
        }

        /// Charge the full stage+seal footprint for one reconstruction ordinal.
        /// No superseded bytes are subtracted, even with a fenced old revision.
        /// In the successor lane the original claim ceiling is never enlarged.
        /// Returns `Ok(None)` only when checked shared, protected, or
        /// same-sequence capacity is exhausted (never on unknown headroom,
        /// disabled repair gate, or invalid geometry).
        pub(crate) fn try_replacement(
            &self,
            reservation_id: &str,
            lane: CapacityLane,
            stored_bytes: u64,
            frozen_max_ordinal_bytes: u64,
            plaintext_bytes: u64,
            gate: RepairGate,
        ) -> Result<Option<ReplacementCharge>> {
            gate.require()?;
            self.require_known()?;
            self.require_lane(lane, reservation_id)?;
            let cipher = encoded_bytes(plaintext_bytes)?;
            if plain_or_cipher_exceeds(plaintext_bytes, cipher, frozen_max_ordinal_bytes) {
                return Err(invalid("Replacement exceeds frozen ordinal bound"));
            }
            let expanded = shadow_generation_ceiling(stored_bytes, frozen_max_ordinal_bytes)
                .ok_or_else(|| invalid("Invalid replacement envelope"))?;
            let ceiling = match lane {
                CapacityLane::Ordinary => self.ordinary_ceiling_bytes.max(expanded),
                CapacityLane::Successor => self.ordinary_ceiling_bytes,
            };
            let planned_bytes = add(plaintext_bytes, cipher)?;
            let Some(expected_capacity_revision) = self.project_fits(
                planned_bytes,
                self.headroom_bytes,
                lane,
                ceiling,
                self.slot_ceiling_bytes,
            )?
            else {
                return Ok(None);
            };
            Ok(Some(ReplacementCharge {
                planned_bytes,
                expected_capacity_revision,
            }))
        }

        pub(crate) fn replacement(
            &self,
            reservation_id: &str,
            lane: CapacityLane,
            stored_bytes: u64,
            frozen_max_ordinal_bytes: u64,
            plaintext_bytes: u64,
            gate: RepairGate,
        ) -> Result<ReplacementCharge> {
            self.try_replacement(
                reservation_id,
                lane,
                stored_bytes,
                frozen_max_ordinal_bytes,
                plaintext_bytes,
                gate,
            )?
            .ok_or_else(|| invalid("Shared, protected or same-sequence shadow capacity exceeded"))
        }

        /// A terminal reservation is not itself absence evidence. The last
        /// live attempt must be reconciled and every charged physical copy
        /// must have a durable absence receipt before the CAS clears ownership.
        pub(crate) fn release_slot_statement(
            &self,
            db: &D1Database,
            reservation_id: &str,
        ) -> Result<D1PreparedStatement> {
            if !self.slot_releasable(reservation_id) {
                return Err(invalid(
                    "Successor slot is not terminal and exactly drained",
                ));
            }
            db.prepare(
                "UPDATE v2_shadow_successor_capacity
                SET reservation_id=CASE WHEN reservation_id=?1 AND revision=?2
                    AND (SELECT revision FROM v2_shadow_capacity_revision WHERE singleton=1)=?3
                    THEN NULL ELSE reservation_id END, revision=revision+1 WHERE singleton=1",
            )
            .bind(&[
                value_string(reservation_id),
                value_u64(self.slot_revision)?,
                value_u64(self.revision)?,
            ])
        }

        fn slot_releasable(&self, reservation_id: &str) -> bool {
            self.slot_reservation_id.as_deref() == Some(reservation_id)
                && self.slot_drained == 1
                && self.successor_bytes == 0
        }
    }

    fn plain_or_cipher_exceeds(plain: u64, cipher: u64, ordinal_bound: u64) -> bool {
        plain.max(cipher) > ordinal_bound || ordinal_bound > 1 << 30
    }

    #[derive(Clone, Copy, Debug, Deserialize)]
    pub(crate) struct InitialAllowance {
        capacity_revision: u64,
        unallocated_bytes: u64,
        allocated_ordinal_bucket_bytes: u64,
    }

    impl InitialAllowance {
        pub(crate) async fn load(
            db: &D1Database,
            reservation_id: &str,
            ordinal: &str,
            bucket: &str,
        ) -> Result<Self> {
            db.prepare("SELECT (SELECT revision FROM v2_shadow_capacity_revision WHERE singleton=1) AS capacity_revision,
              CASE WHEN ?2='marker' THEN u.marker_bytes ELSE u.non_marker_bytes END AS unallocated_bytes,
              COALESCE((SELECT MAX(o.reserved_bytes) FROM v2_shadow_occupancy o JOIN v2_shadow_attempts a USING(attempt_id)
                WHERE o.reservation_id=?1 AND o.ordinal=?2 AND o.bucket=?3 AND o.attempt_set_revision=1
                AND (o.released_at_ms IS NULL OR (o.ordinal!='marker' AND a.state='verified'))),0)
                AS allocated_ordinal_bucket_bytes
              FROM v2_shadow_initial_unallocated u WHERE reservation_id=?1")
                .bind(&[value_string(reservation_id), value_string(ordinal), value_string(bucket)])?
                .first(None)
                .await?
                .ok_or_else(|| invalid("Missing exact initial allocation"))
        }

        fn additional_bytes(self, bytes: u64) -> Result<u64> {
            if bytes == 0 || bytes > 1 << 30 {
                return Err(invalid("Invalid physical attempt reservation"));
            }
            let converted = self
                .unallocated_bytes
                .min(bytes.saturating_sub(self.allocated_ordinal_bucket_bytes));
            Ok(bytes - converted)
        }
    }

    #[derive(Clone, Copy, Debug)]
    pub(crate) struct ReplacementCharge {
        planned_bytes: u64,
        expected_capacity_revision: u64,
    }

    impl ReplacementCharge {
        /// Bind to the exact *current* replacement-pending attempt set;
        /// the 0129 guard checks source pin, wave and immutable object plan.
        pub(crate) fn statement(
            self,
            db: &D1Database,
            reservation_id: &str,
            ordinal: &str,
            revision: u64,
            now_ms: u64,
        ) -> Result<D1PreparedStatement> {
            if revision <= 1 {
                return Err(invalid("Replacement requires a new exact revision"));
            }
            db.prepare("INSERT INTO v2_shadow_replacement_capacity(
                reservation_id,ordinal,revision,planned_bytes,expected_capacity_revision,allocated_at_ms
              ) VALUES(?1,?2,?3,?4,?5,?6)")
                .bind(&[value_string(reservation_id),value_string(ordinal),value_u64(revision)?,
                    value_u64(self.planned_bytes)?,value_u64(self.expected_capacity_revision)?,value_u64(now_ms)?])
        }
    }

    const SINK_ONLY_SQL: &str = "SELECT 1 AS allowed
          FROM v2_shadow_live_attempt_slots l JOIN v2_shadow_attempt_sets s USING(reservation_id,ordinal,revision)
          JOIN v2_shadow_r2_evidence e ON e.attempt_id=s.retained_cipher_attempt_id
          JOIN v2_shadow_attempts a ON a.attempt_id=e.attempt_id
          JOIN v2_shadow_occupancy o ON o.attempt_id=e.attempt_id
          JOIN v2_shadow_attempt_winners w ON w.attempt_id=e.attempt_id
          WHERE l.reservation_id=?1 AND l.ordinal=?2 AND l.revision=?3 AND s.kind='sink_only'
            AND a.state='verified' AND o.released_at_ms IS NULL AND w.kind='seal'
            AND w.reservation_id=l.reservation_id AND w.ordinal=l.ordinal
            AND e.attempt_id=?4";

    /// Sink-only replacement uses the existing still-verified ciphertext
    /// winner. It never stages/seals, never releases the referenced charge,
    /// and returns a zero R2-byte reservation, not a refund.
    pub(crate) async fn sink_only_bytes(
        db: &D1Database,
        reservation_id: &str,
        ordinal: &str,
        revision: u64,
        retained_cipher_attempt_id: &str,
        gate: RepairGate,
    ) -> Result<u64> {
        gate.require()?;
        let eligible = db
            .prepare(SINK_ONLY_SQL)
            .bind(&[
                value_string(reservation_id),
                value_string(ordinal),
                value_u64(revision)?,
                value_string(retained_cipher_attempt_id),
            ])?
            .first::<Presence>(None)
            .await?
            .is_some();
        if !eligible {
            return Err(invalid(
                "Sink-only revision must retain its exact verified ciphertext",
            ));
        }
        Ok(0)
    }

    /// Upfront campaign price components. Baseline capture/seal cost uses
    /// the approved maximum pair count, not a later smaller observed count.
    /// Chain depth and drill target plans are frozen before admission.
    #[derive(Clone, Debug)]
    pub(crate) struct Projection {
        pub(crate) transfer_and_cleanup: RolloutMeters,
        pub(crate) baseline_capture_and_seal: RolloutMeters,
        pub(crate) anchor_exports: RolloutMeters,
        pub(crate) drills: RolloutMeters,
        pub(crate) retry_reserve: RolloutMeters,
        pub(crate) total: RolloutMeters,
    }

    impl Projection {
        pub(crate) fn generation(
            plan: &GenerationPlan,
            baseline_pair_bound: u64,
            maximum_batch_members: u64,
            chain_windows: u64,
            other_drill_target: Option<&GenerationPlan>,
            daily_peak_ceiling: u64,
        ) -> Result<Self> {
            if baseline_pair_bound > crate::cf_v2_phase1_common::shadow::MAX_BASELINE_PAIRS
                || chain_windows == 0
                || daily_peak_ceiling < plan.ordinary_ceiling_bytes
                || daily_peak_ceiling > SHADOW_CAPACITY_BYTES
            {
                return Err(invalid("Invalid frozen campaign projection bounds"));
            }
            // Fixed Control/ceremony allowance, plus exact D/R and marker
            // stage, seal, final copy, full readback, scrub and removal costs.
            let mut transfer = RolloutMeters {
                r2_standard_daily_peak_byte_days: daily_peak_ceiling
                    .checked_mul(7)
                    .ok_or_else(overflow)?,
                worker_cpu_ms: 40_000,
                worker_requests: 100,
                do_requests: 40,
                d1_rows_read: 50_000,
                d1_rows_written: 1_000,
                d1_storage_byte_months: 1_048_576,
                do_rows_read: 2_000,
                do_rows_written: 500,
                do_storage_byte_months: 131_072,
                log_ingested_bytes: 1_048_576,
                log_retained_byte_days: 7_340_032,
                ..Default::default()
            };
            for plain in plan.objects.iter().copied().chain([MARKER_PLAINTEXT_BYTES]) {
                transfer = transfer.checked_add(object_meters(plain)?)?;
            }

            // Atomic capture, bounded 256-pair pages, page digests and root.
            // Each capture/scan pair and each page carries its control costs.
            let baseline = baseline_meters(baseline_pair_bound, maximum_batch_members)?;
            let anchor = anchor_meters(chain_windows)?;
            let drills = drill_meters(plan, other_drill_target, chain_windows)?;
            let subtotal = transfer
                .checked_add(baseline)?
                .checked_add(anchor)?
                .checked_add(drills)?;
            let mut retry_source = subtotal;
            retry_source.r2_standard_daily_peak_byte_days = 0; // already charged for seven days at the full ceiling
            let retry = retry_source.scale_ceil(1, 50)?;
            let total = subtotal.checked_add(retry)?;
            // D1 must preserve every meter and price exactly, including zero
            // priced egress. No float money, allowance or retry credit.
            let map: BTreeMap<String, u64> = serde_json::from_value(serde_json::to_value(total)?)?;
            if !complete_meter_map(&map) {
                return Err(overflow());
            }
            if total
                .price_nano_usd()
                .is_none_or(|cost| cost > MAX_D1_SAFE_INTEGER)
            {
                return Err(overflow());
            }
            Ok(Self {
                transfer_and_cleanup: transfer,
                baseline_capture_and_seal: baseline,
                anchor_exports: anchor,
                drills,
                retry_reserve: retry,
                total,
            })
        }

        pub(crate) fn charge(&self) -> Charge {
            Charge {
                meters: self.total,
                shared: RolloutMeters::default(),
                generation_estimate: true,
            }
        }
    }

    fn baseline_meters(pairs: u64, maximum_batch_members: u64) -> Result<RolloutMeters> {
        if !(1..=256).contains(&maximum_batch_members) {
            return Err(invalid("Invalid segment stream batch bound"));
        }
        // Both the page SELECT and the member guard evaluate three batch
        // aggregates and eight point reads. Allow 16 more reads per key for
        // receipt cursors, frontier, duplicate and ordinal probes and sealing.
        // Each capture and seal step also pays the coordination charge.
        let reads_per_pair = 2 * (3 * maximum_batch_members + 8) + 16;
        let pages = pairs.div_ceil(256);
        let pair_bound = RolloutMeters {
            worker_cpu_ms: 4,
            d1_rows_read: reads_per_pair,
            d1_rows_written: 2,
            d1_storage_byte_months: 2_048,
            ..Default::default()
        }
        .scale_ceil(add(pairs, 1)?, 1)?;
        let page_bound = Charge::coordination()?
            .meters
            .scale_ceil(add(add(pages, pages)?, 2)?, 1)?;
        pair_bound.checked_add(page_bound)
    }

    fn anchor_meters(chain_windows: u64) -> Result<RolloutMeters> {
        // Two independent exports/receipts, with bounded metadata traversal.
        let per_window = RolloutMeters {
            worker_cpu_ms: 200,
            worker_requests: 4,
            d1_rows_read: 200,
            d1_rows_written: 4,
            d1_storage_byte_months: 8_192,
            log_ingested_bytes: 4_096,
            log_retained_byte_days: 28_672,
            ..Default::default()
        };
        Charge::coordination()?
            .meters
            .scale_ceil(2, 1)?
            .checked_add(
                per_window.scale_ceil(chain_windows.checked_mul(2).ok_or_else(overflow)?, 1)?,
            )
    }

    fn drill_meters(
        plan: &GenerationPlan,
        other: Option<&GenerationPlan>,
        chain_windows: u64,
    ) -> Result<RolloutMeters> {
        // Both independently qualified modes read the complete anchored
        // metadata chain, and the full payload of the exact target windows.
        let reads = chain_windows.checked_mul(2).ok_or_else(overflow)?;
        let mut meters = object_meters(MARKER_PLAINTEXT_BYTES)?.scale_ceil(reads, 1)?;
        for plain in plan
            .objects
            .iter()
            .chain(other.into_iter().flat_map(|p| &p.objects))
        {
            meters = meters.checked_add(object_meters(*plain)?.scale_ceil(2, 1)?)?;
        }
        meters.checked_add(Charge::coordination()?.meters.scale_ceil(2, 1)?)
    }

    #[derive(Clone, Debug, Deserialize)]
    pub(crate) struct CampaignBudget {
        pub(crate) campaign_id: String,
        pub(crate) enrollment_id: String,
        pub(crate) baseline_sha256_hex: String,
        pub(crate) start_at_ms: u64,
        pub(crate) end_at_ms: u64,
        pub(crate) subcap_nano_usd: u64,
        pub(crate) enrollment_exposure: u64,
        pub(crate) combined_exposure: u64,
        pub(crate) reservation_outstanding: u64,
        reservation_id: Option<String>,
        pub(crate) legacy_ledger_count: u64,
        pub(crate) shadow_ledger_count: u64,
        discretionary_healthy: u8,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) struct BudgetProjection {
        pub(crate) projected_exposure: u64,
        pub(crate) projected_enrollment: u64,
    }

    impl CampaignBudget {
        pub(crate) async fn load(
            db: &D1Database,
            enrollment_id: &str,
            reservation_id: Option<&str>,
        ) -> Result<Self> {
            let legacy = Snapshot::load(db, None).await?;
            let mut budget = db.prepare("SELECT c.campaign_id,e.enrollment_id,c.baseline_sha256_hex,c.start_at_ms,c.end_at_ms,
                 e.subcap_nano_usd,x.cost_nano_usd AS enrollment_exposure,
                 (SELECT cost_nano_usd FROM v2_shadow_legacy_exposure)
                   +COALESCE((SELECT SUM(cost_nano_usd) FROM v2_shadow_enrollment_exposure),0) AS combined_exposure,
                 COALESCE((SELECT amount FROM v2_shadow_spend_outstanding o WHERE o.enrollment_id=e.enrollment_id AND o.reservation_id=?2),0)
                   AS reservation_outstanding,
                 ?2 AS reservation_id,
                 (SELECT COUNT(*) FROM v2_spend_ledger) AS legacy_ledger_count,
                 (SELECT COUNT(*) FROM v2_shadow_spend_ledger) AS shadow_ledger_count,
                 EXISTS(SELECT 1 FROM v2_shadow_discretionary_health h WHERE h.enrollment_id=e.enrollment_id) AS discretionary_healthy
              FROM v2_shadow_campaign_enrollments e JOIN v2_shadow_campaigns c USING(campaign_id)
              JOIN v2_shadow_enrollment_exposure x USING(enrollment_id)
              WHERE e.enrollment_id=?1")
                .bind(&[value_string(enrollment_id), value_opt_string(reservation_id)])?
                .first::<Self>(None).await?.ok_or_else(|| invalid("Missing exact shadow campaign enrollment"))?;
            // Both reads bind the same immutable ledger counts. Preserve
            // Phase 1's more conservative effective-actual price calculation
            // (including shared estimates missing from observed meters).
            if budget.legacy_ledger_count != legacy.row.ledger_count
                || budget.shadow_ledger_count != legacy.row.shadow_ledger_count
            {
                return Err(invalid("Campaign ledger advanced; re-read budget"));
            }
            budget.combined_exposure = budget
                .combined_exposure
                .max(add(legacy.projected(None)?, legacy.row.shadow_exposure)?);
            Ok(budget)
        }

        pub(crate) fn project(&self, charge: &Charge, now_ms: u64) -> Result<BudgetProjection> {
            if self.discretionary_healthy != 1
                || self.start_at_ms == 0
                || !valid_campaign_window(self.start_at_ms, self.end_at_ms)
                || !(self.start_at_ms..=self.end_at_ms).contains(&now_ms)
                || self.subcap_nano_usd == 0
                || self.subcap_nano_usd > ADMISSION_STOP_NANO_USD
                || !digest(&self.baseline_sha256_hex)
            {
                return Err(invalid(
                    "Shadow discretionary campaign health or headroom is held",
                ));
            }
            let cost = charge.cost()?;
            let consumed = if charge.generation_estimate {
                0
            } else {
                cost.min(self.reservation_outstanding)
            };
            let extra = cost - consumed;
            let projected_exposure = add(self.combined_exposure, extra)?;
            let projected_enrollment = add(self.enrollment_exposure, extra)?;
            if projected_exposure >= ADMISSION_STOP_NANO_USD
                || projected_enrollment > self.subcap_nano_usd
            {
                return Err(invalid("Shadow campaign or enrollment budget stop reached"));
            }
            Ok(BudgetProjection {
                projected_exposure,
                projected_enrollment,
            })
        }

        /// Admit the full upfront plan; an old canary estimate is not a
        /// complete shadow baseline/marker/anchor/drill projection.
        pub(crate) fn generation_statement(
            &self,
            db: &D1Database,
            reservation_id: &str,
            operation_id: &str,
            projection: &Projection,
            now_ms: u64,
        ) -> Result<D1PreparedStatement> {
            let charge = projection.charge();
            let projected = self.project(&charge, now_ms)?;
            self.spend_statement(
                db,
                Some(reservation_id),
                operation_id,
                &charge,
                now_ms,
                Some(projected),
            )
        }

        /// Put this ledger charge first in the same batch as the generation
        /// reservation or other discretionary mutation. The SQL guard
        /// rechecks both counts, budget, baseline and live health; occupancy
        /// and the exact slot claim are guarded by the generation/attempt CAS.
        pub(crate) fn discretionary_statement(
            &self,
            db: &D1Database,
            reservation_id: Option<&str>,
            operation_id: &str,
            charge: &Charge,
            now_ms: u64,
        ) -> Result<D1PreparedStatement> {
            let projected = self.project(charge, now_ms)?;
            if charge.generation_estimate {
                return Err(invalid(
                    "Shadow generation requires the complete projection",
                ));
            }
            self.spend_statement(
                db,
                reservation_id,
                operation_id,
                charge,
                now_ms,
                Some(projected),
            )
        }

        /// Cleanup, receipts, scrub and reconciliation must be accounted
        /// for even when the campaign is over budget or headroom is unknown.
        pub(crate) fn mandatory_statement(
            &self,
            db: &D1Database,
            reservation_id: Option<&str>,
            operation_id: &str,
            charge: &Charge,
            now_ms: u64,
        ) -> Result<D1PreparedStatement> {
            if charge.generation_estimate {
                return Err(invalid(
                    "Generation admission cannot use the mandatory lane",
                ));
            }
            self.spend_statement(db, reservation_id, operation_id, charge, now_ms, None)
        }

        fn spend_statement(
            &self,
            db: &D1Database,
            reservation_id: Option<&str>,
            operation_id: &str,
            charge: &Charge,
            now_ms: u64,
            projection: Option<BudgetProjection>,
        ) -> Result<D1PreparedStatement> {
            if self.reservation_id.as_deref() != reservation_id {
                return Err(invalid(
                    "Shadow spending snapshot has a different reservation scope",
                ));
            }
            let kind = if charge.generation_estimate {
                "generation_estimate"
            } else {
                "operation_estimate"
            };
            let entry_id = format!(
                "shadow-spend:{}",
                sha256_hex(format!("{}\0{kind}\0{operation_id}", self.enrollment_id))
            );
            let metered: BTreeMap<String, u64> =
                serde_json::from_value(serde_json::to_value(charge.meters)?)?;
            if !complete_meter_map(&metered) {
                return Err(overflow());
            }
            db.prepare("INSERT INTO v2_shadow_spend_ledger(
                entry_id,enrollment_id,reservation_id,operation_id,utc_day,entry_kind,meters_json,tariff_id,
                cost_nano_usd,baseline_sha256_hex,observed_at_ms,legacy_ledger_count,shadow_ledger_count,
                projected_exposure_nano_usd,projected_enrollment_nano_usd
              ) VALUES(?1,?2,?3,?4,date(?5/1000,'unixepoch'),?6,?7,?8,?9,?10,?5,?11,?12,?13,?14)")
                .bind(&[
                    value_string(&entry_id),value_string(&self.enrollment_id),value_opt_string(reservation_id),value_string(operation_id),
                    value_u64(now_ms)?,value_string(kind),value_string(&serde_json::to_string(&charge.meters)?),
                    value_string(TARIFF_ID),value_u64(charge.cost()?)?,value_string(&self.baseline_sha256_hex),
                    optional_u64(projection.map(|_|self.legacy_ledger_count))?,
                    optional_u64(projection.map(|_|self.shadow_ledger_count))?,
                    optional_u64(projection.map(|p|p.projected_exposure))?,optional_u64(projection.map(|p|p.projected_enrollment))?,
                ])
        }
    }

    /// Validate the explicit subcaps at campaign creation/approval preview.
    /// The D1 insert guards also prevent a new campaign from resetting spend.
    pub(crate) fn validate_campaign(start_ms: u64, end_ms: u64, subcaps: &[u64]) -> Result<()> {
        let sum = subcaps.iter().try_fold(0u64, |sum, &cap| {
            if cap == 0 {
                Err(invalid("Empty enrollment subcap"))
            } else {
                add(sum, cap)
            }
        })?;
        if !valid_campaign_window(start_ms, end_ms)
            || subcaps.is_empty()
            || sum > ADMISSION_STOP_NANO_USD
        {
            return Err(invalid("Invalid 30-day campaign or explicit subcaps"));
        }
        Ok(())
    }

    fn valid_campaign_window(start_ms: u64, end_ms: u64) -> bool {
        start_ms > 0
            && end_ms
                .checked_sub(start_ms)
                .is_some_and(|duration| (1..=CAMPAIGN_MS).contains(&duration))
    }

    /// A read-only account-wide allowance observation. List prices are used
    /// regardless of remaining allowance. Incomplete account coverage, a
    /// missing counter or expiry must be recorded as unknown, not credited
    /// as free. Only the digest/status/time are persisted in D1.
    #[derive(Clone, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct AccountHeadroom {
        pub(crate) campaign_id: String,
        pub(crate) account_scope_sha256_hex: String,
        pub(crate) observed_at_ms: u64,
        pub(crate) expires_at_ms: u64,
        pub(crate) account_wide: bool,
        #[serde(deserialize_with = "unique_map")]
        pub(crate) remaining: BTreeMap<String, u64>,
    }

    impl AccountHeadroom {
        pub(crate) fn known(&self, now_ms: u64) -> bool {
            self.account_wide
                && digest(&self.account_scope_sha256_hex)
                && self.observed_at_ms > 0
                && self.observed_at_ms <= now_ms
                && self.expires_at_ms > now_ms
                && self.expires_at_ms - self.observed_at_ms <= DAY_MS
                && complete_meter_map(&self.remaining)
        }

        pub(crate) fn statement(
            &self,
            db: &D1Database,
            expected_account_scope_sha256_hex: &str,
            now_ms: u64,
        ) -> Result<D1PreparedStatement> {
            if self.account_scope_sha256_hex != expected_account_scope_sha256_hex
                || !digest(expected_account_scope_sha256_hex)
                || crate::cf_cost_perf_observability::validate_secret_free_label(
                    &self.campaign_id,
                    128,
                )
                .is_err()
                || !valid_meter_map(&self.remaining)
                || self.observed_at_ms == 0
                || self.observed_at_ms > now_ms
                || self.expires_at_ms <= self.observed_at_ms
                || self.expires_at_ms - self.observed_at_ms > DAY_MS
            {
                return Err(invalid("Invalid account headroom observation"));
            }
            let sample = sha256_hex(serde_json::to_vec(self)?);
            let known = self.account_wide && complete_meter_map(&self.remaining);
            // If two collectors report the same observation time, an
            // unknown sample must win the latest-row tie break.
            let order = u8::from(!known);
            let observation_id = format!("shadow-headroom:{order}:{sample}");
            // Changed samples get new immutable rows. Replays never refresh
            // their old observation time or extend their validity.
            db.prepare("INSERT INTO v2_shadow_headroom_observations(
                observation_id,campaign_id,sample_sha256_hex,status,observed_at_ms,expires_at_ms)
              SELECT ?1,?2,?3,?4,?5,?6
              WHERE NOT EXISTS(SELECT 1 FROM v2_shadow_headroom_observations WHERE observation_id=?1)")
                .bind(&[value_string(&observation_id),value_string(&self.campaign_id),value_string(&sample),
                    value_string(if known {"known"} else {"unknown"}),
                    value_u64(self.observed_at_ms)?,value_u64(self.expires_at_ms)?])
        }
    }

    #[derive(Deserialize)]
    struct DailyPrice {
        estimated_json: String,
        actual_json: String,
        ledger_count: u64,
    }

    #[derive(Deserialize)]
    struct ScopedMeterTotal {
        scope_key: String,
        meter: Option<String>,
        amount: Option<u64>,
    }

    // Repeated observations of the SAME exact scope/window are alternatives
    // (max per meter). Different release/profile/activation scopes contain
    // disjoint attributable usage and must be summed, not silently dropped
    // by the daily ledger's max-of-actuals view.
    const DAILY_PRICE_SQL: &str = "
        WITH scoped AS (
          SELECT entry_kind,meters_json FROM v2_shadow_spend_ledger
            WHERE enrollment_id=?1 AND utc_day=date(?2/1000,'unixepoch')
        ), per_scope AS (
          SELECT json_array(o.activation_seq,o.release_digest_hex,o.policy_content_digest_hex,
            o.profile_digest_hex,o.baseline_sha256_hex) AS scope_key,m.key,MAX(m.value) AS amount
          FROM v2_shadow_meter_observations o LEFT JOIN json_each(o.meters_json) m ON true
          WHERE o.enrollment_id=?1 AND o.window_start_ms=?2 AND o.window_end_ms=?2+86400000
          GROUP BY scope_key,m.key
        )
        SELECT COALESCE((SELECT json_group_object(key,amount) FROM (
          SELECT m.key,SUM(m.value) AS amount FROM scoped s JOIN json_each(s.meters_json) m
           WHERE s.entry_kind='operation_estimate' GROUP BY m.key)), '{}') AS estimated_json,
          COALESCE((SELECT json_group_array(json_object('scope_key',scope_key,'meter',key,'amount',amount))
                    FROM per_scope),'[]') AS actual_json,
          (SELECT COUNT(*) FROM scoped) AS ledger_count";

    fn observed_day_price(
        estimate: RolloutMeters,
        mut previous: BTreeMap<String, BTreeMap<String, u64>>,
        new_scope_key: String,
        actual: &BTreeMap<String, u64>,
    ) -> Result<u64> {
        let current = previous.entry(new_scope_key).or_default();
        for (name, amount) in actual {
            let best = current.entry(name.clone()).or_default();
            *best = (*best).max(*amount);
        }
        if previous.values().any(|map| !valid_meter_map(map)) {
            return Err(invalid("Invalid observed daily meter scope"));
        }
        let estimates: BTreeMap<String, u64> =
            serde_json::from_value(serde_json::to_value(estimate)?)?;
        let mut known_day = BTreeMap::new();
        for name in METER_NAMES {
            let mut sum = 0u64;
            let mut full = true;
            for meters in previous.values() {
                if let Some(amount) = meters.get(name) {
                    sum = add(sum, *amount)?;
                } else {
                    full = false;
                }
            }
            // Repeated samples of a scope were deduplicated above. If
            // another scope has no measurement, retain the daily estimate
            // in addition to the known disjoint usage; a larger known
            // actual must not credit the unknown scope as zero.
            known_day.insert(
                name.to_owned(),
                if full {
                    sum
                } else {
                    add(sum, estimates[name])?
                },
            );
        }
        effective_actual(estimate, &known_day)?
            .price_nano_usd()
            .ok_or_else(overflow)
    }

    /// Daily actual costs are based on closed UTC days, aggregating the
    /// disjoint observed scopes of the enrollment. Missing meters retain
    /// the estimate and the ledger takes max(estimate, attributable actual).
    pub(crate) async fn daily_actual_statement(
        db: &D1Database,
        scope: &ObservationScope,
        utc_day_start_ms: u64,
        observed_at_ms: u64,
        sample_sha256_hex: &str,
        actual: &BTreeMap<String, u64>,
    ) -> Result<D1PreparedStatement> {
        if !scope.valid()
            || utc_day_start_ms == 0
            || !utc_day_start_ms.is_multiple_of(DAY_MS)
            || add(utc_day_start_ms, DAY_MS)? > observed_at_ms
            || !digest(sample_sha256_hex)
            || !valid_meter_map(actual)
        {
            return Err(invalid("Invalid exact daily shadow billing sample"));
        }
        let enrollment_id = &scope.enrollment_id;
        let baseline_sha256_hex = &scope.baseline_sha256_hex;
        // Operation estimates are stamped on admission by Control. This
        // quote reads the immutable daily ledger and prior exact observations
        // in one snapshot; concurrent daily ingestion contends on its count.
        let day = db
            .prepare(DAILY_PRICE_SQL)
            .bind(&[value_string(enrollment_id), value_u64(utc_day_start_ms)?])?
            .first::<DailyPrice>(None)
            .await?
            .ok_or_else(overflow)?;
        let estimate: RolloutMeters = serde_json::from_str(&day.estimated_json)?;
        let mut previous = BTreeMap::<String, BTreeMap<String, u64>>::new();
        for row in serde_json::from_str::<Vec<ScopedMeterTotal>>(&day.actual_json)? {
            let meters = previous.entry(row.scope_key).or_default();
            match (row.meter, row.amount) {
                (Some(name), Some(amount)) => {
                    meters.insert(name, amount);
                }
                (None, None) => {} // a wholly unavailable observation
                _ => return Err(invalid("Invalid stored daily meter evidence")),
            }
        }
        let scope_key = serde_json::to_string(&(
            scope.activation_seq,
            &scope.release_digest_hex,
            &scope.policy_content_digest_hex,
            &scope.profile_digest_hex,
            &scope.baseline_sha256_hex,
        ))?;
        let cost = observed_day_price(estimate, previous, scope_key, actual)?;
        // Unique sample identity includes its immutable scope and payload
        // digest. An exact replay is a no-op, a different body conflicts.
        let entry = format!(
            "shadow-actual:{}",
            sha256_hex(format!(
                "{enrollment_id}\0{utc_day_start_ms}\0{sample_sha256_hex}"
            ))
        );
        let meters_json = serde_json::to_string(actual)?;
        db.prepare("INSERT INTO v2_shadow_spend_ledger(
            entry_id,enrollment_id,operation_id,utc_day,entry_kind,meters_json,tariff_id,cost_nano_usd,
            baseline_sha256_hex,sample_sha256_hex,observed_at_ms)
          SELECT ?1,?2,?1,date(?3/1000,'unixepoch'),'daily_actual',?4,?5,
            CASE WHEN (SELECT COUNT(*) FROM v2_shadow_spend_ledger
                WHERE enrollment_id=?2 AND utc_day=date(?3/1000,'unixepoch'))=?10 THEN ?6 ELSE -1 END,?7,?8,?9
          WHERE NOT EXISTS(SELECT 1 FROM v2_shadow_spend_ledger WHERE entry_id=?1 AND enrollment_id=?2
            AND utc_day=date(?3/1000,'unixepoch') AND meters_json=?4 AND tariff_id=?5
            AND baseline_sha256_hex=?7 AND sample_sha256_hex=?8 AND observed_at_ms=?9)")
            .bind(&[value_string(&entry),value_string(enrollment_id),value_u64(utc_day_start_ms)?,value_string(&meters_json),
                value_string(TARIFF_ID),value_u64(cost)?,value_string(baseline_sha256_hex),value_string(sample_sha256_hex),value_u64(observed_at_ms)?,value_u64(day.ledger_count)?])
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        const GIB: u64 = 1 << 30;

        fn capacity(charged: u64, headroom: u64) -> CapacitySnapshot {
            CapacitySnapshot {
                revision: 10,
                charged_bytes: charged,
                headroom_bytes: headroom,
                successor_bytes: 0,
                slot_reservation_id: None,
                slot_revision: 0,
                slot_ceiling_bytes: 0,
                ordinary_ceiling_bytes: 0,
                ordinary_lineage_bytes: 0,
                successor_lineage_bytes: 0,
                unknown_legacy: 0,
                slot_drained: 0,
            }
        }

        fn wave_two() -> RepairGate {
            RepairGate {
                wave: 2,
                capability_enabled: true,
                switch_enabled: true,
            }
        }

        #[test]
        fn concurrent_ordinary_and_canary_admission_preserve_global_successor_headroom() {
            let plan = GenerationPlan::from_plaintext(&[768 << 20, 256 << 20]).unwrap();
            assert_eq!(plan.stored_bytes(), GIB);
            assert_eq!(plan.ceiling_bytes(), 3 * GIB);
            let canary_charge = 128 << 20;
            // Either competing preflight fits in isolation. Both cannot
            // commit: the first advances the exact occupancy revision.
            let start = capacity(5 * GIB - plan.footprint_bytes(), 0);
            assert_eq!(start.ordinary(&plan).unwrap(), 10);
            assert_eq!(start.canary(canary_charge).unwrap(), 10);
            let mut ordinary_won = start.clone();
            ordinary_won.revision += 1;
            ordinary_won.charged_bytes += plan.footprint_bytes();
            ordinary_won.headroom_bytes = plan.ceiling_bytes();
            assert!(ordinary_won.canary(1).is_err());
            let mut canary_won = start;
            canary_won.revision += 1;
            canary_won.charged_bytes += canary_charge;
            assert!(canary_won.ordinary(&plan).is_err());
            // An untracked legacy attempt may not be guessed absent.
            canary_won.unknown_legacy = 1;
            assert!(
                canary_won
                    .ordinary(&GenerationPlan::from_plaintext(&[1, 1]).unwrap())
                    .is_err()
            );
        }

        #[test]
        fn exact_marker_allocation_and_retries_never_steal_other_ordinal_allowances() {
            let marker_cipher = encoded_bytes(MARKER_PLAINTEXT_BYTES).unwrap();
            assert_eq!(
                MARKER_PLAINTEXT_BYTES + marker_cipher,
                MARKER_ALLOWANCE_BYTES
            );
            let plan = GenerationPlan::from_plaintext(&[768 << 20, 256 << 20]).unwrap();
            let mut snapshot = capacity(5 * GIB, plan.ceiling_bytes());
            snapshot.ordinary_lineage_bytes = plan.footprint_bytes();
            snapshot.ordinary_ceiling_bytes = plan.ceiling_bytes();
            let first_marker = InitialAllowance {
                capacity_revision: 10,
                unallocated_bytes: MARKER_ALLOWANCE_BYTES,
                allocated_ordinal_bucket_bytes: 0,
            };
            assert_eq!(
                first_marker
                    .additional_bytes(MARKER_PLAINTEXT_BYTES)
                    .unwrap(),
                0
            );
            assert!(
                snapshot
                    .initial_attempt(
                        "w",
                        CapacityLane::Ordinary,
                        first_marker,
                        MARKER_PLAINTEXT_BYTES
                    )
                    .is_ok()
            );
            // Stage already charged; its duplicate cannot consume the
            // unallocated marker seal allowance, nor the D/R allowance.
            let retry = InitialAllowance {
                unallocated_bytes: marker_cipher,
                allocated_ordinal_bucket_bytes: MARKER_PLAINTEXT_BYTES,
                ..first_marker
            };
            assert_eq!(
                retry.additional_bytes(MARKER_PLAINTEXT_BYTES).unwrap(),
                MARKER_PLAINTEXT_BYTES
            );
            assert!(
                snapshot
                    .initial_attempt("w", CapacityLane::Ordinary, retry, MARKER_PLAINTEXT_BYTES)
                    .is_err()
            );
            snapshot.revision += 1;
            assert!(
                snapshot
                    .initial_attempt("w", CapacityLane::Ordinary, first_marker, 1)
                    .is_err()
            );
        }

        #[test]
        fn successor_claim_charges_once_and_replenishes_only_after_confirmed_absence() {
            let plan = GenerationPlan::from_plaintext(&[768 << 20, 256 << 20]).unwrap();
            let h = plan.ceiling_bytes();
            let mut snapshot = capacity(5 * GIB, h);
            // Replacement-pending lineage carries its full frozen
            // ordinary envelope. Every retained copy still counts.
            snapshot.ordinary_ceiling_bytes = 5 * GIB;
            snapshot.ordinary_lineage_bytes = 5 * GIB;
            assert!(
                snapshot
                    .successor(&plan, GIB, RepairGate::default())
                    .is_err()
            );
            assert_eq!(snapshot.successor(&plan, GIB, wave_two()).unwrap(), 10);
            snapshot.slot_reservation_id = Some("successor".into());
            snapshot.slot_ceiling_bytes = h;
            snapshot.charged_bytes += plan.footprint_bytes();
            snapshot.successor_bytes = plan.footprint_bytes();
            snapshot.successor_lineage_bytes = snapshot.successor_bytes;
            assert!(snapshot.successor(&plan, GIB, wave_two()).is_err());
            assert!(snapshot.canary(1).is_err());
            // Spare bytes within the claim may be used for that successor,
            // but not beyond H or on behalf of a different reservation ID.
            let additional = h - snapshot.successor_bytes;
            let bounded = InitialAllowance {
                capacity_revision: 10,
                unallocated_bytes: 0,
                allocated_ordinal_bucket_bytes: 0,
            };
            assert!(
                snapshot
                    .initial_attempt("some-other-slot", CapacityLane::Successor, bounded, 1)
                    .is_err()
            );
            assert!(
                snapshot
                    .initial_attempt("successor", CapacityLane::Successor, bounded, additional)
                    .is_ok()
            );
            assert!(
                snapshot
                    .initial_attempt(
                        "successor",
                        CapacityLane::Successor,
                        bounded,
                        additional + 1
                    )
                    .is_err()
            );
            snapshot.charged_bytes += additional;
            snapshot.successor_bytes = h;
            snapshot.successor_lineage_bytes = h;
            assert_eq!(snapshot.charged_bytes, SHADOW_CAPACITY_BYTES);
            assert_eq!(
                snapshot.ordinary_lineage_bytes + snapshot.successor_lineage_bytes,
                (snapshot.ordinary_ceiling_bytes + h).min(SHADOW_CAPACITY_BYTES)
            );
            assert!(!snapshot.slot_releasable("successor"));

            // Confirmed absence subtracts the exact released charge, so
            // C+(H-S) stays unchanged until ordinary occupancy is drained.
            snapshot.charged_bytes -= GIB;
            snapshot.successor_bytes -= GIB;
            snapshot.successor_lineage_bytes -= GIB;
            assert!(snapshot.canary(1).is_err());
            assert!(!snapshot.slot_releasable("successor"));
            snapshot.charged_bytes -= snapshot.successor_bytes;
            snapshot.successor_bytes = 0;
            snapshot.successor_lineage_bytes = 0;
            assert!(!snapshot.slot_releasable("successor")); // live/unknown result still held
            snapshot.slot_drained = 1;
            assert!(snapshot.slot_releasable("successor"));
            snapshot.slot_reservation_id = None;
            snapshot.slot_ceiling_bytes = 0;
            assert_eq!(snapshot.charged_bytes, 5 * GIB);
            assert!(snapshot.canary(1).is_err());
            assert!(snapshot.successor(&plan, GIB, wave_two()).is_ok());
        }

        #[test]
        fn same_sequence_envelope_and_default_off_replacement_preserve_residues() {
            let plan = GenerationPlan::from_plaintext(&[768 << 20, 256 << 20]).unwrap();
            let mut snapshot = capacity(0, 3 * GIB);
            snapshot.ordinary_ceiling_bytes = 3 * GIB;
            // Abandoned reservation at the same sequence still counts, even
            // if enough aggregate capacity exists to create a new ID.
            snapshot.ordinary_lineage_bytes = 2 * GIB;
            snapshot.charged_bytes = 2 * GIB;
            assert!(snapshot.ordinary(&plan).is_err());

            // An almost-1-GiB plaintext object encodes to <= 1 GiB.
            let plaintext = GIB - (1 << 20);
            let ordinal_max = encoded_bytes(plaintext).unwrap();
            let replacement = plaintext + ordinal_max;
            assert!(
                snapshot
                    .replacement(
                        "ordinary",
                        CapacityLane::Ordinary,
                        GIB,
                        ordinal_max,
                        plaintext,
                        RepairGate::default()
                    )
                    .is_err()
            );
            snapshot.charged_bytes = 5 * GIB;
            assert!(
                snapshot
                    .replacement(
                        "ordinary",
                        CapacityLane::Ordinary,
                        GIB,
                        ordinal_max,
                        plaintext,
                        wave_two()
                    )
                    .is_err()
            );
            // Only actual physical drain creates new headroom.
            snapshot.charged_bytes -= replacement;
            let charge = snapshot
                .replacement(
                    "ordinary",
                    CapacityLane::Ordinary,
                    GIB,
                    ordinal_max,
                    plaintext,
                    wave_two(),
                )
                .unwrap();
            assert_eq!(charge.planned_bytes, replacement);
            assert_eq!(charge.expected_capacity_revision, snapshot.revision);
            assert!(
                snapshot
                    .replacement(
                        "ordinary",
                        CapacityLane::Ordinary,
                        GIB,
                        ordinal_max - 1,
                        plaintext,
                        wave_two()
                    )
                    .is_err()
            );
            // Even though the replacement envelope B expands, H does not.
            assert_eq!(snapshot.headroom_bytes, 3 * GIB);
            assert_eq!(
                snapshot.charged_bytes + charge.planned_bytes + snapshot.headroom_bytes,
                SHADOW_CAPACITY_BYTES
            );
        }

        #[test]
        fn try_replacement_distinguishes_capacity_exhaustion_from_holds() {
            let plaintext = GIB - (1 << 20);
            let ordinal_max = encoded_bytes(plaintext).unwrap();
            let mut snapshot = capacity(5 * GIB, 3 * GIB);
            snapshot.ordinary_ceiling_bytes = 3 * GIB;
            assert!(
                snapshot
                    .try_replacement(
                        "ordinary",
                        CapacityLane::Ordinary,
                        GIB,
                        ordinal_max,
                        plaintext,
                        wave_two()
                    )
                    .unwrap()
                    .is_none()
            );
            assert!(
                snapshot
                    .try_replacement(
                        "ordinary",
                        CapacityLane::Ordinary,
                        GIB,
                        ordinal_max,
                        plaintext,
                        RepairGate::default()
                    )
                    .is_err()
            );
            snapshot.unknown_legacy = 1;
            assert!(
                snapshot
                    .try_replacement(
                        "ordinary",
                        CapacityLane::Ordinary,
                        GIB,
                        ordinal_max,
                        plaintext,
                        wave_two()
                    )
                    .is_err()
            );
            snapshot.unknown_legacy = 0;
            snapshot.charged_bytes = 2 * GIB;
            let charge = snapshot
                .try_replacement(
                    "ordinary",
                    CapacityLane::Ordinary,
                    GIB,
                    ordinal_max,
                    plaintext,
                    wave_two(),
                )
                .unwrap()
                .expect("fits when shared capacity has headroom");
            assert_eq!(charge.planned_bytes, plaintext + ordinal_max);
        }

        #[test]
        fn sink_only_reuse_is_exact_and_charges_zero_new_r2_bytes() {
            let db = rusqlite::Connection::open_in_memory().unwrap();
            db.execute_batch("
                CREATE TABLE v2_shadow_live_attempt_slots(reservation_id TEXT,ordinal TEXT,revision INTEGER);
                CREATE TABLE v2_shadow_attempt_sets(reservation_id TEXT,ordinal TEXT,revision INTEGER,
                    kind TEXT,retained_cipher_attempt_id TEXT);
                CREATE TABLE v2_shadow_r2_evidence(attempt_id TEXT);
                CREATE TABLE v2_shadow_attempts(attempt_id TEXT,state TEXT);
                CREATE TABLE v2_shadow_occupancy(attempt_id TEXT,released_at_ms INTEGER);
                CREATE TABLE v2_shadow_attempt_winners(attempt_id TEXT,reservation_id TEXT,ordinal TEXT,kind TEXT);
                INSERT INTO v2_shadow_live_attempt_slots VALUES('r','D0',2);
                INSERT INTO v2_shadow_attempt_sets VALUES('r','D0',2,'sink_only','cipher');
                INSERT INTO v2_shadow_r2_evidence VALUES('cipher');
                INSERT INTO v2_shadow_attempts VALUES('cipher','verified');
                INSERT INTO v2_shadow_occupancy VALUES('cipher',NULL);
                INSERT INTO v2_shadow_attempt_winners VALUES('cipher','r','D0','seal');
            ").unwrap();
            let eligible = |revision: i64, attempt: &str| {
                db.query_row(
                    SINK_ONLY_SQL,
                    rusqlite::params!["r", "D0", revision, attempt],
                    |row| row.get::<_, i64>(0),
                )
                .is_ok()
            };
            assert!(eligible(2, "cipher"));
            assert!(!eligible(1, "cipher"));
            assert!(!eligible(2, "wrong"));
            // The sink-only helper returns zero new bytes to reserve, not
            // a negative amount: the full physical ciphertext remains.
            let mut cap = capacity(5 * GIB, 3 * GIB);
            cap.ordinary_ceiling_bytes = 3 * GIB;
            cap.ordinary_lineage_bytes = 3 * GIB;
            assert!(cap.canary(0).is_ok());
            assert!(cap.canary(1).is_err());
            db.execute(
                "UPDATE v2_shadow_occupancy SET released_at_ms=1 WHERE attempt_id='cipher'",
                [],
            )
            .unwrap();
            assert!(!eligible(2, "cipher"));
        }

        #[test]
        fn baseline_reads_scale_with_the_stream_batch_bound() {
            let pairs = 40_257;
            let reads = |batch| baseline_meters(pairs, batch).unwrap().d1_rows_read;
            // The 64-member fixture costs about 7.9M reads for one view
            // evaluation per key. Capture evaluates it twice.
            assert!(reads(64) >= 2 * 7_900_000);
            assert_eq!(reads(256) - reads(64), (pairs + 1) * 2 * 3 * (256 - 64));
            assert!(reads(1) < reads(64));
            assert!(baseline_meters(pairs, 0).is_err());
            assert!(baseline_meters(pairs, 257).is_err());
        }

        #[test]
        fn complete_upfront_shadow_projection_includes_baseline_anchor_drills_and_retry() {
            let plan = GenerationPlan::from_plaintext(&[768 << 20, 256 << 20]).unwrap();
            let small = Projection::generation(&plan, 0, 64, 1, None, 3 * GIB).unwrap();
            let full = Projection::generation(&plan, 65536, 64, 3, Some(&plan), 3 * GIB).unwrap();
            assert!(
                full.baseline_capture_and_seal.d1_rows_read
                    > small.baseline_capture_and_seal.d1_rows_read
            );
            assert!(
                full.baseline_capture_and_seal.d1_rows_written
                    > small.baseline_capture_and_seal.d1_rows_written
            );
            assert!(
                full.anchor_exports.price_nano_usd().unwrap()
                    > small.anchor_exports.price_nano_usd().unwrap()
            );
            assert!(full.drills.r2_egress_bytes > small.drills.r2_egress_bytes);
            assert_eq!(full.total.r2_standard_daily_peak_byte_days, 7 * 3 * GIB);
            let total_before_retry = full
                .transfer_and_cleanup
                .checked_add(full.baseline_capture_and_seal)
                .unwrap()
                .checked_add(full.anchor_exports)
                .unwrap()
                .checked_add(full.drills)
                .unwrap();
            assert_eq!(
                full.total,
                total_before_retry.checked_add(full.retry_reserve).unwrap()
            );
            assert_eq!(
                full.retry_reserve.r2_class_a_ops,
                total_before_retry.r2_class_a_ops.div_ceil(50)
            );
            assert!(full.charge().cost().unwrap() > small.charge().cost().unwrap());
            let meters = serde_json::from_value(serde_json::to_value(full.total).unwrap()).unwrap();
            assert!(complete_meter_map(&meters));
            assert!(Projection::generation(&plan, 262_145, 64, 3, None, 3 * GIB).is_err());
            assert!(Projection::generation(&plan, 0, 64, u64::MAX, None, 3 * GIB).is_err());
        }

        #[test]
        fn daily_actuals_deduplicate_exact_scope_and_sum_disjoint_release_scopes() {
            let estimate = RolloutMeters {
                worker_cpu_ms: 10,
                d1_rows_written: 10,
                ..Default::default()
            };
            let other = BTreeMap::from([("worker_cpu_ms".to_owned(), 100)]);
            let same = BTreeMap::from([("worker_cpu_ms".to_owned(), 50)]);
            let previous = BTreeMap::from([
                ("old-profile".to_owned(), other),
                ("new-profile".to_owned(), same),
            ]);
            let newer = BTreeMap::from([("worker_cpu_ms".to_owned(), 80)]);
            // 100 + max(50,80) billed CPU-ms, plus the missing
            // D1 write estimate. No lost old-profile spend, no repeat credit.
            assert_eq!(
                observed_day_price(estimate, previous, "new-profile".to_owned(), &newer).unwrap(),
                13_600
            );
        }

        #[test]
        fn daily_actuals_add_the_estimate_for_partially_observed_scopes() {
            let estimate = RolloutMeters {
                worker_cpu_ms: 10,
                ..Default::default()
            };
            let previous = BTreeMap::from([(
                "scope-a".to_owned(),
                BTreeMap::from([("worker_cpu_ms".to_owned(), 100)]),
            )]);
            // Scope B has a measured request count but no CPU meter.
            // A's 100 CPU-ms already exceeds the whole-day estimate of
            // 10; that must not erase the estimate for the missing scope.
            let partial = BTreeMap::from([("worker_requests".to_owned(), 2)]);
            assert_eq!(
                observed_day_price(estimate, previous, "scope-b".to_owned(), &partial).unwrap(),
                RolloutMeters {
                    worker_cpu_ms: 110,
                    worker_requests: 2,
                    ..Default::default()
                }
                .price_nano_usd()
                .unwrap()
            );
        }

        #[test]
        fn daily_actuals_add_the_estimate_for_a_wholly_unavailable_scope() {
            let estimate = RolloutMeters {
                worker_cpu_ms: 10,
                ..Default::default()
            };
            let previous = BTreeMap::from([(
                "scope-a".to_owned(),
                BTreeMap::from([("worker_cpu_ms".to_owned(), 100)]),
            )]);
            let unavailable = BTreeMap::new();
            assert_eq!(
                observed_day_price(estimate, previous, "scope-b".to_owned(), &unavailable).unwrap(),
                RolloutMeters {
                    worker_cpu_ms: 110,
                    ..Default::default()
                }
                .price_nano_usd()
                .unwrap()
            );
            // An entirely unknown single scope retains exactly its estimate.
            assert_eq!(
                observed_day_price(
                    estimate,
                    BTreeMap::new(),
                    "scope-b".to_owned(),
                    &unavailable
                )
                .unwrap(),
                estimate.price_nano_usd().unwrap()
            );
        }

        #[test]
        fn campaign_consumes_outstanding_without_crediting_retries_or_missing_meters() {
            let start = DAY_MS;
            validate_campaign(start, start + CAMPAIGN_MS, &[350_000_000, 450_000_000]).unwrap();
            assert!(
                validate_campaign(start, start + CAMPAIGN_MS, &[400_000_001, 400_000_000]).is_err()
            );
            assert!(validate_campaign(start, start + CAMPAIGN_MS + 1, &[1]).is_err());
            let estimate = RolloutMeters {
                worker_cpu_ms: 1_000,
                d1_rows_written: 40,
                ..Default::default()
            };
            let actual =
                effective_actual(estimate, &BTreeMap::from([("worker_cpu_ms".into(), 2_000)]))
                    .unwrap();
            assert_eq!(actual.d1_rows_written, estimate.d1_rows_written);
            assert_eq!(actual.price_nano_usd().unwrap(), 80_000);
            let charge = Charge {
                meters: actual,
                shared: RolloutMeters::default(),
                generation_estimate: false,
            };
            let mut budget = CampaignBudget {
                campaign_id: "campaign".into(),
                enrollment_id: "a".into(),
                baseline_sha256_hex: "a".repeat(64),
                start_at_ms: start,
                end_at_ms: start + CAMPAIGN_MS,
                subcap_nano_usd: 350_000_000,
                enrollment_exposure: 349_980_000,
                combined_exposure: 799_980_000,
                reservation_outstanding: 60_001,
                reservation_id: Some("r".into()),
                legacy_ledger_count: 100,
                shadow_ledger_count: 101,
                discretionary_healthy: 1,
            };
            assert_eq!(
                budget.project(&charge, start + 1).unwrap(),
                BudgetProjection {
                    projected_exposure: 799_999_999,
                    projected_enrollment: 349_999_999,
                }
            );
            budget.reservation_outstanding -= 1;
            assert!(budget.project(&charge, start + 1).is_err());
            budget.reservation_outstanding = 80_000;
            budget.discretionary_healthy = 0; // latest headroom sample unknown
            assert!(budget.project(&charge, start + 1).is_err());
            let complete = METER_NAMES.into_iter().map(|m| (m.to_owned(), 1)).collect();
            let mut headroom = AccountHeadroom {
                campaign_id: "campaign".into(),
                account_scope_sha256_hex: "e".repeat(64),
                observed_at_ms: start,
                expires_at_ms: start + DAY_MS,
                account_wide: true,
                remaining: complete,
            };
            assert!(headroom.known(start));
            assert!(!headroom.known(start + DAY_MS));
            headroom.remaining.remove("d1_rows_written");
            assert!(!headroom.known(start));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ciphertext_alone_exceeds_the_complete_rollout_authorization() {
        assert_eq!(MIGRATION_BYTES, 3_738_339_534_439);
        assert_eq!(MIN_CIPHERTEXT_CLASS_A_OPS, 222_823);
        assert_eq!(MIN_CIPHERTEXT_COST_NANO_USD, 1_002_703_500);
        assert_eq!(
            exposure_limit(MIN_CIPHERTEXT_COST_NANO_USD, 0, 0),
            Some(ExposureLimit::RolloutCeiling)
        );
    }

    #[test]
    fn thresholds_handle_both_sides_of_each_boundary() {
        assert_eq!(
            exposure_limit(799_999_999, 49_999_999, MAX_STAGING_BYTES),
            None
        );
        assert_eq!(
            exposure_limit(800_000_000, 0, 0),
            Some(ExposureLimit::AdmissionStop)
        );
        assert_eq!(
            exposure_limit(0, 50_000_000, 0),
            Some(ExposureLimit::CanaryCeiling)
        );
        assert_eq!(
            exposure_limit(0, 0, MAX_STAGING_BYTES + 1),
            Some(ExposureLimit::StagingCapacity)
        );
    }

    #[test]
    fn projection_prices_all_meters_and_never_credits_retries() {
        let single = project_google_streaming(false).unwrap();
        let multi = project_google_streaming(true).unwrap();
        assert_eq!(single.assumed_plaintext_bytes, MIGRATION_BYTES);
        assert_eq!(single.ciphertext_part_bytes, 256 * 1024 * 1024);
        assert!(multi.meters.r2_class_a_ops > single.meters.r2_class_a_ops);
        assert!(multi.meters.worker_cpu_ms > single.meters.worker_cpu_ms);
        assert!(multi.rollout_nano_usd > single.rollout_nano_usd);
        assert_eq!(
            single.meters.r2_standard_daily_peak_byte_days,
            MAX_STAGING_BYTES * 7
        );
        assert_eq!(
            single.rollout_nano_usd,
            single.meters.price_nano_usd().unwrap() + CANARY_RESERVE_NANO_USD
        );
        assert!(single.canary_reserve_nano_usd < CANARY_CEILING_NANO_USD);
        assert!(canary_meter_bound().price_nano_usd().unwrap() < single.canary_reserve_nano_usd);
        assert_eq!(single.rollout_nano_usd, 768_699_619);
        assert_eq!(multi.rollout_nano_usd, 986_249_399);
    }

    #[test]
    fn bounded_two_gib_canary_plan_prices_every_meter_and_keeps_headroom() {
        // A synthetic maximum-stored canary with two data packs and one
        // recovery pack. No compression saving, provider allowance or
        // successful lookup is assumed in this reservation.
        let plan = [960 << 20, 960 << 20, 128 << 20];
        let ceiling = 5 << 30;
        assert_eq!(plan.iter().sum::<u64>(), 2 << 30);
        let estimate = Charge::generation(&plan, ceiling).unwrap();
        let cost = estimate.cost().unwrap();
        assert!(cost < CANARY_CEILING_NANO_USD);
        assert_eq!(
            estimate.meters.r2_standard_daily_peak_byte_days,
            ceiling * 7
        );
        assert_ne!(estimate.meters.r2_class_a_ops, 0);
        assert_ne!(estimate.meters.do_duration_gb_ms, 0);
        println!(
            "synthetic two-GiB canary estimate: {} nano-USD; meters={}",
            cost,
            serde_json::to_string(&estimate.meters).unwrap()
        );
    }
}
