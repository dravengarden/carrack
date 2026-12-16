//! Bounded Cloudflare-native logs and low-volume operational measurements.

use serde::Serialize;
use std::collections::BTreeMap;
use worker::{AnalyticsEngineDataPointBuilder, Env};

use crate::cf_cost_perf_observability::{
    AnalyticsEngineStagePoint, AttemptTransitionLog, StageOutcome,
};

const ANALYTICS_BINDING: &str = "CONTROL_ANALYTICS";
const LOG_SCHEMA: &str = "carrack.control.log/v1";

/// Stable severity values accepted by Carrack control logs.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    /// Expected state transition or bounded summary.
    Info,
    /// Failed operation requiring retry or investigation.
    Error,
}

/// One closed structured Workers Logs envelope.
#[derive(Debug, Serialize)]
struct ControlLog<'a> {
    schema: &'static str,
    severity: Severity,
    #[serde(rename = "event.name")]
    event_name: &'a str,
    #[serde(rename = "service.name")]
    service_name: &'static str,
    #[serde(rename = "deployment.environment.name")]
    environment: &'a str,
    outcome: &'a str,
    fields: BTreeMap<&'a str, u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_code: Option<&'a str>,
}

/// Emits one bounded JSON event to provider-native Workers Logs.
pub fn emit(
    env: &Env,
    severity: Severity,
    event_name: &str,
    outcome: &str,
    fields: BTreeMap<&str, u64>,
    error_code: Option<&str>,
) {
    if !safe_token(event_name, 128)
        || !safe_token(outcome, 32)
        || fields.len() > 16
        || fields.keys().any(|key| !safe_token(key, 64))
        || error_code.is_some_and(|code| !safe_token(code, 128))
    {
        worker::console_error!(
            "{{\"schema\":\"carrack.control.log/v1\",\"severity\":\"ERROR\",\"event.name\":\"observability.invalid_event\",\"service.name\":\"carrack-control\",\"outcome\":\"failure\",\"error_code\":\"invalid_observability_event\"}}"
        );
        return;
    }
    let environment = env
        .var("CARRACK_ENVIRONMENT")
        .map_or_else(|_| "unknown".to_owned(), |value| value.to_string());
    let event = ControlLog {
        schema: LOG_SCHEMA,
        severity,
        event_name,
        service_name: "carrack-control",
        environment: &environment,
        outcome,
        fields,
        error_code,
    };
    let Ok(encoded) = serde_json::to_string(&event) else {
        return;
    };
    match severity {
        Severity::Info => worker::console_log!("{}", encoded),
        Severity::Error => worker::console_error!("{}", encoded),
    }
}

/// Writes one low-volume operational data point at a meaningful state-machine
/// boundary. Missing Analytics Engine bindings never fail control work.
pub fn measure(
    env: &Env,
    event_name: &str,
    outcome: &str,
    duration_ms: u64,
    affected: u64,
    backlog_remaining: u64,
) {
    if !safe_token(event_name, 128) || !safe_token(outcome, 32) {
        return;
    }
    let Ok(dataset) = env.analytics_engine(ANALYTICS_BINDING) else {
        return;
    };
    let environment = env
        .var("CARRACK_ENVIRONMENT")
        .map_or_else(|_| "unknown".to_owned(), |value| value.to_string());
    let _ = AnalyticsEngineDataPointBuilder::new()
        .indexes([event_name])
        .blobs([environment.as_str(), event_name, outcome])
        .doubles([
            bounded_double(duration_ms),
            bounded_double(affected),
            bounded_double(backlog_remaining),
        ])
        .write_to(&dataset);
}

/// Typed Clio L1 rollup trend written to Analytics Engine for 90-day SQL trends.
///
/// Safety-gate counters are NEVER queried from Analytics Engine; exact unsampled
/// counters are persisted and aggregated in D1 `v2_l1_safety_rollups`.
pub struct L1RollupTrend<'a> {
    /// Source executor identity.
    pub executor_id: &'a str,
    /// Running release digest/version tag.
    pub running_release_id: &'a str,
    /// Active config revision tag.
    pub config_rev: &'a str,
    /// Pressure state (`normal | constrained | critical | survival`).
    pub pressure_level: &'a str,
    /// R2 Class A request count in window.
    pub r2_class_a: u64,
    /// R2 Class B request count in window.
    pub r2_class_b: u64,
    /// R2 GB-hours scaled by 1,000.
    pub r2_gb_hours_milli: u64,
    /// Durable Object wall time in milliseconds.
    pub do_wall_ms: u64,
    /// Quota utilization in basis points (`10_000 = 100.00%`).
    pub quota_utilization_bps: u64,
    /// Goodput in KiB/s.
    pub goodput_kib_s: u64,
    /// P99 chunk duration in milliseconds.
    pub p99_chunk_ms: u64,
    /// Retry amplification in basis points.
    pub retry_amplification_bps: u64,
    /// HTTP 429 count in window.
    pub http_429_count: u64,
    /// Risk-control trip count in window.
    pub risk_control_trip_count: u64,
    /// Local Clio L0 log bytes shed in window.
    pub local_log_dropped_bytes: u64,
}

const MAX_SAFE_F64_INTEGER: u64 = 9_007_199_254_740_991;

/// Write one bounded Clio L1 rollup trend point to `CONTROL_ANALYTICS`.
///
/// Missing Analytics Engine bindings never fail L1 rollup ingestion; returns
/// `true` only when a trend point was actually written to the binding.
#[must_use]
fn valid_l1_rollup_trend_identity(executor_id: &str, pressure_level: &str) -> bool {
    crate::http::valid_executor_id(executor_id) && safe_token(pressure_level, 32)
}

pub fn record_l1_rollup_trend(env: &Env, trend: &L1RollupTrend<'_>) -> bool {
    if !valid_l1_rollup_trend_identity(trend.executor_id, trend.pressure_level) {
        return false;
    }
    let Ok(dataset) = env.analytics_engine(ANALYTICS_BINDING) else {
        return false;
    };
    let environment = env
        .var("CARRACK_ENVIRONMENT")
        .map_or_else(|_| "unknown".to_owned(), |value| value.to_string());
    AnalyticsEngineDataPointBuilder::new()
        .indexes(["clio.l1.rollup"])
        .blobs([
            environment.as_str(),
            trend.executor_id,
            trend.running_release_id,
            trend.config_rev,
            trend.pressure_level,
        ])
        .doubles([
            bounded_double(trend.r2_class_a),
            bounded_double(trend.r2_class_b),
            bounded_double(trend.r2_gb_hours_milli),
            bounded_double(trend.do_wall_ms),
            bounded_double(trend.quota_utilization_bps),
            bounded_double(trend.goodput_kib_s),
            bounded_double(trend.p99_chunk_ms),
            bounded_double(trend.retry_amplification_bps),
            bounded_double(trend.http_429_count),
            bounded_double(trend.risk_control_trip_count),
            bounded_double(trend.local_log_dropped_bytes),
        ])
        .write_to(&dataset)
        .is_ok()
}

/// Emit one closed, secret-free Cloudflare backup data-plane attempt transition
/// log to Workers Logs (`B3`).
///
/// Callers must construct `log` via [`AttemptTransitionLog::new`]; this helper
/// re-checks serialization and routes succeeded vs abandoned/blocked outcomes.
pub fn emit_cf_attempt_transition(env: &Env, log: &AttemptTransitionLog) -> bool {
    let Ok(encoded) = serde_json::to_string(log) else {
        emit(
            env,
            Severity::Error,
            "cf_data_plane.invalid_attempt_log",
            "failure",
            BTreeMap::new(),
            Some("invalid_cf_attempt_log"),
        );
        return false;
    };
    match log.outcome {
        StageOutcome::Succeeded => worker::console_log!("{}", encoded),
        StageOutcome::Abandoned | StageOutcome::Blocked => {
            worker::console_error!("{}", encoded);
        }
    }
    true
}

/// Write one allowlisted Cloudflare backup data-plane stage data point to
/// `CONTROL_ANALYTICS` (`B3`).
///
/// Missing Analytics Engine bindings never fail control work; returns `true`
/// only when a validated point was written to the binding.
pub fn record_cf_stage_point(env: &Env, point: &AnalyticsEngineStagePoint) -> bool {
    record_cf_stage_point_with_ops(env, point, None)
}

pub(crate) fn record_cf_staging_point(
    env: &Env,
    point: &AnalyticsEngineStagePoint,
    r2_class_a_ops: Option<u64>,
) -> bool {
    record_cf_stage_point_with_ops(env, point, r2_class_a_ops.map(|ops| ops.min(10)))
}

fn record_cf_stage_point_with_ops(
    env: &Env,
    point: &AnalyticsEngineStagePoint,
    r2_class_a_ops: Option<u64>,
) -> bool {
    if point.sink.is_empty()
        || point.sink.len() > 128
        || !point
            .sink
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return false;
    }
    let Ok(dataset) = env.analytics_engine(ANALYTICS_BINDING) else {
        return false;
    };
    let environment = env
        .var("CARRACK_ENVIRONMENT")
        .map_or_else(|_| "unknown".to_owned(), |value| value.to_string());
    let (blobs, _raw_doubles) = point.to_analytics_engine_fields();
    AnalyticsEngineDataPointBuilder::new()
        .indexes(["cf.backup.stage"])
        .blobs([environment.as_str(), blobs[0], blobs[1], blobs[2]])
        .doubles(
            [
                bounded_double(point.bytes_in),
                bounded_double(point.bytes_out),
                bounded_double(point.wall_ms),
                bounded_double(point.part_count),
                bounded_double(point.retry_count),
                bounded_double(point.http_429_count),
                bounded_double(point.abandoned_bytes),
            ]
            .into_iter()
            .chain(r2_class_a_ops.map(bounded_double)),
        )
        .write_to(&dataset)
        .is_ok()
}

#[expect(
    clippy::cast_precision_loss,
    reason = "value is clamped to the exact IEEE-754 f64 integer range (<= 2^53 - 1)"
)]
fn bounded_double(value: u64) -> f64 {
    value.min(MAX_SAFE_F64_INTEGER) as f64
}

fn safe_token(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn l1_rollup_trend_accepts_colon_bearing_executor_ids() {
        assert!(valid_l1_rollup_trend_identity("hawk:eu-1", "normal"));
        assert!(valid_l1_rollup_trend_identity(
            "prod:node-01:arm64",
            "constrained"
        ));
        assert!(!valid_l1_rollup_trend_identity("hawk/bad", "normal"));
        assert!(!valid_l1_rollup_trend_identity("hawk:eu-1", "bad:level"));
    }

    #[test]
    fn metric_and_log_identifiers_are_closed() {
        assert!(safe_token("cron.completed", 128));
        assert!(!safe_token("secret=value", 128));
        assert!(!safe_token("contains space", 128));
        assert!(!safe_token("", 128));
    }

    #[test]
    fn bounded_double_preserves_safe_integers_above_u32_max() {
        let large = 5_000_000_000_u64;
        assert!((bounded_double(large) - 5_000_000_000.0).abs() < f64::EPSILON);
        assert!((bounded_double(u64::MAX) - 9_007_199_254_740_991.0).abs() < f64::EPSILON);
    }
}
