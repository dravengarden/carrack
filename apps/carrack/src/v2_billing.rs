//! Read-only Phase 2 billing and Analytics Engine observation helpers.
//!
//! Collectors supply closed, attributed projections of read-only responses;
//! this module neither fetches credentials nor sends mutations. P2-11 owns
//! the command wiring. The canonical wire is checked again by Control.
#![allow(dead_code, reason = "P2-11 wires these read-only collection helpers")]

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, ensure};
use carrack_backup_contract::dataset_policy::MAX_D1_SAFE_INTEGER;
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{IgnoredAny, MapAccess},
};
use sha2::{Digest as _, Sha256};

const SCHEMA: &str = "carrack-v2-shadow-billing-sample/v1";
const DAY_MS: u64 = 86_400_000;
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const METER_NAMES: [&str; 17] = [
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

type MeterMap = BTreeMap<String, u64>;

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ObservationScope {
    pub(super) enrollment_id: String,
    pub(super) activation_seq: u64,
    pub(super) release_digest_hex: String,
    pub(super) policy_content_digest_hex: String,
    pub(super) profile_digest_hex: String,
    pub(super) baseline_sha256_hex: String,
}

impl ObservationScope {
    fn valid(&self) -> bool {
        valid_identity(&self.enrollment_id)
            && (1..=MAX_D1_SAFE_INTEGER).contains(&self.activation_seq)
            && [
                &self.release_digest_hex,
                &self.policy_content_digest_hex,
                &self.profile_digest_hex,
                &self.baseline_sha256_hex,
            ]
            .into_iter()
            .all(|v| super::v2_generation::valid_digest(v))
    }
}

fn valid_identity(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && !matches!(value, "." | "..")
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'_' | b'-'))
        && !["signature", "token", "bearer", "secret", "http"]
            .iter()
            .any(|marker| value.to_ascii_lowercase().contains(marker))
}

#[derive(Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Period {
    Daily,
    Weekly,
    Monthly,
}

impl Period {
    const fn duration_ms(self) -> u64 {
        use self::Period::{Daily, Monthly, Weekly};
        match self {
            Daily => DAY_MS,
            Weekly => 7 * DAY_MS,
            Monthly => 30 * DAY_MS,
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Availability {
    Known,
    Unknown,
}

fn unique_map<'de, D, V>(deserializer: D) -> std::result::Result<BTreeMap<String, V>, D::Error>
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

fn valid_meters(values: &MeterMap) -> bool {
    values.iter().all(|(name, amount)| {
        METER_NAMES.contains(&name.as_str()) && *amount <= MAX_D1_SAFE_INTEGER
    })
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LaneMeters {
    #[serde(deserialize_with = "unique_map")]
    stage: MeterMap,
    #[serde(deserialize_with = "unique_map")]
    marker: MeterMap,
    #[serde(deserialize_with = "unique_map")]
    repair: MeterMap,
    #[serde(deserialize_with = "unique_map")]
    abandoned_retry: MeterMap,
    #[serde(deserialize_with = "unique_map")]
    ordinary_and_coordination: MeterMap,
}

impl LaneMeters {
    fn validate(&self, totals: &MeterMap) -> Result<()> {
        let maps = [
            &self.stage,
            &self.marker,
            &self.repair,
            &self.abandoned_retry,
            &self.ordinary_and_coordination,
        ];
        ensure!(
            maps.iter().all(|m| valid_meters(m)),
            "invalid billing lane meters"
        );
        for (name, total) in totals {
            let mut sum = 0u64;
            let mut known = true;
            for map in maps {
                if let Some(amount) = map.get(name) {
                    sum = checked_add(sum, *amount)?;
                } else {
                    known = false;
                }
            }
            ensure!(
                sum <= *total && (!known || sum == *total),
                "billing lanes overlap or do not partition the total"
            );
        }
        Ok(())
    }
}

fn checked_add(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b)
        .filter(|v| *v <= MAX_D1_SAFE_INTEGER)
        .ok_or_else(|| anyhow::anyhow!("billing observation integer overflow"))
}

/// Control's separately pinned scope and exact closed UTC observation window.
/// Every projected row must match this identity; no account-wide/V1 traffic
/// can be silently folded into the enrollment.
pub(super) struct CollectionWindow {
    pub(super) scope: ObservationScope,
    pub(super) period: Period,
    pub(super) window_start_ms: u64,
    pub(super) window_end_ms: u64,
}

impl CollectionWindow {
    fn validate(&self, now_ms: u64) -> Result<()> {
        ensure!(
            self.scope.valid()
                && self.window_start_ms > 0
                && self.window_start_ms.is_multiple_of(DAY_MS)
                && self.window_end_ms.checked_sub(self.window_start_ms)
                    == Some(self.period.duration_ms())
                && self.window_end_ms <= now_ms
                && now_ms <= MAX_D1_SAFE_INTEGER,
            "invalid pinned shadow observation window"
        );
        Ok(())
    }

    fn validate_row(&self, row: &SourceWindow, now_ms: u64) -> Result<()> {
        ensure!(
            row.scope == self.scope
                && row.window_start_ms == self.window_start_ms
                && row.window_end_ms == self.window_end_ms
                && row.observed_at_ms >= self.window_end_ms
                && row.observed_at_ms <= now_ms,
            "billing or Analytics Engine observation scope/window differs"
        );
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceWindow {
    scope: ObservationScope,
    window_start_ms: u64,
    window_end_ms: u64,
    observed_at_ms: u64,
}

/// Closed projection of the read-only billing query results. The collector
/// normalizes each attributed resource to the 17 integral tariff units,
/// including daily *peak* byte-days, never the older byte-hours proxy.
/// Missing counters remain missing; no free allowance is subtracted.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BillingProjection {
    window: SourceWindow,
    #[serde(deserialize_with = "unique_map")]
    meters: MeterMap,
    #[serde(deserialize_with = "unique_map")]
    availability: BTreeMap<String, Availability>,
    lane_meters: Option<LaneMeters>,
}

/// Only the closed data projection survives parsing, never GraphQL error
/// strings, extension values, response metadata, request headers or a hash
/// of raw bytes which might contain credentials.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GraphQlResponse<T> {
    data: Option<T>,
    errors: Option<Vec<IgnoredAny>>,
    #[serde(rename = "extensions")]
    _extensions: Option<IgnoredAny>,
}

fn parse_json<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    ensure!(
        bytes.len() <= MAX_RESPONSE_BYTES,
        "billing observation response exceeds bound"
    );
    // Serde errors can echo attacker/provider-controlled field names and
    // values. Never attach the underlying error or the response body.
    serde_json::from_slice(bytes)
        .map_err(|_| anyhow::anyhow!("invalid closed billing observation response"))
}

fn graphql_data<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    let reply: GraphQlResponse<T> = parse_json(bytes)?;
    ensure!(
        reply.errors.is_none_or(|errors| errors.is_empty()),
        "billing query returned errors"
    );
    reply
        .data
        .ok_or_else(|| anyhow::anyhow!("billing query has no data"))
}

impl BillingProjection {
    fn parse(bytes: &[u8], expected: &CollectionWindow, now_ms: u64) -> Result<Self> {
        let mut value: Self = graphql_data(bytes)?;
        expected.validate_row(&value.window, now_ms)?;
        ensure!(
            valid_meters(&value.meters)
                && value
                    .availability
                    .keys()
                    .all(|name| METER_NAMES.contains(&name.as_str())),
            "invalid attributed billing counters"
        );
        for name in METER_NAMES {
            let status = value
                .availability
                .entry(name.to_owned())
                .or_insert(Availability::Unknown);
            ensure!(
                value.meters.contains_key(name) == (*status == Availability::Known),
                "billing availability conflicts with measured counter"
            );
        }
        if let Some(lanes) = &value.lane_meters {
            lanes.validate(&value.meters)?;
        }
        Ok(value)
    }
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Lane {
    Stage,
    Marker,
    Repair,
    AbandonedRetry,
    OrdinaryAndCoordination,
}

/// One disjoint lane's read-only Analytics Engine SQL aggregate. A
/// collector uses full window coverage and sampling weights before producing
/// these integral counters. Do not accept a truncated result, repeated row
/// or arbitrary sink label. Absent lanes cannot stand for observed zeroes.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AnalyticsRow {
    window: SourceWindow,
    lane: Lane,
    bytes_out: u64,
    http_429_count: u64,
    total_sink_requests: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AnalyticsResponse {
    data: Vec<AnalyticsRow>,
    rows: usize,
    rows_before_limit_at_least: Option<usize>,
    #[serde(rename = "meta")]
    _meta: Option<IgnoredAny>,
    errors: Option<Vec<IgnoredAny>>,
}

#[derive(Clone, Copy, Default, Serialize)]
struct Traffic {
    stage_bytes: u64,
    marker_bytes: u64,
    repair_bytes: u64,
    abandoned_retry_bytes: u64,
    http_429_count: u64,
    total_sink_requests: u64,
}

fn parse_analytics(
    bytes: &[u8],
    expected: &CollectionWindow,
    now_ms: u64,
) -> Result<(Option<Traffic>, Option<u64>)> {
    let reply: AnalyticsResponse = parse_json(bytes)?;
    ensure!(
        reply.errors.is_none_or(|errs| errs.is_empty())
            && reply.rows == reply.data.len()
            && reply.rows <= 5
            && reply
                .rows_before_limit_at_least
                .is_none_or(|count| count <= reply.rows),
        "Analytics Engine result is truncated or unsuccessful"
    );
    let mut seen = BTreeSet::new();
    let mut traffic = Traffic::default();
    let mut observed_at_ms = None::<u64>;
    for row in reply.data {
        expected.validate_row(&row.window, now_ms)?;
        ensure!(seen.insert(row.lane), "duplicate Analytics Engine lane");
        ensure!(
            row.bytes_out <= MAX_D1_SAFE_INTEGER
                && row.total_sink_requests <= MAX_D1_SAFE_INTEGER
                && row.http_429_count <= row.total_sink_requests,
            "invalid Analytics Engine counters"
        );
        observed_at_ms = Some(observed_at_ms.map_or(row.window.observed_at_ms, |t| {
            t.min(row.window.observed_at_ms)
        }));
        traffic.total_sink_requests =
            checked_add(traffic.total_sink_requests, row.total_sink_requests)?;
        traffic.http_429_count = checked_add(traffic.http_429_count, row.http_429_count)?;
        match row.lane {
            Lane::Stage => traffic.stage_bytes = row.bytes_out,
            Lane::Marker => traffic.marker_bytes = row.bytes_out,
            Lane::Repair => traffic.repair_bytes = row.bytes_out,
            Lane::AbandonedRetry => traffic.abandoned_retry_bytes = row.bytes_out,
            Lane::OrdinaryAndCoordination => {} // not the useful final-copy denominator
        }
    }
    Ok(((seen.len() == 5).then_some(traffic), observed_at_ms))
}

/// The same closed field order and sorted maps as Control's
/// `cf_v2_meter_ingest::BillingSample` canonical wire.
#[derive(Serialize)]
struct BillingSample {
    schema: &'static str,
    scope: ObservationScope,
    period: Period,
    window_start_ms: u64,
    window_end_ms: u64,
    observed_at_ms: u64,
    meters: MeterMap,
    availability: BTreeMap<String, Availability>,
    lane_meters: Option<LaneMeters>,
    traffic: Option<Traffic>,
}

#[derive(Serialize)]
pub(super) struct CanonicalSample {
    pub(super) sample_sha256_hex: String,
    sample: BillingSample,
}

/// Construct a canonical secret-free sample from independently scoped
/// read-only observations. It contains no useful-byte override, caller
/// complete bit or arbitrary price. Control derives all of those from D1
/// accepted evidence and the pinned tariff.
pub(super) fn canonical_sample(
    billing_response: &[u8],
    analytics_response: Option<&[u8]>,
    expected: &CollectionWindow,
    now_ms: u64,
) -> Result<CanonicalSample> {
    expected.validate(now_ms)?;
    let billing = BillingProjection::parse(billing_response, expected, now_ms)?;
    let (traffic, analytics_time) = analytics_response.map_or(Ok((None, None)), |bytes| {
        parse_analytics(bytes, expected, now_ms)
    })?;
    let observed_at_ms = analytics_time.map_or(billing.window.observed_at_ms, |time| {
        time.min(billing.window.observed_at_ms)
    });
    let sample = BillingSample {
        schema: SCHEMA,
        scope: expected.scope.clone(),
        period: expected.period,
        window_start_ms: expected.window_start_ms,
        window_end_ms: expected.window_end_ms,
        observed_at_ms,
        meters: billing.meters,
        availability: billing.availability,
        lane_meters: billing.lane_meters,
        traffic,
    };
    let sample_sha256_hex = hex::encode(Sha256::digest(serde_json::to_vec(&sample)?));
    Ok(CanonicalSample {
        sample_sha256_hex,
        sample,
    })
}

/// A separately pinned, account-wide allowance projection, never the
/// dedicated shadow dataset's bill. Missing usage/allowance counters stay
/// unknown. Exhausted but known allowance is a measured zero, not missing.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HeadroomProjection {
    campaign_id: String,
    account_scope_sha256_hex: String,
    observed_at_ms: u64,
    expires_at_ms: u64,
    account_wide: bool,
    #[serde(deserialize_with = "unique_map")]
    used: MeterMap,
    #[serde(deserialize_with = "unique_map")]
    allowance: MeterMap,
}

#[derive(Serialize)]
pub(super) struct AccountHeadroom {
    campaign_id: String,
    account_scope_sha256_hex: String,
    observed_at_ms: u64,
    expires_at_ms: u64,
    account_wide: bool,
    remaining: MeterMap,
}

pub(super) fn canonical_headroom(
    response: &[u8],
    expected_campaign_id: &str,
    expected_account_scope_digest: &str,
    now_ms: u64,
) -> Result<AccountHeadroom> {
    let source: HeadroomProjection = graphql_data(response)?;
    ensure!(
        source.campaign_id == expected_campaign_id
            && valid_identity(expected_campaign_id)
            && source.account_scope_sha256_hex == expected_account_scope_digest
            && super::v2_generation::valid_digest(expected_account_scope_digest)
            && source.observed_at_ms > 0
            && source.observed_at_ms <= now_ms
            && source.expires_at_ms > source.observed_at_ms
            && source.expires_at_ms - source.observed_at_ms <= DAY_MS
            && source.expires_at_ms <= MAX_D1_SAFE_INTEGER
            && valid_meters(&source.used)
            && valid_meters(&source.allowance),
        "invalid account-wide headroom observation"
    );
    let remaining = source
        .allowance
        .iter()
        .filter_map(|(meter, limit)| {
            source
                .used
                .get(meter)
                .map(|used| (meter.clone(), limit.saturating_sub(*used)))
        })
        .collect();
    Ok(AccountHeadroom {
        campaign_id: expected_campaign_id.to_owned(),
        account_scope_sha256_hex: expected_account_scope_digest.to_owned(),
        observed_at_ms: source.observed_at_ms,
        expires_at_ms: source.expires_at_ms,
        account_wide: source.account_wide,
        remaining,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn window() -> CollectionWindow {
        CollectionWindow {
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
        }
    }

    fn source_window(w: &CollectionWindow) -> SourceWindow {
        SourceWindow {
            scope: w.scope.clone(),
            window_start_ms: w.window_start_ms,
            window_end_ms: w.window_end_ms,
            observed_at_ms: w.window_end_ms + 1000,
        }
    }

    fn meters(value: u64) -> MeterMap {
        METER_NAMES
            .into_iter()
            .map(|name| (name.to_owned(), value))
            .collect()
    }

    fn billing(w: &CollectionWindow) -> Value {
        json!({"data":BillingProjection{window:source_window(w),meters:meters(1),
            availability:METER_NAMES.into_iter().map(|name|(name.to_owned(),Availability::Known)).collect(),
            lane_meters:Some(LaneMeters{stage:meters(0),marker:meters(0),repair:meters(0),
                abandoned_retry:meters(0),ordinary_and_coordination:meters(1)})}})
    }

    fn analytics(w: &CollectionWindow) -> Value {
        let rows = [
            (Lane::Stage, 10, 0, 1),
            (Lane::Marker, 20, 0, 1),
            (Lane::Repair, 30, 0, 1),
            (Lane::AbandonedRetry, 40, 1, 1),
            (Lane::OrdinaryAndCoordination, 50, 0, 6),
        ]
        .map(
            |(lane, bytes_out, http_429_count, total_sink_requests)| AnalyticsRow {
                window: source_window(w),
                lane,
                bytes_out,
                http_429_count,
                total_sink_requests,
            },
        );
        json!({"data":rows,"rows":5,"rows_before_limit_at_least":5})
    }

    #[test]
    fn canonical_sample_is_closed_and_independent_of_response_metadata_and_order() {
        let w = window();
        let now = w.window_end_ms + 1000;
        let mut billing = billing(&w);
        let mut analytics = analytics(&w);
        let first = canonical_sample(
            &serde_json::to_vec(&billing).unwrap(),
            Some(&serde_json::to_vec(&analytics).unwrap()),
            &w,
            now,
        )
        .unwrap();
        billing["extensions"] = json!({"provider_detail":"not observation evidence"});
        analytics["meta"] = json!([{"name":"discarded metadata"}]);
        analytics["data"].as_array_mut().unwrap().reverse();
        let second = canonical_sample(
            &serde_json::to_vec_pretty(&billing).unwrap(),
            Some(&serde_json::to_vec(&analytics).unwrap()),
            &w,
            now,
        )
        .unwrap();
        assert_eq!(first.sample_sha256_hex, second.sample_sha256_hex);
        // Same canonical sample fixture in CW/src/cf_v2_meter_ingest.rs.
        assert_eq!(
            second.sample_sha256_hex,
            "aecfa9f0d7cd951263bcd0037636b39b5d3181dc4f98c8bc1de658e144176e99"
        );
        let evidence = serde_json::to_string(&second).unwrap();
        assert!(!evidence.contains("provider_detail") && !evidence.contains("discarded metadata"));
        assert!(!evidence.contains("useful_verified_encoded_bytes"));
        assert_eq!(second.sample.traffic.unwrap().abandoned_retry_bytes, 40);
        assert_eq!(second.sample.traffic.unwrap().total_sink_requests, 10);
    }

    #[derive(Deserialize)]
    struct StrictMeters(#[serde(deserialize_with = "unique_map")] MeterMap);

    #[test]
    fn partial_and_duplicate_observations_are_not_fabricated_zeroes() {
        let w = window();
        let now = w.window_end_ms + 1000;
        let mut billing = billing(&w);
        billing["data"]["meters"]
            .as_object_mut()
            .unwrap()
            .remove("queue_ops");
        billing["data"]["availability"]
            .as_object_mut()
            .unwrap()
            .remove("queue_ops");
        billing["data"]["lane_meters"] = Value::Null;
        let sample =
            canonical_sample(&serde_json::to_vec(&billing).unwrap(), None, &w, now).unwrap();
        assert!(!sample.sample.meters.contains_key("queue_ops"));
        assert!(sample.sample.availability.get("queue_ops") == Some(&Availability::Unknown));
        assert!(sample.sample.traffic.is_none());

        let mut analytics = analytics(&w);
        analytics["data"][1] = analytics["data"][0].clone();
        assert!(
            canonical_sample(
                &serde_json::to_vec(&billing).unwrap(),
                Some(&serde_json::to_vec(&analytics).unwrap()),
                &w,
                now
            )
            .is_err()
        );
        let duplicate = r#"{"worker_requests":1,"worker_requests":2}"#;

        assert!(serde_json::from_str::<StrictMeters>(duplicate).is_err());
    }

    #[test]
    fn invalid_scope_values_and_error_payloads_never_become_evidence() {
        let w = window();
        let now = w.window_end_ms + 1000;
        let mut value = billing(&w);
        value["errors"] = json!([{"message":"provider diagnostic must not escape"}]);
        let err = canonical_sample(&serde_json::to_vec(&value).unwrap(), None, &w, now)
            .err()
            .unwrap();
        assert_eq!(err.to_string(), "billing query returned errors");
        value.as_object_mut().unwrap().remove("errors");
        value["data"]["unexpected_field"] = json!("diagnostic value");
        let err = canonical_sample(&serde_json::to_vec(&value).unwrap(), None, &w, now)
            .err()
            .unwrap();
        assert_eq!(
            err.to_string(),
            "invalid closed billing observation response"
        );
        value["data"]
            .as_object_mut()
            .unwrap()
            .remove("unexpected_field");
        value["data"]["window"]["scope"]["profile_digest_hex"] = json!("e".repeat(64));
        assert!(canonical_sample(&serde_json::to_vec(&value).unwrap(), None, &w, now).is_err());
    }

    #[test]
    fn account_headroom_requires_exact_pinned_account_and_does_not_credit_missing_meters() {
        let mut value = json!({"data":{"campaign_id":"campaign","account_scope_sha256_hex":"e".repeat(64),
            "observed_at_ms":100,"expires_at_ms":200,"account_wide":true,"used":meters(2),"allowance":meters(1)}});
        value["data"]["used"]
            .as_object_mut()
            .unwrap()
            .remove("d1_rows_read");
        let headroom = canonical_headroom(
            &serde_json::to_vec(&value).unwrap(),
            "campaign",
            &"e".repeat(64),
            100,
        )
        .unwrap();
        assert_eq!(headroom.remaining.get("worker_cpu_ms"), Some(&0));
        assert!(!headroom.remaining.contains_key("d1_rows_read"));
        assert!(
            canonical_headroom(
                &serde_json::to_vec(&value).unwrap(),
                "campaign",
                &"f".repeat(64),
                100
            )
            .is_err()
        );
    }
}
