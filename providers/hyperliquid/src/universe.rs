//! Point-in-time Hyperliquid market availability evidence.

use chrono::{DateTime, FixedOffset, NaiveDate};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

/// Schema identity for provider-owned daily market availability.
pub const MARKET_AVAILABILITY_SCHEMA: &str = "carrack-hyperliquid-market-availability/v1";

/// Whether the official minute observations cover the declared UTC day.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum MinuteGridStatus {
    /// Every minute in the UTC day is present exactly once.
    Complete,
    /// At least one UTC minute is absent.
    Partial,
}

/// Lifecycle semantics deliberately unavailable from asset-context rows.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum LifecycleStatus {
    /// No authoritative listing or delisting event is bound.
    Unknown,
}

/// One market's observations from one exact official daily artifact.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DailyMarketAvailability {
    /// UTC calendar date.
    pub date: String,
    /// Provider market identity as observed in the source.
    pub market_id: String,
    /// Earliest official observation in this daily artifact.
    pub first_observed_at: String,
    /// Latest official observation in this daily artifact.
    pub last_observed_at: String,
    /// Number of unique observed UTC minutes.
    pub observed_minute_count: u16,
    /// Complete or partial daily minute grid.
    pub minute_grid_status: MinuteGridStatus,
    /// Always unknown until separate authoritative lifecycle evidence exists.
    pub lifecycle_status: LifecycleStatus,
    /// SHA-256 of the exact official asset-context artifact.
    pub source_artifact_sha256: String,
}

/// Immutable provider evidence for one generation.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MarketAvailabilityEvidence {
    /// Evidence schema identity.
    pub schema: String,
    /// Exact Carrack generation identity.
    pub generation_id: String,
    /// Information cutoff inherited from the generation.
    pub knowledge_cutoff: String,
    /// Canonically ordered daily market observations.
    pub markets: Vec<DailyMarketAvailability>,
}

/// Invalid market availability evidence.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
#[error("invalid Hyperliquid market availability evidence: {0}")]
pub struct AvailabilityError(String);

/// Validates and canonicalizes provider-produced market availability.
///
/// # Errors
///
/// Returns an error for malformed identities, timestamps, digests, duplicate
/// coordinates, inconsistent minute-grid claims, or non-UTC-day bounds.
pub fn build_market_availability(
    generation_id: String,
    knowledge_cutoff: String,
    mut markets: Vec<DailyMarketAvailability>,
) -> Result<MarketAvailabilityEvidence, AvailabilityError> {
    if generation_id.is_empty() {
        return Err(invalid("generation_id must be non-empty"));
    }
    parse_utc("knowledge_cutoff", &knowledge_cutoff)?;
    markets
        .sort_by(|left, right| (&left.date, &left.market_id).cmp(&(&right.date, &right.market_id)));
    let mut coordinates = BTreeSet::new();
    for market in &markets {
        validate_market(market)?;
        if !coordinates.insert((&market.date, &market.market_id)) {
            return Err(invalid("date and market_id coordinates must be unique"));
        }
    }
    if markets.is_empty() {
        return Err(invalid("markets must be non-empty"));
    }
    Ok(MarketAvailabilityEvidence {
        schema: MARKET_AVAILABILITY_SCHEMA.to_owned(),
        generation_id,
        knowledge_cutoff,
        markets,
    })
}

fn validate_market(market: &DailyMarketAvailability) -> Result<(), AvailabilityError> {
    let date = NaiveDate::parse_from_str(&market.date, "%Y-%m-%d")
        .map_err(|error| invalid(format!("date is invalid: {error}")))?;
    if market.market_id.is_empty() || market.market_id.chars().any(char::is_whitespace) {
        return Err(invalid("market_id must be non-empty without whitespace"));
    }
    if market.source_artifact_sha256.len() != 64
        || !market
            .source_artifact_sha256
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(invalid("source_artifact_sha256 must be lowercase SHA-256"));
    }
    let first = parse_utc("first_observed_at", &market.first_observed_at)?;
    let last = parse_utc("last_observed_at", &market.last_observed_at)?;
    let day_start = date
        .and_hms_opt(0, 0, 0)
        .expect("midnight is valid")
        .and_utc()
        .fixed_offset();
    let day_end = date
        .succ_opt()
        .expect("validated date has a successor")
        .and_hms_opt(0, 0, 0)
        .expect("midnight is valid")
        .and_utc()
        .fixed_offset();
    if first < day_start
        || last >= day_end
        || first > last
        || first.timestamp_subsec_nanos() != 0
        || last.timestamp_subsec_nanos() != 0
    {
        return Err(invalid(
            "observation bounds must be ordered whole UTC seconds within date",
        ));
    }
    if market.observed_minute_count == 0 || market.observed_minute_count > 1_440 {
        return Err(invalid("observed_minute_count must be within 1..=1440"));
    }
    let complete = market.observed_minute_count == 1_440
        && first.timestamp() / 60 == day_start.timestamp() / 60
        && last.timestamp() / 60 == (day_end - chrono::Duration::minutes(1)).timestamp() / 60;
    if complete != (market.minute_grid_status == MinuteGridStatus::Complete) {
        return Err(invalid("minute_grid_status differs from observed bounds"));
    }
    Ok(())
}

fn parse_utc(field: &str, value: &str) -> Result<DateTime<FixedOffset>, AvailabilityError> {
    if !value.ends_with('Z') {
        return Err(invalid(format!("{field} must be UTC RFC 3339")));
    }
    DateTime::parse_from_rfc3339(value)
        .map_err(|error| invalid(format!("{field} is invalid: {error}")))
}

fn invalid(detail: impl Into<String>) -> AvailabilityError {
    AvailabilityError(detail.into())
}

#[cfg(test)]
mod tests {
    use super::{
        DailyMarketAvailability, LifecycleStatus, MinuteGridStatus, build_market_availability,
    };

    fn market(id: &str) -> DailyMarketAvailability {
        DailyMarketAvailability {
            date: "2026-06-13".to_owned(),
            market_id: id.to_owned(),
            first_observed_at: "2026-06-13T00:00:00Z".to_owned(),
            last_observed_at: "2026-06-13T23:59:00Z".to_owned(),
            observed_minute_count: 1_440,
            minute_grid_status: MinuteGridStatus::Complete,
            lifecycle_status: LifecycleStatus::Unknown,
            source_artifact_sha256: "a".repeat(64),
        }
    }

    #[test]
    fn canonicalizes_market_order_without_inventing_lifecycle() {
        let mut shifted = market("ETH");
        shifted.first_observed_at = "2026-06-13T00:00:31Z".to_owned();
        shifted.last_observed_at = "2026-06-13T23:59:31Z".to_owned();
        let evidence = build_market_availability(
            "generation-1".to_owned(),
            "2026-06-14T00:00:00Z".to_owned(),
            vec![shifted, market("BTC")],
        )
        .expect("evidence");
        assert_eq!(evidence.markets[0].market_id, "BTC");
        assert_eq!(
            evidence.markets[0].lifecycle_status,
            LifecycleStatus::Unknown
        );
    }

    #[test]
    fn partial_grid_must_not_claim_complete() {
        let mut partial = market("ETHFI");
        partial.first_observed_at = "2026-06-13T00:10:00Z".to_owned();
        partial.observed_minute_count = 1_430;
        assert!(
            build_market_availability(
                "generation-1".to_owned(),
                "2026-06-14T00:00:00Z".to_owned(),
                vec![partial],
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_duplicate_coordinates_and_noncanonical_digest() {
        assert!(
            build_market_availability(
                "generation-1".to_owned(),
                "2026-06-14T00:00:00Z".to_owned(),
                vec![market("ETH"), market("ETH")],
            )
            .is_err()
        );
        let mut uppercase = market("ETH");
        uppercase.source_artifact_sha256 = "A".repeat(64);
        assert!(
            build_market_availability(
                "generation-1".to_owned(),
                "2026-06-14T00:00:00Z".to_owned(),
                vec![uppercase],
            )
            .is_err()
        );
    }
}
