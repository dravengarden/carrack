//! Bounded, reviewable historical extraction plans for the public Solana dataset.

use crate::source::{PUMP_AMM_PROGRAM_ID, PUMP_PROGRAM_ID};
use chrono::NaiveDate;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Schema identity for one Pump.fun `BigQuery` export plan.
pub const BIGQUERY_EXPORT_PLAN_SCHEMA: &str = "carrack-pumpfun-bigquery-export-plan/v1";
/// Community-maintained Solana transaction table exposed by Google `BigQuery`.
pub const BIGQUERY_TRANSACTIONS_TABLE: &str =
    "bigquery-public-data.crypto_solana_mainnet_us.Transactions";
/// Maximum date span accepted by one independently reviewed export.
pub const MAX_EXPORT_DAYS: i64 = 31;

/// Compact provider-owned request for an immutable Parquet export.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BigQueryExportPlan {
    /// Plan schema identity.
    pub schema: String,
    /// Inclusive UTC calendar date.
    pub date_start: String,
    /// Exclusive UTC calendar date.
    pub date_end: String,
    /// GCS wildcard destination such as `gs://bucket/prefix/part-*.parquet`.
    pub destination_uri: String,
    /// Whether post-graduation `PumpSwap` transactions are included.
    pub include_pump_amm: bool,
}

/// Invalid or unsafe historical extraction input.
#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum HistoricalPlanError {
    /// The plan cannot be rendered without changing its intended scope.
    #[error("invalid Pump.fun BigQuery export plan: {0}")]
    Invalid(String),
}

/// Renders bounded Standard SQL without issuing a Google Cloud request.
///
/// The caller must perform a `BigQuery` dry run, review bytes processed and
/// current table metadata, and then execute the exact accepted SQL. Carrack
/// deliberately keeps Google identity and billing-project authority outside
/// this provider-owned semantic planner.
///
/// # Errors
///
/// Returns an error for an unsupported schema, malformed or excessive date
/// range, or a destination that is not one safe GCS Parquet wildcard.
pub fn render_bigquery_export_sql(
    plan: &BigQueryExportPlan,
) -> Result<String, HistoricalPlanError> {
    if plan.schema != BIGQUERY_EXPORT_PLAN_SCHEMA {
        return Err(HistoricalPlanError::Invalid(format!(
            "unsupported schema {:?}; expected {BIGQUERY_EXPORT_PLAN_SCHEMA:?}",
            plan.schema
        )));
    }
    let start = parse_date("date_start", &plan.date_start)?;
    let end = parse_date("date_end", &plan.date_end)?;
    let days = end.signed_duration_since(start).num_days();
    if !(1..=MAX_EXPORT_DAYS).contains(&days) {
        return Err(HistoricalPlanError::Invalid(format!(
            "date range must contain between 1 and {MAX_EXPORT_DAYS} days"
        )));
    }
    validate_destination(&plan.destination_uri)?;

    let program_filter = if plan.include_pump_amm {
        format!("'{PUMP_PROGRAM_ID}', '{PUMP_AMM_PROGRAM_ID}'")
    } else {
        format!("'{PUMP_PROGRAM_ID}'")
    };
    Ok(format!(
        "EXPORT DATA OPTIONS (\n\
           uri = '{destination}',\n\
           format = 'PARQUET',\n\
           overwrite = false\n\
         ) AS\n\
         SELECT\n\
           block_slot,\n\
           block_hash,\n\
           block_timestamp,\n\
           signature,\n\
           `index` AS transaction_index,\n\
           fee,\n\
           compute_units_consumed,\n\
           accounts,\n\
           log_messages,\n\
           balance_changes,\n\
           pre_token_balances,\n\
           post_token_balances\n\
         FROM `{table}`\n\
         WHERE block_timestamp >= TIMESTAMP('{start}T00:00:00Z')\n\
           AND block_timestamp < TIMESTAMP('{end}T00:00:00Z')\n\
           AND status = 'Success'\n\
           AND EXISTS (\n\
             SELECT 1\n\
             FROM UNNEST(accounts) AS account\n\
             WHERE account.pubkey IN ({program_filter})\n\
           )\n\
           AND EXISTS (\n\
             SELECT 1\n\
             FROM UNNEST(log_messages) AS log_message\n\
             WHERE STARTS_WITH(log_message, 'Program data: ')\n\
           );\n",
        destination = plan.destination_uri,
        table = BIGQUERY_TRANSACTIONS_TABLE,
    ))
}

/// Returns a cheap recency probe to run before accepting a historical export.
#[must_use]
pub fn bigquery_freshness_probe_sql() -> String {
    format!(
        "SELECT MAX(block_timestamp) AS latest_block_timestamp\n\
         FROM `{BIGQUERY_TRANSACTIONS_TABLE}`\n\
         WHERE block_timestamp >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 7 DAY);\n"
    )
}

fn parse_date(field: &str, value: &str) -> Result<NaiveDate, HistoricalPlanError> {
    NaiveDate::parse_from_str(value, "%Y-%m-%d").map_err(|error| {
        HistoricalPlanError::Invalid(format!("{field} must be YYYY-MM-DD: {error}"))
    })
}

fn validate_destination(destination: &str) -> Result<(), HistoricalPlanError> {
    let wildcard_count = destination.bytes().filter(|byte| *byte == b'*').count();
    let repeated_separator = destination
        .strip_prefix("gs://")
        .is_some_and(|remainder| remainder.contains("//"));
    let unsafe_character = destination
        .chars()
        .any(|character| character.is_whitespace() || matches!(character, '\'' | '\\'));
    if !destination.starts_with("gs://")
        || destination.len() > 1_024
        || wildcard_count != 1
        || unsafe_character
        || !destination.ends_with(".parquet")
        || repeated_separator
    {
        return Err(HistoricalPlanError::Invalid(
            "destination_uri must be one safe gs:// wildcard ending in .parquet".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        BIGQUERY_EXPORT_PLAN_SCHEMA, BIGQUERY_TRANSACTIONS_TABLE, BigQueryExportPlan,
        bigquery_freshness_probe_sql, render_bigquery_export_sql,
    };
    use crate::source::{PUMP_AMM_PROGRAM_ID, PUMP_PROGRAM_ID};

    fn plan() -> BigQueryExportPlan {
        BigQueryExportPlan {
            schema: BIGQUERY_EXPORT_PLAN_SCHEMA.to_owned(),
            date_start: "2026-06-01".to_owned(),
            date_end: "2026-06-08".to_owned(),
            destination_uri: "gs://research/pumpfun/date=2026-06/part-*.parquet".to_owned(),
            include_pump_amm: false,
        }
    }

    #[test]
    fn renders_date_bounded_successful_event_export() {
        let sql = render_bigquery_export_sql(&plan()).expect("valid plan");
        assert!(sql.contains(BIGQUERY_TRANSACTIONS_TABLE));
        assert!(sql.contains("status = 'Success'"));
        assert!(sql.contains("STARTS_WITH(log_message, 'Program data: ')"));
        assert!(sql.contains(PUMP_PROGRAM_ID));
        assert!(!sql.contains(PUMP_AMM_PROGRAM_ID));
        assert!(sql.contains("overwrite = false"));
    }

    #[test]
    fn pump_swap_membership_is_explicit() {
        let sql = render_bigquery_export_sql(&BigQueryExportPlan {
            include_pump_amm: true,
            ..plan()
        })
        .expect("valid plan");
        assert!(sql.contains(PUMP_PROGRAM_ID));
        assert!(sql.contains(PUMP_AMM_PROGRAM_ID));
    }

    #[test]
    fn rejects_unbounded_or_injectable_plans() {
        for invalid in [
            BigQueryExportPlan {
                date_end: "2026-08-01".to_owned(),
                ..plan()
            },
            BigQueryExportPlan {
                destination_uri: "gs://bucket/part-*'.parquet".to_owned(),
                ..plan()
            },
            BigQueryExportPlan {
                destination_uri: "s3://bucket/part-*.parquet".to_owned(),
                ..plan()
            },
        ] {
            assert!(render_bigquery_export_sql(&invalid).is_err());
        }
    }

    #[test]
    fn freshness_probe_is_source_pinned_and_time_bounded() {
        let sql = bigquery_freshness_probe_sql();
        assert!(sql.contains(BIGQUERY_TRANSACTIONS_TABLE));
        assert!(sql.contains("INTERVAL 7 DAY"));
    }
}
