//! Status report read by Control.

use crate::config::Config;
use crate::run::{CHECK_INTERVAL_MS, now};
use crate::store::Store;
use serde::{Deserialize, Serialize};
use worker::Env;

const HOUR_MS: u64 = 3_600_000;
const DAY_MS: u64 = 24 * HOUR_MS;

/// One active alert condition. `kind` is one of the four alerts in the spec.
#[derive(Debug, Serialize)]
pub struct Alert {
    pub kind: &'static str,
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct Status {
    pub schema: &'static str,
    pub enabled: bool,
    pub last_finished_at_ms: Option<u64>,
    pub last_error: Option<String>,
    pub google_usage_bytes: Option<u64>,
    pub google_limit_bytes: Option<u64>,
    pub alerts: Vec<Alert>,
}

#[derive(Deserialize)]
struct StateRow {
    enabled_at_ms: Option<u64>,
    last_finished_at_ms: Option<u64>,
    last_error: Option<String>,
    google_usage_bytes: Option<u64>,
    google_limit_bytes: Option<u64>,
    google_error: Option<String>,
}

#[derive(Deserialize)]
struct Detail {
    detail: String,
}

const OVERDUE: &str = "offsite_backup_overdue";
const FAILED: &str = "offsite_verification_failed";

/// Conditions that depend on stored rows. Each query returns at most one row.
/// D1 allows few terms in a compound query, so they are separate. `CROSS JOIN`
/// makes `SQLite` start with the few recent bundles.
#[expect(clippy::too_many_lines, reason = "a flat list of SQL conditions")]
fn conditions(now: u64, enabled_at: u64) -> Vec<(&'static str, String)> {
    let day_ago = now.saturating_sub(DAY_MS);
    let overdue = now.saturating_sub(36 * HOUR_MS);
    let long_ago = now.saturating_sub(14 * DAY_MS);
    let unchecked = now.saturating_sub(CHECK_INTERVAL_MS + 7 * DAY_MS);
    vec![
        (
            OVERDUE,
            format!(
                "SELECT 'segment ' || stream_id || '/' || segment_name || ' is not backed up: '
                        || COALESCE(last_error, source) AS detail
                   FROM segments
                  WHERE source = 'raw' AND bundle_sequence IS NULL
                    AND recorded_at_ms < {overdue} AND available_at_ms < {overdue} LIMIT 1"
            ),
        ),
        (
            OVERDUE,
            // A segment waits up to 24 h for its bundle, so 12 h remain.
            format!(
                "SELECT 'bundle ' || stream_id || '/' || sequence || ' is not verified: '
                        || COALESCE(last_error, 'waiting') AS detail
                   FROM bundles
                  WHERE state = 'pending' AND verified_at_ms IS NULL
                    AND created_at_ms < {} LIMIT 1",
                now.saturating_sub(12 * HOUR_MS)
            ),
        ),
        (
            OVERDUE,
            "SELECT 'segment ' || stream_id || '/' || segment_name || ' cannot be bundled: '
                    || last_error AS detail
               FROM segments
              WHERE source = 'unusable' AND bundle_sequence IS NULL LIMIT 1"
                .to_owned(),
        ),
        (
            OVERDUE,
            format!(
                "SELECT 'new segment ' || stream_id || '/' || segment_name || ' is in no bucket'
                        AS detail
                   FROM segments
                  WHERE source = 'absent' AND bundle_sequence IS NULL
                    AND recorded_at_ms >= {enabled_at} LIMIT 1"
            ),
        ),
        (
            OVERDUE,
            format!(
                "SELECT 'backfilled segments wait for two weeks, or none was verified for a day' AS detail
                   FROM segments
                  WHERE source = 'backfill' AND bundle_sequence IS NULL
                    AND available_at_ms < {day_ago}
                    AND (available_at_ms < {long_ago} OR NOT EXISTS (
                            SELECT 1 FROM bundles CROSS JOIN segments AS member
                                ON member.stream_id = bundles.stream_id
                               AND member.bundle_sequence = bundles.sequence
                             WHERE bundles.state = 'verified'
                               AND bundles.checked_at_ms > {day_ago}
                               AND bundles.verified_at_ms > {day_ago}
                               AND member.source = 'backfill'))
                  LIMIT 1"
            ),
        ),
        (
            OVERDUE,
            format!(
                "SELECT 'import of ' || stream_id || ' is incomplete or overdue' AS detail
                   FROM streams
                  WHERE COALESCE(scan_completed_at_ms, {enabled_at}) < {day_ago}
                     OR count_mismatch_since_ms < {day_ago} LIMIT 1"
            ),
        ),
        (
            FAILED,
            // Kept for an hour after the repair, so that Control sees it.
            format!(
                "SELECT 'Google file of bundle ' || stream_id || '/' || sequence
                        || ' was lost or damaged: ' || damage
                        || CASE state WHEN 'verified' THEN '; rebuilt' ELSE '; not rebuilt' END
                        AS detail
                   FROM bundles
                  WHERE damaged_at_ms IS NOT NULL
                    AND (damaged_at_ms > {} OR state = 'pending') LIMIT 1",
                now.saturating_sub(HOUR_MS)
            ),
        ),
        (
            FAILED,
            "SELECT 'bundle ' || stream_id || '/' || sequence || ' failed ' || failures
                    || ' times: ' || COALESCE(last_error, 'unknown') AS detail
               FROM bundles WHERE failures >= 5 LIMIT 1"
                .to_owned(),
        ),
        (
            FAILED,
            "SELECT 'segment ' || stream_id || '/' || segment_name || ' failed ' || failures
                    || ' times: ' || COALESCE(last_error, 'unknown') AS detail
               FROM segments WHERE failures >= 5 LIMIT 1"
                .to_owned(),
        ),
        (
            FAILED,
            format!(
                "SELECT 're-read of bundle ' || stream_id || '/' || sequence || ' is overdue'
                        AS detail
                   FROM bundles
                  WHERE state = 'verified' AND checked_at_ms < {unchecked} LIMIT 1"
            ),
        ),
    ]
}

pub async fn status(env: &Env) -> Result<Status, String> {
    let config = Config::load(env);
    let enabled = config.as_ref().is_ok_and(|config| config.enabled);
    let store = Store::open(env, String::new()).map_err(|error| error.to_string())?;
    let state = store
        .rows::<StateRow>("SELECT * FROM worker_state", &[])
        .await
        .map_err(|error| error.to_string())?
        .into_iter()
        .next()
        .ok_or("worker_state_missing")?;
    let now = now();
    let mut alerts = Vec::new();
    if let Err(error) = &config {
        alerts.push(Alert {
            kind: "offsite_worker_stalled",
            detail: error.clone(),
        });
    }
    if enabled {
        if state.enabled_at_ms.is_none() {
            store
                .note_enabled(now)
                .await
                .map_err(|error| error.to_string())?;
        }
        let since = state.enabled_at_ms.unwrap_or(now);
        if state.last_finished_at_ms.unwrap_or(since) + HOUR_MS < now {
            alerts.push(Alert {
                kind: "offsite_worker_stalled",
                detail: format!(
                    "no run finished for an hour: {}",
                    state.last_error.as_deref().unwrap_or("unknown")
                ),
            });
        }
        if let Some(error) = &state.google_error {
            alerts.push(Alert {
                kind: "offsite_google_unavailable",
                detail: error.clone(),
            });
        }
        if let (Some(usage), Some(limit)) = (state.google_usage_bytes, state.google_limit_bytes)
            && usage >= limit / 10 * 9
        {
            alerts.push(Alert {
                kind: "offsite_google_unavailable",
                detail: "Google storage is above 90 percent".to_owned(),
            });
        }
        for (kind, query) in conditions(now, since) {
            let rows: Vec<Detail> = store
                .rows(&query, &[])
                .await
                .map_err(|error| error.to_string())?;
            alerts.extend(rows.into_iter().map(|row| Alert {
                kind,
                detail: row.detail,
            }));
        }
    }
    Ok(Status {
        schema: "carrack-offsite-status/v1",
        enabled,
        last_finished_at_ms: state.last_finished_at_ms,
        last_error: state.last_error,
        google_usage_bytes: state.google_usage_bytes,
        google_limit_bytes: state.google_limit_bytes,
        alerts,
    })
}
