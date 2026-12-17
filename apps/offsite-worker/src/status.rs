//! Status report read by Control.

use crate::config::Config;
use crate::readonly::ObjectReader;
use crate::run::{CHECK_INTERVAL_MS, now};
use crate::store::Store;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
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
    pub sinks: Vec<SinkRow>,
    /// Objects of chosen datasets that are in no bundle yet, by where they are.
    pub waiting: BTreeMap<String, u64>,
    pub alerts: Vec<Alert>,
}

/// Last known condition of a sink.
#[derive(Debug, Deserialize, Serialize)]
pub struct SinkRow {
    sink_id: String,
    usage_bytes: Option<u64>,
    limit_bytes: Option<u64>,
    error: Option<String>,
}

#[derive(Deserialize)]
struct StateRow {
    enabled_at_ms: Option<u64>,
    last_finished_at_ms: Option<u64>,
    last_error: Option<String>,
    /// JSON list.
    problems: String,
}

#[derive(Deserialize)]
struct WaitingRow {
    source: String,
    count: u64,
}

#[derive(Deserialize)]
struct Detail {
    detail: String,
}

const STALLED: &str = "offsite_worker_stalled";
const OVERDUE: &str = "offsite_backup_overdue";
const FAILED: &str = "offsite_verification_failed";
/// The name predates other sinks. Control knows it.
const SINK: &str = "offsite_google_unavailable";

/// Conditions that depend on stored rows. Each query returns at most one row and
/// looks only at datasets and sinks that are chosen now. D1 allows few terms in a
/// compound query, so they are separate.
#[expect(clippy::too_many_lines, reason = "a flat list of SQL conditions")]
fn conditions(now: u64, enabled_at: u64, backfill_open: bool) -> Vec<(&'static str, String)> {
    const OWNER: &str = "dataset_id || rtrim('/' || stream_id, '/')";
    // `CROSS JOIN` makes `SQLite` start with the few matching rows.
    const OBJECTS: &str = "objects CROSS JOIN streams USING (stream)";
    const COPIES: &str = "bundle_copies AS copy CROSS JOIN streams USING (stream)";
    const CHOSEN: &str = "sink_id IN (SELECT value FROM json_each(streams.sinks))";
    // Old objects may wait for Hawk only while there is a backfill bucket.
    let expected_since = if backfill_open { enabled_at } else { 0 };
    let day_ago = now.saturating_sub(DAY_MS);
    let overdue = now.saturating_sub(36 * HOUR_MS);
    let long_ago = now.saturating_sub(14 * DAY_MS);
    let unchecked = now.saturating_sub(CHECK_INTERVAL_MS + 7 * DAY_MS);
    let bundle = format!("'bundle ' || {OWNER} || '/' || sequence || ' in ' || sink_id");
    let object = format!("'object ' || {OWNER} || '/' || name");
    vec![
        (
            OVERDUE,
            format!(
                "SELECT {object} || ' is not backed up: ' || COALESCE(last_error, source) AS detail
                   FROM {OBJECTS}
                  WHERE source = 'raw' AND bundle_sequence IS NULL AND sinks <> '[]'
                    AND discovered_at_ms < {overdue} AND available_at_ms < {overdue} LIMIT 1"
            ),
        ),
        (
            OVERDUE,
            // An object waits up to 24 h for its bundle, so 12 h remain.
            format!(
                "SELECT {bundle} || ' is not verified: ' || COALESCE(last_error, 'waiting')
                        AS detail
                   FROM {COPIES}
                  WHERE state = 'pending' AND verified_at_ms IS NULL AND {CHOSEN}
                    AND created_at_ms < {} LIMIT 1",
                now.saturating_sub(12 * HOUR_MS)
            ),
        ),
        (
            OVERDUE,
            format!(
                "SELECT {object} || ' cannot be bundled: ' || last_error AS detail
                   FROM {OBJECTS}
                  WHERE source = 'unusable' AND bundle_sequence IS NULL AND sinks <> '[]'
                  LIMIT 1"
            ),
        ),
        (
            OVERDUE,
            format!(
                "SELECT {object} || ' is in no bucket: ' || COALESCE(last_error, 'unknown') AS detail
                   FROM {OBJECTS}
                  WHERE source = 'absent' AND bundle_sequence IS NULL AND sinks <> '[]'
                    AND (discovered_at_ms >= {expected_since} OR last_error = 'object_damaged')
                  LIMIT 1"
            ),
        ),
        (
            OVERDUE,
            format!(
                "SELECT 'backfilled objects wait for two weeks, or none was verified for a day'
                        AS detail
                   FROM {OBJECTS}
                  WHERE source = 'backfill' AND bundle_sequence IS NULL AND sinks <> '[]'
                    AND available_at_ms < {day_ago}
                    AND (available_at_ms < {long_ago} OR NOT EXISTS (
                            SELECT 1 FROM bundle_copies AS copy CROSS JOIN objects AS member
                                ON member.stream = copy.stream
                               AND member.bundle_sequence = copy.sequence
                             WHERE copy.state = 'verified'
                               AND copy.checked_at_ms > {day_ago}
                               AND copy.verified_at_ms > {day_ago}
                               AND member.source = 'backfill'))
                  LIMIT 1"
            ),
        ),
        (
            OVERDUE,
            format!(
                "SELECT 'import of ' || {OWNER} || ' is incomplete or overdue' AS detail
                   FROM streams
                  WHERE sinks <> '[]'
                    AND (COALESCE(scan_completed_at_ms, {enabled_at}) < {day_ago}
                         OR count_mismatch_since_ms < {day_ago}) LIMIT 1"
            ),
        ),
        (
            FAILED,
            // Kept for an hour after the repair, so that Control sees it.
            format!(
                "SELECT {bundle} || ' was lost or damaged: ' || damage
                        || CASE state WHEN 'pending' THEN '; not rebuilt' ELSE '; rebuilt' END
                        AS detail
                   FROM {COPIES}
                  WHERE damaged_at_ms IS NOT NULL AND {CHOSEN}
                    AND (damaged_at_ms > {} OR state = 'pending') LIMIT 1",
                now.saturating_sub(HOUR_MS)
            ),
        ),
        (
            FAILED,
            format!(
                "SELECT {bundle} || ' failed ' || failures || ' times: '
                        || COALESCE(last_error, 'unknown') AS detail
                   FROM {COPIES} WHERE failures >= 5 AND {CHOSEN} LIMIT 1"
            ),
        ),
        (
            FAILED,
            format!(
                "SELECT {object} || ' failed ' || failures || ' times: '
                        || COALESCE(last_error, 'unknown') AS detail
                   FROM {OBJECTS} WHERE failures >= 5 AND sinks <> '[]' LIMIT 1"
            ),
        ),
        (
            FAILED,
            format!(
                "SELECT 're-read of ' || {bundle} || ' is overdue' AS detail
                   FROM {COPIES}
                  WHERE state = 'verified' AND checked_at_ms < {unchecked} AND {CHOSEN} LIMIT 1"
            ),
        ),
    ]
}

/// Datasets and buckets that need the operator.
async fn decisions(
    store: &Store,
    objects: &ObjectReader,
    state: &StateRow,
) -> Result<Vec<Alert>, String> {
    let mut details: Vec<String> = serde_json::from_str(&state.problems).unwrap_or_default();
    let bound = serde_json::to_string(&objects.bound()).map_err(|error| error.to_string())?;
    let unbound = store
        .unbound_buckets(&bound)
        .await
        .map_err(|error| error.to_string())?;
    details.extend(
        unbound
            .into_iter()
            .map(|bucket| format!("objects wait because bucket {bucket} has no binding")),
    );
    Ok(details
        .into_iter()
        .map(|detail| Alert {
            kind: OVERDUE,
            detail,
        })
        .collect())
}

fn sink_alert(sink: &SinkRow) -> Option<Alert> {
    let detail = match (&sink.error, sink.usage_bytes, sink.limit_bytes) {
        (Some(error), ..) => format!("sink {}: {error}", sink.sink_id),
        (None, Some(usage), Some(limit)) if usage >= limit / 10 * 9 => {
            format!("sink {}: storage is above 90 percent", sink.sink_id)
        }
        _ => return None,
    };
    Some(Alert { kind: SINK, detail })
}

pub async fn status(env: &Env) -> Result<Status, String> {
    let config = Config::load(env);
    let store = Store::open(env, String::new()).map_err(|error| error.to_string())?;
    let state = store
        .rows::<StateRow>("SELECT * FROM worker_state", &[])
        .await
        .map_err(|error| error.to_string())?
        .into_iter()
        .next()
        .ok_or("worker_state_missing")?;
    let mut sinks = store
        .rows::<SinkRow>("SELECT * FROM sinks ORDER BY sink_id", &[])
        .await
        .map_err(|error| error.to_string())?;
    let waiting = store
        .rows::<WaitingRow>(
            "SELECT source, COUNT(*) AS count FROM objects JOIN streams USING (stream)
              WHERE bundle_sequence IS NULL AND sinks <> '[]' GROUP BY source",
            &[],
        )
        .await
        .map_err(|error| error.to_string())?;
    let now = now();
    let mut alerts = Vec::new();
    if let Err(error) = &config {
        alerts.push(Alert {
            kind: STALLED,
            detail: error.clone(),
        });
    }
    let enabled = config.as_ref().ok().filter(|config| config.enabled);
    if let Some(config) = enabled {
        sinks.retain(|sink| config.sinks.contains_key(&sink.sink_id));
        if state.enabled_at_ms.is_none() {
            store
                .note_enabled(now)
                .await
                .map_err(|error| error.to_string())?;
        }
        let since = state.enabled_at_ms.unwrap_or(now);
        if state.last_finished_at_ms.unwrap_or(since) + HOUR_MS < now {
            alerts.push(Alert {
                kind: STALLED,
                detail: format!(
                    "no run finished for an hour: {}",
                    state.last_error.as_deref().unwrap_or("unknown")
                ),
            });
        }
        let objects = ObjectReader::open(env, &config.buckets);
        alerts.extend(sinks.iter().filter_map(sink_alert));
        alerts.extend(decisions(&store, &objects, &state).await?);
        for (kind, query) in conditions(now, since, objects.has_backfill()) {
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
        enabled: enabled.is_some(),
        last_finished_at_ms: state.last_finished_at_ms,
        last_error: state.last_error,
        sinks,
        waiting: waiting
            .into_iter()
            .map(|row| (row.source, row.count))
            .collect(),
        alerts,
    })
}
