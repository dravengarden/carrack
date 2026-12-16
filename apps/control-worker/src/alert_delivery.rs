//! Bounded at-least-once delivery of immutable alert events with Clio L0-L3
//! critical-only external paging and `EpisodeBudget` storm protection.

use futures_util::future::{Either, select};
use futures_util::pin_mut;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::time::Duration;
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{
    AbortController, Date, Delay, Env, Fetch, Headers, Method, Request, RequestInit, Result,
    SendEmailBuilder,
};

use crate::d1_compat::batch_changes;

const MAX_DELIVERIES_PER_TICK: u64 = 8;
const MAX_ATTEMPTS: u64 = 20;
const MAX_D1_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const DELIVERY_CLAIM_LEASE_MS: u64 = 60_000;
const DELIVERY_SEND_TIMEOUT_MS: u64 = 25_000;
const CLAIM_SEND_SAFETY_BUFFER_MS: u64 = 5_000;
const EMAIL_BINDING: &str = "CARRACK_ALERT_EMAIL";
const EMAIL_RECIPIENT_VARIABLE: &str = "CARRACK_ALERT_EMAIL_TO";
const EMAIL_SENDER_VARIABLE: &str = "CARRACK_ALERT_EMAIL_FROM";
const EMAIL_DISPLAY_OFFSET_VARIABLE: &str = "CARRACK_ALERT_DISPLAY_OFFSET_MINUTES";
const WEBHOOK_FORMAT_VARIABLE: &str = "CARRACK_ALERT_WEBHOOK_FORMAT";
const PUBLIC_ORIGIN_VARIABLE: &str = "CARRACK_PUBLIC_ORIGIN";
const FORMAT_CLIO_EVENT_V1: &str = "clio-event-v1";
const FORMAT_HERMES_EVENT_V1: &str = "hermes-event-v1";
const MAX_CLIO_EVENT_BYTES: usize = 4096;

/// Rolling storm-protection window for `clio_episode_budgets` (1 hour).
pub const EPISODE_BUDGET_WINDOW_MS: u64 = 60 * 60 * 1_000;
/// Bounded Class B TTL for idle `clio_episode_budgets` rows (2 hours).
pub const EPISODE_BUDGET_TTL_MS: u64 = 2 * 60 * 60 * 1_000;
/// Maximum external L3 pages per episode per rolling window.
pub const MAX_PAGES_PER_EPISODE_WINDOW: u64 = 3;
/// Minimum cooldown between duplicate L3 pages within the same episode (5 minutes).
pub const EPISODE_PAGE_COOLDOWN_MS: u64 = 5 * 60 * 1_000;

const PENDING_DELIVERIES_SQL: &str = "SELECT o.delivery_id, o.payload_json, o.attempt_count
  FROM alert_delivery_outbox o
 WHERE o.state = 'pending'
   AND o.next_attempt_at_ms <= MAX(?1, CAST(unixepoch('subsec') * 1000 AS INTEGER))
   AND NOT EXISTS (
       SELECT 1
         FROM clio_delivery_claims c
        WHERE c.delivery_id = o.delivery_id
          AND c.lease_expires_at_ms > MAX(?1, CAST(unixepoch('subsec') * 1000 AS INTEGER))
   )
   AND NOT EXISTS (
       SELECT 1
         FROM alert_delivery_outbox earlier
        WHERE earlier.alert_id = o.alert_id
          AND earlier.state = 'pending'
          AND (
              earlier.created_at_ms < o.created_at_ms
              OR (earlier.created_at_ms = o.created_at_ms
                  AND earlier.delivery_id < o.delivery_id)
          )
   )
 ORDER BY o.created_at_ms ASC, o.delivery_id ASC
 LIMIT ?2";

// Atomically acquire the delivery claim using live D1 time while preserving any
// previously decided `paging_decision` and `budget_reserved` across retries.
const CLAIM_DELIVERY_SQL: &str = "INSERT INTO clio_delivery_claims (
    delivery_id, claim_owner, episode_key, paging_decision, budget_reserved,
    claimed_at_ms, lease_expires_at_ms
)
SELECT o.delivery_id, ?2, ?3, 'pending', 0,
       MAX(?4, CAST(unixepoch('subsec') * 1000 AS INTEGER)),
       MAX(?4, CAST(unixepoch('subsec') * 1000 AS INTEGER)) + ?5
  FROM alert_delivery_outbox o
 WHERE o.delivery_id = ?1
   AND o.state = 'pending'
   AND o.next_attempt_at_ms <= MAX(?4, CAST(unixepoch('subsec') * 1000 AS INTEGER))
   AND NOT EXISTS (
       SELECT 1
         FROM alert_delivery_outbox earlier
        WHERE earlier.alert_id = o.alert_id
          AND earlier.state = 'pending'
          AND (
              earlier.created_at_ms < o.created_at_ms
              OR (earlier.created_at_ms = o.created_at_ms
                  AND earlier.delivery_id < o.delivery_id)
          )
   )
   AND NOT EXISTS (
       SELECT 1
         FROM clio_delivery_claims existing
        WHERE existing.delivery_id = o.delivery_id
          AND existing.lease_expires_at_ms > MAX(?4, CAST(unixepoch('subsec') * 1000 AS INTEGER))
   )
ON CONFLICT(delivery_id) DO UPDATE SET
    claim_owner = excluded.claim_owner,
    episode_key = COALESCE(clio_delivery_claims.episode_key, excluded.episode_key),
    claimed_at_ms = excluded.claimed_at_ms,
    lease_expires_at_ms = excluded.lease_expires_at_ms
 WHERE clio_delivery_claims.lease_expires_at_ms <= excluded.claimed_at_ms";

// Reserve the first budget slot for a newly opened critical episode WITHOUT
// marking episode_paged = 1 until the send actually settles as delivered.
const RESERVE_CRITICAL_BUDGET_INSERT_SQL: &str = "INSERT INTO clio_episode_budgets (
    episode_key, window_started_at_ms, window_pages_sent,
    suppressed_count, last_paged_at_ms, last_paged_severity,
    episode_paged, expires_at_ms, updated_at_ms
)
SELECT ?3,
       MAX(?4, CAST(unixepoch('subsec') * 1000 AS INTEGER)),
       1, 0,
       MAX(?4, CAST(unixepoch('subsec') * 1000 AS INTEGER)),
       'critical', 0,
       MAX(?4, CAST(unixepoch('subsec') * 1000 AS INTEGER)) + ?5,
       MAX(?4, CAST(unixepoch('subsec') * 1000 AS INTEGER))
 WHERE EXISTS (
     SELECT 1 FROM clio_delivery_claims c
      WHERE c.delivery_id = ?1
        AND c.claim_owner = ?2
        AND c.paging_decision = 'pending'
        AND c.budget_reserved = 0
 )
   AND NOT EXISTS (
       SELECT 1 FROM clio_episode_budgets b WHERE b.episode_key = ?3
   )";

const MARK_CLAIM_ALLOW_PAGE_SQL: &str = "UPDATE clio_delivery_claims
   SET paging_decision = 'allow_page',
       budget_reserved = 1,
       budget_reserved_at_ms = MAX(?3, CAST(unixepoch('subsec') * 1000 AS INTEGER))
 WHERE delivery_id = ?1
   AND claim_owner = ?2
   AND paging_decision = 'pending'
   AND changes() = 1";

// Reserve one budget slot in an existing episode row ONLY on the delivery's
// first evaluation (paging_decision = 'pending'), preserving episode_paged
// until settlement succeeds.
const RESERVE_CRITICAL_BUDGET_UPDATE_SQL: &str = "UPDATE clio_episode_budgets
   SET window_started_at_ms = CASE
           WHEN (MAX(?4, CAST(unixepoch('subsec') * 1000 AS INTEGER)) - window_started_at_ms) >= ?6
           THEN MAX(?4, CAST(unixepoch('subsec') * 1000 AS INTEGER))
           ELSE window_started_at_ms
       END,
       window_pages_sent = CASE
           WHEN (MAX(?4, CAST(unixepoch('subsec') * 1000 AS INTEGER)) - window_started_at_ms) >= ?6
           THEN 1
           ELSE window_pages_sent + 1
       END,
       suppressed_count = CASE
           WHEN (MAX(?4, CAST(unixepoch('subsec') * 1000 AS INTEGER)) - window_started_at_ms) >= ?6
           THEN 0
           ELSE suppressed_count
       END,
       last_paged_at_ms = MAX(?4, CAST(unixepoch('subsec') * 1000 AS INTEGER)),
       last_paged_severity = 'critical',
       expires_at_ms = MAX(
           expires_at_ms,
           MAX(?4, CAST(unixepoch('subsec') * 1000 AS INTEGER)) + ?5
       ),
       updated_at_ms = MAX(?4, CAST(unixepoch('subsec') * 1000 AS INTEGER))
 WHERE episode_key = ?3
   AND EXISTS (
       SELECT 1 FROM clio_delivery_claims c
        WHERE c.delivery_id = ?1
          AND c.claim_owner = ?2
          AND c.paging_decision = 'pending'
          AND c.budget_reserved = 0
   )
   AND (
       last_paged_at_ms IS NULL
       OR (MAX(?4, CAST(unixepoch('subsec') * 1000 AS INTEGER)) - last_paged_at_ms) >= ?8
   )
   AND (
       (MAX(?4, CAST(unixepoch('subsec') * 1000 AS INTEGER)) - window_started_at_ms) >= ?6
       OR window_pages_sent < ?7
   )";

const INCREMENT_SUPPRESSED_IF_PENDING_SQL: &str = "UPDATE clio_episode_budgets
   SET suppressed_count = suppressed_count + 1,
       expires_at_ms = MAX(
           expires_at_ms,
           MAX(?4, CAST(unixepoch('subsec') * 1000 AS INTEGER)) + ?5
       ),
       updated_at_ms = MAX(?4, CAST(unixepoch('subsec') * 1000 AS INTEGER))
 WHERE episode_key = ?3
   AND EXISTS (
       SELECT 1 FROM clio_delivery_claims c
        WHERE c.delivery_id = ?1
          AND c.claim_owner = ?2
          AND c.paging_decision = 'pending'
          AND c.budget_reserved = 0
   )";

const MARK_CLAIM_SUPPRESS_STORM_SQL: &str = "UPDATE clio_delivery_claims
   SET paging_decision = 'suppress_storm'
 WHERE delivery_id = ?1
   AND claim_owner = ?2
   AND paging_decision = 'pending'";

// Decide recovery eligibility once per delivery WITHOUT clearing episode_paged
// before the recovery send actually succeeds.
const MARK_CLAIM_ALLOW_RECOVERY_SQL: &str = "UPDATE clio_delivery_claims
   SET paging_decision = 'allow_recovery',
       budget_reserved = 1
 WHERE delivery_id = ?1
   AND claim_owner = ?2
   AND paging_decision = 'pending'
   AND EXISTS (
       SELECT 1 FROM clio_episode_budgets b
        WHERE b.episode_key = ?3
          AND b.episode_paged = 1
   )";

const MARK_CLAIM_SUPPRESS_NON_CRITICAL_SQL: &str = "UPDATE clio_delivery_claims
   SET paging_decision = 'suppress_non_critical'
 WHERE delivery_id = ?1
   AND claim_owner = ?2
   AND paging_decision = 'pending'";

const SETTLE_DELIVERED_SQL: &str = "UPDATE alert_delivery_outbox
   SET state = 'delivered', attempt_count = attempt_count + 1,
       delivered_at_ms = MAX(?1, CAST(unixepoch('subsec') * 1000 AS INTEGER)),
       last_http_status = ?2,
       last_error = ?3
 WHERE delivery_id = ?4
   AND state = 'pending'
   AND EXISTS (
       SELECT 1 FROM clio_delivery_claims c
        WHERE c.delivery_id = ?4 AND c.claim_owner = ?5
   )";

const MARK_EPISODE_PAGED_ON_DELIVERED_SQL: &str = "INSERT INTO clio_episode_budgets (
    episode_key, window_started_at_ms, window_pages_sent,
    suppressed_count, last_paged_at_ms, last_paged_severity,
    episode_paged, expires_at_ms, updated_at_ms
)
SELECT ?3,
       MAX(?1, CAST(unixepoch('subsec') * 1000 AS INTEGER)),
       1, 0,
       MAX(?1, CAST(unixepoch('subsec') * 1000 AS INTEGER)),
       'critical', 1,
       MAX(?1, CAST(unixepoch('subsec') * 1000 AS INTEGER)) + ?2,
       MAX(?1, CAST(unixepoch('subsec') * 1000 AS INTEGER))
 WHERE EXISTS (
       SELECT 1 FROM clio_delivery_claims c
        WHERE c.delivery_id = ?4
          AND c.claim_owner = ?5
          AND c.paging_decision = 'allow_page'
   )
   AND EXISTS (
       SELECT 1 FROM alert_delivery_outbox o
        WHERE o.delivery_id = ?4 AND o.state = 'delivered'
   )
ON CONFLICT(episode_key) DO UPDATE SET
    window_started_at_ms = CASE
        WHEN (excluded.last_paged_at_ms - clio_episode_budgets.window_started_at_ms) >= ?6
        THEN excluded.last_paged_at_ms
        ELSE clio_episode_budgets.window_started_at_ms
    END,
    window_pages_sent = CASE
        WHEN (excluded.last_paged_at_ms - clio_episode_budgets.window_started_at_ms) >= ?6
        THEN 1
        WHEN COALESCE((
            SELECT c.budget_reserved_at_ms
              FROM clio_delivery_claims c
             WHERE c.delivery_id = ?4
               AND c.claim_owner = ?5
        ), excluded.last_paged_at_ms) < clio_episode_budgets.window_started_at_ms
        THEN clio_episode_budgets.window_pages_sent + 1
        ELSE clio_episode_budgets.window_pages_sent
    END,
    suppressed_count = CASE
        WHEN (excluded.last_paged_at_ms - clio_episode_budgets.window_started_at_ms) >= ?6
        THEN 0
        ELSE clio_episode_budgets.suppressed_count
    END,
    episode_paged = 1,
    last_paged_at_ms = MAX(
        COALESCE(clio_episode_budgets.last_paged_at_ms, 0),
        excluded.last_paged_at_ms
    ),
    last_paged_severity = 'critical',
    expires_at_ms = MAX(clio_episode_budgets.expires_at_ms, excluded.expires_at_ms),
    updated_at_ms = MAX(clio_episode_budgets.updated_at_ms, excluded.updated_at_ms)";

const MARK_EMAIL_SEND_STARTED_SQL: &str = "UPDATE clio_delivery_claims
   SET send_started_at_ms = MAX(?3, CAST(unixepoch('subsec') * 1000 AS INTEGER)),
       send_channel = 'email'
 WHERE delivery_id = ?1
   AND claim_owner = ?2
   AND send_started_at_ms IS NULL
   AND lease_expires_at_ms > MAX(?3, CAST(unixepoch('subsec') * 1000 AS INTEGER)) + ?4
   AND EXISTS (
       SELECT 1 FROM alert_delivery_outbox o
        WHERE o.delivery_id = ?1 AND o.state = 'pending'
   )";

const CLEAR_EPISODE_PAGED_ON_RECOVERY_DELIVERED_SQL: &str = "UPDATE clio_episode_budgets
   SET episode_paged = 0,
       expires_at_ms = MAX(
           expires_at_ms,
           MAX(?1, CAST(unixepoch('subsec') * 1000 AS INTEGER)) + ?2
       ),
       updated_at_ms = MAX(?1, CAST(unixepoch('subsec') * 1000 AS INTEGER))
 WHERE episode_key = ?3
   AND EXISTS (
       SELECT 1 FROM clio_delivery_claims c
        WHERE c.delivery_id = ?4
          AND c.claim_owner = ?5
          AND c.paging_decision = 'allow_recovery'
   )
   AND EXISTS (
       SELECT 1 FROM alert_delivery_outbox o
        WHERE o.delivery_id = ?4 AND o.state = 'delivered'
   )";

const SETTLE_FAILED_SQL: &str = "UPDATE alert_delivery_outbox
   SET state = ?1, attempt_count = ?2,
       next_attempt_at_ms = MAX(?3, CAST(unixepoch('subsec') * 1000 AS INTEGER) + ?8),
       last_http_status = ?4, last_error = ?5
 WHERE delivery_id = ?6
   AND state = 'pending'
   AND EXISTS (
       SELECT 1 FROM clio_delivery_claims c
        WHERE c.delivery_id = ?6 AND c.claim_owner = ?7
   )";

// Release active claim ownership while preserving the persisted paging_decision
// and budget_reserved so retries never consume additional EpisodeBudget slots.
const PARK_CLAIM_FOR_RETRY_SQL: &str = "UPDATE clio_delivery_claims
   SET claim_owner = NULL,
       lease_expires_at_ms = claimed_at_ms
 WHERE delivery_id = ?1 AND claim_owner = ?2";

const RELEASE_CLAIM_SQL: &str = "DELETE FROM clio_delivery_claims
 WHERE delivery_id = ?1 AND claim_owner = ?2";

#[derive(Deserialize)]
struct DeliveryRow {
    delivery_id: String,
    payload_json: String,
    attempt_count: u64,
}

#[derive(Deserialize)]
struct AlertOutboxPayload {
    event_kind: String,
    alert_id: String,
    alert_kind: String,
    severity: String,
    resource_kind: String,
    resource_id: String,
    #[serde(default)]
    detail: Value,
    observed_at_ms: u64,
}

#[cfg(test)]
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
struct EpisodeBudgetRow {
    episode_key: String,
    window_started_at_ms: u64,
    window_pages_sent: u64,
    suppressed_count: u64,
    last_paged_at_ms: Option<u64>,
    episode_paged: u64,
}

/// Deterministic Clio L0-L3 external paging decision for one alert transition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PagingDecision {
    /// Emit an external L3 page (or matching recovery for a previously paged L3 episode).
    AllowPage {
        /// Whether this delivery starts a fresh rolling window.
        reset_window: bool,
        /// Whether this delivery clears `episode_paged` on recovery.
        is_recovery: bool,
    },
    /// Non-critical warning/info or recovery of an unpaged alert stays in L2 digest only.
    SuppressNonCritical,
    /// Critical L3 alert exceeded `EpisodeBudget` storm limit or cooldown window.
    SuppressStorm,
}

/// Result of one bounded delivery tick.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeliverySummary {
    /// Events accepted by the configured sink.
    pub delivered: u64,
    /// Events suppressed from external paging by Clio L2/EpisodeBudget rules.
    pub suppressed: u64,
    /// Events retained for retry or dead-letter inspection.
    pub failed: u64,
    /// Whether the sink is intentionally unconfigured.
    pub sink_disabled: bool,
}

fn value_u64(value: u64) -> Result<JsValue> {
    if value > MAX_D1_SAFE_INTEGER {
        return Err(worker::Error::RustError(
            "integer exceeds the D1 JavaScript safe-integer range".to_owned(),
        ));
    }
    let number = value
        .to_string()
        .parse::<f64>()
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(JsValue::from_f64(number))
}

fn retry_delay_ms(attempt: u64) -> u64 {
    let exponent = u32::try_from(attempt.min(10)).unwrap_or(10);
    30_000_u64.saturating_mul(1_u64 << exponent).min(3_600_000)
}

/// Civil date conversion from Unix epoch milliseconds to RFC 3339 UTC.
fn epoch_ms_to_rfc3339(ms: u64) -> String {
    let total_secs = ms / 1_000;
    let days = i64::try_from(total_secs / 86_400).unwrap_or(0);
    let secs_of_day = total_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Pure Clio L0-L3 critical-only external paging + `EpisodeBudget` decision.
#[cfg(test)]
#[must_use]
fn decide_episode_paging(
    existing: Option<&EpisodeBudgetRow>,
    is_critical: bool,
    is_resolved: bool,
    now_ms: u64,
) -> PagingDecision {
    if is_resolved {
        return if existing.is_some_and(|row| row.episode_paged == 1) {
            PagingDecision::AllowPage {
                reset_window: false,
                is_recovery: true,
            }
        } else {
            PagingDecision::SuppressNonCritical
        };
    }
    if !is_critical {
        return PagingDecision::SuppressNonCritical;
    }
    let Some(row) = existing else {
        return PagingDecision::AllowPage {
            reset_window: true,
            is_recovery: false,
        };
    };
    if row
        .last_paged_at_ms
        .is_some_and(|last| now_ms.saturating_sub(last) < EPISODE_PAGE_COOLDOWN_MS)
    {
        return PagingDecision::SuppressStorm;
    }
    if now_ms.saturating_sub(row.window_started_at_ms) >= EPISODE_BUDGET_WINDOW_MS {
        return PagingDecision::AllowPage {
            reset_window: true,
            is_recovery: false,
        };
    }
    if row.window_pages_sent >= MAX_PAGES_PER_EPISODE_WINDOW {
        return PagingDecision::SuppressStorm;
    }
    PagingDecision::AllowPage {
        reset_window: false,
        is_recovery: false,
    }
}

/// Translate a Carrack outbox alert record into a bounded (`<= 4 KiB`) Clio
/// `event-v1` JSON string with `evidence_ref` pointer.
#[cfg(test)]
fn render_clio_event_v1(
    delivery_id: &str,
    payload_json: &str,
    public_origin: Option<&str>,
) -> String {
    render_clio_event_v1_with_budget(delivery_id, payload_json, public_origin, false)
}

fn render_clio_event_v1_with_budget(
    delivery_id: &str,
    payload_json: &str,
    public_origin: Option<&str>,
    storm_suppressed: bool,
) -> String {
    let Ok(parsed) = serde_json::from_str::<AlertOutboxPayload>(payload_json) else {
        return payload_json.to_owned();
    };
    render_event_v1(delivery_id, &parsed, public_origin, storm_suppressed, false)
}

fn render_event_v1(
    delivery_id: &str,
    parsed: &AlertOutboxPayload,
    public_origin: Option<&str>,
    storm_suppressed: bool,
    hermes: bool,
) -> String {
    let digest = hex::encode(Sha256::digest(delivery_id.as_bytes()));
    let event_id = format!("carrack-{}", &digest[..32]);
    let is_resolved = parsed.event_kind == "resolved";
    let is_critical = !is_resolved && parsed.severity == "critical";
    let tier = if is_critical && !storm_suppressed {
        "L3"
    } else {
        "L2"
    };
    let severity = if is_resolved {
        "info"
    } else if parsed.severity == "critical" {
        "critical"
    } else {
        "warning"
    };
    let triage_policy = if is_critical && !storm_suppressed {
        "ai_first"
    } else {
        "none"
    };
    let title = format!(
        "[{}] {} on {}/{}",
        parsed.event_kind, parsed.alert_kind, parsed.resource_kind, parsed.resource_id
    );
    let body = event_body(parsed, hermes);
    let evidence_ref = event_evidence_ref(parsed, hermes);
    let target_url = public_origin
        .map(|origin| format!("{}/", origin.trim_end_matches('/')))
        .filter(|url| url.starts_with("https://") && url.len() <= 1024);

    let mut labels = json!({
        "alert_kind": parsed.alert_kind,
        "event_kind": parsed.event_kind,
        "resource_kind": parsed.resource_kind,
        "resource_id": parsed.resource_id,
    });
    if storm_suppressed && let Some(obj) = labels.as_object_mut() {
        obj.insert(
            "paging_suppressed".to_owned(),
            Value::String("episode_budget".to_owned()),
        );
    }

    if hermes && let Some(labels) = labels.as_object_mut() {
        for label in labels.values_mut() {
            if let Some(value) = label.as_str() {
                *label = json!(&value[..value.floor_char_boundary(256)]);
            }
        }
    }
    let title = if hermes {
        title[..title.floor_char_boundary(256)].to_owned()
    } else {
        title.chars().take(256).collect()
    };
    let mut doc = json!({
        "version": 1,
        "id": event_id,
        "episode_key": format!("carrack:{}", parsed.alert_id),
        "source": "carrack",
        "tier": tier,
        "kind": "alert",
        "severity": severity,
        "triage_policy": triage_policy,
        "evidence_ref": evidence_ref,
        "title": title,
        "body": body.chars().take(2048).collect::<String>(),
        "labels": labels,
        "created_at": epoch_ms_to_rfc3339(parsed.observed_at_ms),
    });
    if let (Some(url), Some(obj)) = (target_url, doc.as_object_mut()) {
        obj.insert("target_url".to_owned(), Value::String(url));
    }
    let encoded = doc.to_string();
    if encoded.len() <= MAX_CLIO_EVENT_BYTES {
        return encoded;
    }
    if let Some(obj) = doc.as_object_mut() {
        obj.insert(
            "body".to_owned(),
            Value::String(body.chars().take(512).collect::<String>()),
        );
    }
    if hermes && doc.to_string().len() > MAX_CLIO_EVENT_BYTES {
        if let Some(obj) = doc.as_object_mut() {
            obj.remove("labels");
            obj.remove("target_url");
        }
        doc["body"] = json!("Open the Carrack alert record for details.");
    }
    doc.to_string()
}

fn event_body(parsed: &AlertOutboxPayload, hermes: bool) -> String {
    let mut body = format!(
        "Carrack alert {} ({}) for {} {} transitioned to {}.",
        parsed.alert_id,
        parsed.alert_kind,
        parsed.resource_kind,
        parsed.resource_id,
        parsed.event_kind
    );
    if !hermes {
        let detail = serde_json::to_string(&parsed.detail).unwrap_or_default();
        body.push_str("\nDetail: ");
        body.extend(detail.chars().take(1000));
    }
    body
}

fn event_evidence_ref(parsed: &AlertOutboxPayload, hermes: bool) -> Value {
    if hermes {
        let observed = parsed.observed_at_ms;
        return json!({
            "machine": "cloudflare",
            "service": "carrack-control",
            "evidence_id": parsed.alert_id,
            "window_ms": [observed.saturating_sub(300_000), observed.saturating_add(60_000)],
            "hints": [
                {"kind": "carrack_alert", "locator": parsed.alert_id},
                {"kind": "cloudflare_workers_logs", "locator": "carrack-control"},
            ],
        });
    }
    let reference = parsed
        .detail
        .get("evidence_ref")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty() && value.len() <= 256)
        .map_or_else(
            || {
                format!(
                    "clio://carrack/{}/{}/{}",
                    parsed.resource_kind, parsed.resource_id, parsed.alert_id
                )
            },
            ToOwned::to_owned,
        );
    json!(reference.chars().take(256).collect::<String>())
}

#[derive(Deserialize)]
struct ClaimRecordRow {
    paging_decision: String,
    lease_expires_at_ms: u64,
    send_started_at_ms: Option<u64>,
    send_channel: Option<String>,
}

enum ClaimOutcome {
    AlreadyClaimed,
    Claimed {
        decision: PagingDecision,
        lease_expires_at_ms: u64,
        ambiguous_prior_email_send: bool,
    },
}

fn compute_send_timeout_ms(lease_expires_at_ms: u64, now_ms: u64) -> Option<u64> {
    let remaining_ms = lease_expires_at_ms.saturating_sub(now_ms);
    if remaining_ms <= CLAIM_SEND_SAFETY_BUFFER_MS {
        return None;
    }
    Some(DELIVERY_SEND_TIMEOUT_MS.min(remaining_ms - CLAIM_SEND_SAFETY_BUFFER_MS))
}

fn new_claim_owner() -> Result<String> {
    let mut bytes = [0_u8; 16];
    getrandom::getrandom(&mut bytes)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    Ok(format!("claim_{}", hex::encode(bytes)))
}

async fn pending(database: &D1Database, now_ms: u64) -> Result<Vec<DeliveryRow>> {
    database
        .prepare(PENDING_DELIVERIES_SQL)
        .bind(&[value_u64(now_ms)?, value_u64(MAX_DELIVERIES_PER_TICK)?])?
        .all()
        .await?
        .results::<DeliveryRow>()
}

/// Atomically claim one pending outbox delivery and persist a single durable
/// `paging_decision` per delivery across retries before any external send occurs.
#[expect(
    clippy::too_many_lines,
    reason = "single atomic pre-send claim and EpisodeBudget decision transaction"
)]
async fn claim_delivery_and_reserve_budget(
    database: &D1Database,
    delivery_id: &str,
    claim_owner: &str,
    episode_key: Option<&str>,
    is_critical: bool,
    is_resolved: bool,
    now_ms: u64,
) -> Result<ClaimOutcome> {
    let claim_stmt = database.prepare(CLAIM_DELIVERY_SQL).bind(&[
        JsValue::from_str(delivery_id),
        JsValue::from_str(claim_owner),
        episode_key.map_or(JsValue::NULL, JsValue::from_str),
        value_u64(now_ms)?,
        value_u64(DELIVERY_CLAIM_LEASE_MS)?,
    ])?;

    let counts = if let Some(key) = episode_key
        && is_critical
    {
        batch_changes(
            database,
            vec![
                claim_stmt,
                database
                    .prepare(RESERVE_CRITICAL_BUDGET_INSERT_SQL)
                    .bind(&[
                        JsValue::from_str(delivery_id),
                        JsValue::from_str(claim_owner),
                        JsValue::from_str(key),
                        value_u64(now_ms)?,
                        value_u64(EPISODE_BUDGET_TTL_MS)?,
                    ])?,
                database.prepare(MARK_CLAIM_ALLOW_PAGE_SQL).bind(&[
                    JsValue::from_str(delivery_id),
                    JsValue::from_str(claim_owner),
                    value_u64(now_ms)?,
                ])?,
                database
                    .prepare(RESERVE_CRITICAL_BUDGET_UPDATE_SQL)
                    .bind(&[
                        JsValue::from_str(delivery_id),
                        JsValue::from_str(claim_owner),
                        JsValue::from_str(key),
                        value_u64(now_ms)?,
                        value_u64(EPISODE_BUDGET_TTL_MS)?,
                        value_u64(EPISODE_BUDGET_WINDOW_MS)?,
                        value_u64(MAX_PAGES_PER_EPISODE_WINDOW)?,
                        value_u64(EPISODE_PAGE_COOLDOWN_MS)?,
                    ])?,
                database.prepare(MARK_CLAIM_ALLOW_PAGE_SQL).bind(&[
                    JsValue::from_str(delivery_id),
                    JsValue::from_str(claim_owner),
                    value_u64(now_ms)?,
                ])?,
                database
                    .prepare(INCREMENT_SUPPRESSED_IF_PENDING_SQL)
                    .bind(&[
                        JsValue::from_str(delivery_id),
                        JsValue::from_str(claim_owner),
                        JsValue::from_str(key),
                        value_u64(now_ms)?,
                        value_u64(EPISODE_BUDGET_TTL_MS)?,
                    ])?,
                database.prepare(MARK_CLAIM_SUPPRESS_STORM_SQL).bind(&[
                    JsValue::from_str(delivery_id),
                    JsValue::from_str(claim_owner),
                ])?,
            ],
        )
        .await?
    } else if let Some(key) = episode_key
        && is_resolved
    {
        batch_changes(
            database,
            vec![
                claim_stmt,
                database.prepare(MARK_CLAIM_ALLOW_RECOVERY_SQL).bind(&[
                    JsValue::from_str(delivery_id),
                    JsValue::from_str(claim_owner),
                    JsValue::from_str(key),
                ])?,
                database
                    .prepare(MARK_CLAIM_SUPPRESS_NON_CRITICAL_SQL)
                    .bind(&[
                        JsValue::from_str(delivery_id),
                        JsValue::from_str(claim_owner),
                    ])?,
            ],
        )
        .await?
    } else {
        batch_changes(
            database,
            vec![
                claim_stmt,
                database
                    .prepare(MARK_CLAIM_SUPPRESS_NON_CRITICAL_SQL)
                    .bind(&[
                        JsValue::from_str(delivery_id),
                        JsValue::from_str(claim_owner),
                    ])?,
            ],
        )
        .await?
    };

    if counts.first().copied().unwrap_or(0) == 0 {
        return Ok(ClaimOutcome::AlreadyClaimed);
    }

    let stored_claim = database
        .prepare(
            "SELECT paging_decision, lease_expires_at_ms, send_started_at_ms, send_channel
               FROM clio_delivery_claims
              WHERE delivery_id = ?1 AND claim_owner = ?2",
        )
        .bind(&[
            JsValue::from_str(delivery_id),
            JsValue::from_str(claim_owner),
        ])?
        .first::<ClaimRecordRow>(None)
        .await?;

    let Some(stored_claim) = stored_claim else {
        return Ok(ClaimOutcome::AlreadyClaimed);
    };

    let decision = match stored_claim.paging_decision.as_str() {
        "allow_page" => PagingDecision::AllowPage {
            reset_window: counts.get(2).copied().unwrap_or(0) > 0,
            is_recovery: false,
        },
        "allow_recovery" => PagingDecision::AllowPage {
            reset_window: false,
            is_recovery: true,
        },
        "suppress_storm" => PagingDecision::SuppressStorm,
        _ => PagingDecision::SuppressNonCritical,
    };
    let ambiguous_prior_email_send = stored_claim.send_started_at_ms.is_some()
        && stored_claim.send_channel.as_deref() == Some("email");
    Ok(ClaimOutcome::Claimed {
        decision,
        lease_expires_at_ms: stored_claim.lease_expires_at_ms,
        ambiguous_prior_email_send,
    })
}

async fn settle_delivered(
    database: &D1Database,
    delivery_id: &str,
    claim_owner: &str,
    episode_key: Option<&str>,
    status: u16,
    note: Option<&str>,
    now_ms: u64,
) -> Result<()> {
    let mut statements = vec![database.prepare(SETTLE_DELIVERED_SQL).bind(&[
        value_u64(now_ms)?,
        value_u64(u64::from(status))?,
        note.map_or(JsValue::NULL, JsValue::from_str),
        JsValue::from_str(delivery_id),
        JsValue::from_str(claim_owner),
    ])?];
    if let Some(key) = episode_key {
        statements.push(
            database
                .prepare(MARK_EPISODE_PAGED_ON_DELIVERED_SQL)
                .bind(&[
                    value_u64(now_ms)?,
                    value_u64(EPISODE_BUDGET_TTL_MS)?,
                    JsValue::from_str(key),
                    JsValue::from_str(delivery_id),
                    JsValue::from_str(claim_owner),
                    value_u64(EPISODE_BUDGET_WINDOW_MS)?,
                ])?,
        );
        statements.push(
            database
                .prepare(CLEAR_EPISODE_PAGED_ON_RECOVERY_DELIVERED_SQL)
                .bind(&[
                    value_u64(now_ms)?,
                    value_u64(EPISODE_BUDGET_TTL_MS)?,
                    JsValue::from_str(key),
                    JsValue::from_str(delivery_id),
                    JsValue::from_str(claim_owner),
                ])?,
        );
    }
    statements.push(database.prepare(RELEASE_CLAIM_SQL).bind(&[
        JsValue::from_str(delivery_id),
        JsValue::from_str(claim_owner),
    ])?);
    database.batch(statements).await?;
    Ok(())
}

struct Failure<'a> {
    delivery_id: &'a str,
    claim_owner: &'a str,
    prior_attempts: u64,
    status: Option<u16>,
    error: &'a str,
    now_ms: u64,
    force_dead_letter: bool,
}

async fn settle_failed(database: &D1Database, failure: &Failure<'_>) -> Result<()> {
    let attempts = failure.prior_attempts.saturating_add(1).min(MAX_ATTEMPTS);
    let dead_letter = failure.force_dead_letter || attempts == MAX_ATTEMPTS;
    let backoff_ms = if dead_letter {
        0
    } else {
        retry_delay_ms(failure.prior_attempts)
    };
    let next = failure.now_ms.saturating_add(backoff_ms);
    let release_sql = if dead_letter {
        RELEASE_CLAIM_SQL
    } else {
        PARK_CLAIM_FOR_RETRY_SQL
    };
    database
        .batch(vec![
            database.prepare(SETTLE_FAILED_SQL).bind(&[
                JsValue::from_str(if dead_letter {
                    "dead_letter"
                } else {
                    "pending"
                }),
                value_u64(attempts)?,
                value_u64(next)?,
                failure
                    .status
                    .map_or(JsValue::NULL, |status| JsValue::from_f64(f64::from(status))),
                JsValue::from_str(&failure.error.chars().take(512).collect::<String>()),
                JsValue::from_str(failure.delivery_id),
                JsValue::from_str(failure.claim_owner),
                value_u64(backoff_ms)?,
            ])?,
            database.prepare(release_sql).bind(&[
                JsValue::from_str(failure.delivery_id),
                JsValue::from_str(failure.claim_owner),
            ])?,
        ])
        .await?;
    Ok(())
}

// Accept a bounded single mailbox, either bare or with a display name. Reject
// control characters, lists, and malformed addresses before recording send-start.
fn valid_email_sender(value: &str) -> bool {
    if value.is_empty() || value.len() > 320 || value.chars().any(char::is_control) {
        return false;
    }
    let address = if let Some((name, rest)) = value.split_once('<') {
        let Some(address) = rest.strip_suffix('>') else {
            return false;
        };
        if name.trim().is_empty()
            || name.contains(['<', '>', '@', ',', ';', ':', '\\', '"', '(', ')', '[', ']'])
        {
            return false;
        }
        address
    } else {
        value
    };
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    address.len() <= 254
        && !local.is_empty()
        && local.len() <= 64
        && local.split('.').all(|part| {
            !part.is_empty()
                && part.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&byte)
                })
        })
        && !domain.is_empty()
        && domain.len() <= 253
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn configured_email_sender(value: Option<&str>) -> Result<&str> {
    value.filter(|sender| valid_email_sender(sender)).ok_or_else(|| {
        worker::Error::RustError(format!(
            "{EMAIL_SENDER_VARIABLE} must contain a valid single sender address when {EMAIL_RECIPIENT_VARIABLE} is configured"
        ))
    })
}

fn resolve_email_sink<'a>(
    webhook_configured: bool,
    email_recipient: Option<&'a str>,
    email_sender: Option<&'a str>,
    public_origin: Option<&str>,
    offset_minutes: i32,
) -> Result<Option<EmailSink<'a>>> {
    let Some(recipient) = email_recipient else {
        return Ok(None);
    };
    match configured_email_sender(email_sender) {
        Ok(sender) => Ok(Some(EmailSink {
            sender,
            recipient,
            console_url: email_console_url(public_origin),
            offset_minutes,
        })),
        Err(_) if webhook_configured => Ok(None),
        Err(error) => Err(error),
    }
}

fn email_console_url(origin: Option<&str>) -> Option<String> {
    let origin = origin.filter(|origin| origin.len() <= 1024)?;
    let url = url::Url::parse(origin).ok()?;
    (url.scheme() == "https"
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none())
    .then(|| url.to_string())
}

struct EmailSink<'a> {
    sender: &'a str,
    recipient: &'a str,
    console_url: Option<String>,
    offset_minutes: i32,
}

struct WebhookSink<'a> {
    endpoint: &'a str,
    bearer: Option<&'a worker::Secret>,
    format: Option<&'a str>,
    public_origin: Option<&'a str>,
}

enum DeliveryOutcome {
    Sent(Option<worker::Response>),
    RetryableError(String),
    AmbiguousEmailOutcome(String),
    ClaimLostBeforeEmailSend,
}

/// Bound every outbound HTTP/email delivery strictly below the remaining claim
/// lease. Webhooks are genuinely aborted via `AbortController` before the lease
/// can expire; email sends persist an owner-fenced send-start barrier in D1
/// before invoking the binding and fail closed as `AmbiguousEmailOutcome` so
/// crashes, timeouts, or ambiguous binding errors never double-send an email.
#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "keeps owner-fenced D1 send-start barrier coupled directly with the bounded webhook/email delivery"
)]
async fn deliver_bounded(
    env: &Env,
    database: &D1Database,
    claim_owner: &str,
    lease_expires_at_ms: u64,
    send_now_ms: u64,
    row: &DeliveryRow,
    webhook: Option<&WebhookSink<'_>>,
    email: Option<&EmailSink<'_>>,
    storm_suppressed: bool,
    timeout_ms: u64,
) -> DeliveryOutcome {
    if let Some(sink) = webhook {
        let headers = Headers::new();
        if let Err(error) = headers
            .set("content-type", "application/json")
            .and_then(|()| headers.set("idempotency-key", &row.delivery_id))
            .and_then(|()| {
                if let Some(secret) = sink.bearer {
                    headers.set("authorization", &format!("Bearer {secret}"))
                } else {
                    Ok(())
                }
            })
        {
            return DeliveryOutcome::RetryableError(error.to_string());
        }
        let body = match sink.format {
            Some(FORMAT_CLIO_EVENT_V1) => render_clio_event_v1_with_budget(
                &row.delivery_id,
                &row.payload_json,
                sink.public_origin,
                storm_suppressed,
            ),
            Some(FORMAT_HERMES_EVENT_V1) => {
                let Ok(payload) = serde_json::from_str(&row.payload_json) else {
                    return DeliveryOutcome::RetryableError(
                        "invalid Hermes alert payload".to_owned(),
                    );
                };
                let body = render_event_v1(
                    &row.delivery_id,
                    &payload,
                    sink.public_origin,
                    storm_suppressed,
                    true,
                );
                if body.len() > MAX_CLIO_EVENT_BYTES {
                    return DeliveryOutcome::RetryableError(
                        "Hermes alert exceeds size limit".to_owned(),
                    );
                }
                body
            }
            _ => row.payload_json.clone(),
        };
        let mut init = RequestInit::new();
        init.with_method(Method::Post)
            .with_headers(headers)
            .with_body(Some(JsValue::from_str(&body)));
        let request = match Request::new_with_init(sink.endpoint, &init) {
            Ok(request) => request,
            Err(error) => return DeliveryOutcome::RetryableError(error.to_string()),
        };
        let controller = AbortController::default();
        let signal = controller.signal();
        let fetch = Fetch::Request(request);
        let send_fut = fetch.send_with_signal(&signal);
        let timeout_fut = Delay::from(Duration::from_millis(timeout_ms));
        pin_mut!(send_fut);
        pin_mut!(timeout_fut);
        return match select(send_fut, timeout_fut).await {
            Either::Left((Ok(response), _)) => DeliveryOutcome::Sent(Some(response)),
            Either::Left((Err(error), _)) => DeliveryOutcome::RetryableError(error.to_string()),
            Either::Right(((), _)) => {
                controller.abort();
                DeliveryOutcome::RetryableError(
                    "alert webhook delivery aborted before claim lease expiry".to_owned(),
                )
            }
        };
    }
    let Some(sink) = email else {
        return DeliveryOutcome::RetryableError("alert delivery has no configured sink".to_owned());
    };
    let email = if sink.console_url.is_none() && sink.offset_minutes == 0 {
        crate::alert_email::render(&row.delivery_id, &row.payload_json)
    } else {
        crate::alert_email::render_with_options(
            &row.delivery_id,
            &row.payload_json,
            sink.console_url.as_deref(),
            sink.offset_minutes,
        )
    };
    let message = SendEmailBuilder::builder(sink.sender, sink.recipient, &email.subject)
        .text(&email.text)
        .html(&email.html)
        .build();
    let binding = match env.send_email(EMAIL_BINDING) {
        Ok(binding) => binding,
        Err(error) => return DeliveryOutcome::RetryableError(error.to_string()),
    };
    // Persist an owner-fenced send-start record in D1 BEFORE invoking the
    // non-idempotent email binding so a Worker crash or settlement failure
    // after acceptance can never trigger a duplicate email on claim expiry.
    let mark_started = match (
        value_u64(send_now_ms),
        value_u64(CLAIM_SEND_SAFETY_BUFFER_MS),
    ) {
        (Ok(now_val), Ok(buf_val)) => match database.prepare(MARK_EMAIL_SEND_STARTED_SQL).bind(&[
            JsValue::from_str(&row.delivery_id),
            JsValue::from_str(claim_owner),
            now_val,
            buf_val,
        ]) {
            Ok(stmt) => batch_changes(database, vec![stmt]).await,
            Err(error) => Err(error),
        },
        (Err(error), _) | (_, Err(error)) => Err(error),
    };
    match mark_started {
        Ok(counts) if counts.first().copied().unwrap_or(0) > 0 => {}
        Ok(_) => return DeliveryOutcome::ClaimLostBeforeEmailSend,
        Err(error) => {
            return DeliveryOutcome::RetryableError(format!(
                "failed to persist email send-start barrier: {error}"
            ));
        }
    }
    let effective_now_ms = Date::now().as_millis().max(send_now_ms);
    let Some(effective_timeout_ms) = compute_send_timeout_ms(lease_expires_at_ms, effective_now_ms)
    else {
        return DeliveryOutcome::AmbiguousEmailOutcome(
            "email_delivery_send_window_expired_after_barrier".to_owned(),
        );
    };
    let send_fut = binding.send_with_builder(&message);
    let timeout_fut = Delay::from(Duration::from_millis(effective_timeout_ms));
    pin_mut!(send_fut);
    pin_mut!(timeout_fut);
    match select(send_fut, timeout_fut).await {
        Either::Left((Ok(_), _)) => DeliveryOutcome::Sent(None),
        Either::Left((Err(error), _)) => DeliveryOutcome::AmbiguousEmailOutcome(format!(
            "email_delivery_outcome_ambiguous_error: {error:?}"
        )),
        Either::Right(((), _)) => DeliveryOutcome::AmbiguousEmailOutcome(
            "email_delivery_outcome_ambiguous_timeout".to_owned(),
        ),
    }
}

/// Deliver a bounded outbox page under Clio L0-L3 critical-only external paging
/// and `EpisodeBudget` storm protection.
///
/// The receiver must deduplicate the stable `Idempotency-Key`. A response can
/// be lost after remote acceptance, so delivery is intentionally at least once.
#[expect(
    clippy::too_many_lines,
    reason = "dispatch keeps Clio L2/L3 paging policy, EpisodeBudget accounting, and delivery retry handling together"
)]
pub async fn dispatch(env: &Env, database: &D1Database, now_ms: u64) -> Result<DeliverySummary> {
    let endpoint = env.var("CARRACK_ALERT_WEBHOOK_URL").ok();
    let email_recipient = env
        .var(EMAIL_RECIPIENT_VARIABLE)
        .ok()
        .map(|value| value.to_string())
        .filter(|value| !value.is_empty() && value.len() <= 320 && value.contains('@'));
    if endpoint.is_none() && email_recipient.is_none() {
        return Ok(DeliverySummary {
            delivered: 0,
            suppressed: 0,
            failed: 0,
            sink_disabled: true,
        });
    }
    let endpoint = endpoint.map(|value| value.to_string());
    if endpoint
        .as_deref()
        .is_some_and(|value| value.len() > 2048 || !value.starts_with("https://"))
    {
        return Err(worker::Error::RustError(
            "alert webhook must be a bounded HTTPS URL".to_owned(),
        ));
    }
    let bearer = env.secret("CARRACK_ALERT_WEBHOOK_TOKEN").ok();
    let webhook_format = env
        .var(WEBHOOK_FORMAT_VARIABLE)
        .ok()
        .map(|value| value.to_string());
    let public_origin = env
        .var(PUBLIC_ORIGIN_VARIABLE)
        .ok()
        .map(|value| value.to_string());
    let email_sender = env
        .var(EMAIL_SENDER_VARIABLE)
        .ok()
        .map(|value| value.to_string());
    let webhook = endpoint.as_deref().map(|url| WebhookSink {
        endpoint: url,
        bearer: bearer.as_ref(),
        format: webhook_format.as_deref(),
        public_origin: public_origin.as_deref(),
    });
    // Unset or non-numeric display options use UTC; the renderer also clamps
    // numeric offsets to the supported civil-time range.
    let offset_minutes = env
        .var(EMAIL_DISPLAY_OFFSET_VARIABLE)
        .ok()
        .and_then(|value| value.to_string().parse::<i32>().ok())
        .unwrap_or_default();
    let email = resolve_email_sink(
        webhook.is_some(),
        email_recipient.as_deref(),
        email_sender.as_deref(),
        public_origin.as_deref(),
        offset_minutes,
    )?;
    let event_ingest_webhook = webhook.as_ref().is_some_and(|sink| {
        matches!(
            sink.format,
            Some(FORMAT_CLIO_EVENT_V1 | FORMAT_HERMES_EVENT_V1)
        )
    });
    let claim_owner = new_claim_owner()?;
    let list_now_ms = Date::now().as_millis().max(now_ms);
    let rows = pending(database, list_now_ms).await?;
    let mut delivered = 0;
    let mut suppressed = 0;
    let mut failed = 0;
    for row in rows {
        let parsed = serde_json::from_str::<AlertOutboxPayload>(&row.payload_json).ok();
        let (episode_key, is_critical, is_resolved) = if let Some(payload) = &parsed {
            let episode_key = format!("carrack:{}", payload.alert_id);
            let is_resolved = payload.event_kind == "resolved";
            let is_critical = !is_resolved && payload.severity == "critical";
            (Some(episode_key), is_critical, is_resolved)
        } else {
            (None, false, false)
        };

        let claim_now_ms = Date::now().as_millis().max(now_ms);
        let ClaimOutcome::Claimed {
            decision,
            lease_expires_at_ms,
            ambiguous_prior_email_send,
        } = claim_delivery_and_reserve_budget(
            database,
            &row.delivery_id,
            &claim_owner,
            episode_key.as_deref(),
            is_critical,
            is_resolved,
            claim_now_ms,
        )
        .await?
        else {
            continue;
        };

        // Never resend an email whose prior claim recorded send-start and
        // expired without settling (Worker crash or D1 settlement failure).
        if ambiguous_prior_email_send {
            let settle_now_ms = Date::now().as_millis().max(claim_now_ms);
            settle_failed(
                database,
                &Failure {
                    delivery_id: &row.delivery_id,
                    claim_owner: &claim_owner,
                    prior_attempts: row.attempt_count,
                    status: None,
                    error: "email_delivery_outcome_ambiguous_after_send_start",
                    now_ms: settle_now_ms,
                    force_dead_letter: true,
                },
            )
            .await?;
            failed += 1;
            continue;
        }

        // Direct paging channels (Email and non-Clio webhooks) are strictly
        // critical-only + EpisodeBudget-gated; non-critical L2 digests and
        // storm-suppressed L3 duplicates settle cleanly without paging.
        if !event_ingest_webhook {
            match decision {
                PagingDecision::SuppressNonCritical => {
                    let settle_now_ms = Date::now().as_millis().max(claim_now_ms);
                    settle_delivered(
                        database,
                        &row.delivery_id,
                        &claim_owner,
                        episode_key.as_deref(),
                        204,
                        Some("l2_digest_non_paging"),
                        settle_now_ms,
                    )
                    .await?;
                    suppressed += 1;
                    continue;
                }
                PagingDecision::SuppressStorm => {
                    let settle_now_ms = Date::now().as_millis().max(claim_now_ms);
                    settle_delivered(
                        database,
                        &row.delivery_id,
                        &claim_owner,
                        episode_key.as_deref(),
                        204,
                        Some("l3_episode_budget_suppressed"),
                        settle_now_ms,
                    )
                    .await?;
                    suppressed += 1;
                    continue;
                }
                PagingDecision::AllowPage { .. } => {}
            }
        }

        let send_now_ms = Date::now().as_millis().max(claim_now_ms);
        let Some(send_timeout_ms) = compute_send_timeout_ms(lease_expires_at_ms, send_now_ms)
        else {
            database
                .prepare(PARK_CLAIM_FOR_RETRY_SQL)
                .bind(&[
                    JsValue::from_str(&row.delivery_id),
                    JsValue::from_str(&claim_owner),
                ])?
                .run()
                .await?;
            continue;
        };

        let storm_suppressed = matches!(decision, PagingDecision::SuppressStorm);
        let outcome = deliver_bounded(
            env,
            database,
            &claim_owner,
            lease_expires_at_ms,
            send_now_ms,
            &row,
            webhook.as_ref(),
            email.as_ref(),
            storm_suppressed,
            send_timeout_ms,
        )
        .await;
        let settle_now_ms = Date::now().as_millis().max(send_now_ms);
        match outcome {
            DeliveryOutcome::Sent(None) => {
                settle_delivered(
                    database,
                    &row.delivery_id,
                    &claim_owner,
                    episode_key.as_deref(),
                    202,
                    None,
                    settle_now_ms,
                )
                .await?;
                delivered += 1;
            }
            DeliveryOutcome::Sent(Some(response)) if response.status_code() < 300 => {
                if storm_suppressed {
                    suppressed += 1;
                }
                settle_delivered(
                    database,
                    &row.delivery_id,
                    &claim_owner,
                    episode_key.as_deref(),
                    response.status_code(),
                    storm_suppressed.then_some("l3_downgraded_to_l2_by_episode_budget"),
                    settle_now_ms,
                )
                .await?;
                delivered += 1;
            }
            DeliveryOutcome::Sent(Some(response)) => {
                settle_failed(
                    database,
                    &Failure {
                        delivery_id: &row.delivery_id,
                        claim_owner: &claim_owner,
                        prior_attempts: row.attempt_count,
                        status: Some(response.status_code()),
                        error: "webhook returned a non-success status",
                        now_ms: settle_now_ms,
                        force_dead_letter: false,
                    },
                )
                .await?;
                failed += 1;
            }
            DeliveryOutcome::RetryableError(error) => {
                settle_failed(
                    database,
                    &Failure {
                        delivery_id: &row.delivery_id,
                        claim_owner: &claim_owner,
                        prior_attempts: row.attempt_count,
                        status: None,
                        error: &error,
                        now_ms: settle_now_ms,
                        force_dead_letter: false,
                    },
                )
                .await?;
                failed += 1;
            }
            DeliveryOutcome::ClaimLostBeforeEmailSend => {
                database
                    .prepare(PARK_CLAIM_FOR_RETRY_SQL)
                    .bind(&[
                        JsValue::from_str(&row.delivery_id),
                        JsValue::from_str(&claim_owner),
                    ])?
                    .run()
                    .await?;
            }
            DeliveryOutcome::AmbiguousEmailOutcome(error) => {
                settle_failed(
                    database,
                    &Failure {
                        delivery_id: &row.delivery_id,
                        claim_owner: &claim_owner,
                        prior_attempts: row.attempt_count,
                        status: None,
                        error: &error,
                        now_ms: settle_now_ms,
                        force_dead_letter: true,
                    },
                )
                .await?;
                failed += 1;
            }
        }
    }
    Ok(DeliverySummary {
        delivered,
        suppressed,
        failed,
        sink_disabled: false,
    })
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn email_sender_configuration_requires_one_valid_mailbox() {
        for sender in [
            "alerts@example.com",
            "Carrack <alerts@example.com>",
            "Carrack operations <alerts+control@example.com>",
        ] {
            assert_eq!(configured_email_sender(Some(sender)).unwrap(), sender);
        }
        for sender in [
            None,
            Some(""),
            Some(" "),
            Some("alerts"),
            Some("@example.com"),
            Some("alerts@"),
            Some("alerts@bad..example"),
            Some("a@example.com,b@example.com"),
            Some("Carrack <alerts@example.com"),
            Some("Carrack: <alerts@example.com>"),
            Some("alerts@example.com\r\nBcc: other@example.com"),
        ] {
            let error = configured_email_sender(sender).unwrap_err();
            assert!(error.to_string().contains(EMAIL_SENDER_VARIABLE));
        }
    }

    #[test]
    fn webhook_delivery_does_not_fail_when_email_sender_is_missing_or_invalid() {
        assert!(
            resolve_email_sink(
                true,
                Some("ops@example.com"),
                None,
                Some("https://carrack.example.com"),
                0,
            )
            .unwrap()
            .is_none()
        );
        assert!(
            resolve_email_sink(
                true,
                Some("ops@example.com"),
                Some("invalid-sender"),
                Some("https://carrack.example.com"),
                0,
            )
            .unwrap()
            .is_none()
        );
        let configured = resolve_email_sink(
            true,
            Some("ops@example.com"),
            Some("Carrack <alerts@example.com>"),
            Some("https://carrack.example.com"),
            480,
        )
        .unwrap()
        .expect("valid email sink");
        assert_eq!(configured.sender, "Carrack <alerts@example.com>");
        assert_eq!(configured.recipient, "ops@example.com");
        assert_eq!(
            configured.console_url.as_deref(),
            Some("https://carrack.example.com/")
        );
        assert_eq!(configured.offset_minutes, 480);

        // Email-only deployments still fail closed when the sender is missing.
        assert!(
            resolve_email_sink(false, Some("ops@example.com"), None, None, 0)
                .err()
                .is_some_and(|err| err.to_string().contains(EMAIL_SENDER_VARIABLE))
        );
    }

    #[test]
    fn email_console_url_requires_a_trusted_https_origin() {
        assert_eq!(
            email_console_url(Some("https://carrack.example.com")),
            Some("https://carrack.example.com/".to_owned()),
        );
        for origin in [
            None,
            Some(""),
            Some("javascript:alert(1)"),
            Some("http://carrack.example.com"),
            Some("https://user@example.com"),
            Some("https://example.com/path"),
            Some("https://example.com/?q=1"),
        ] {
            assert_eq!(email_console_url(origin), None);
        }
    }

    #[test]
    fn retry_backoff_is_bounded() {
        assert_eq!(retry_delay_ms(0), 30_000);
        assert_eq!(retry_delay_ms(1), 60_000);
        assert_eq!(retry_delay_ms(20), 3_600_000);
    }

    #[test]
    fn renders_clio_event_v1_for_critical_and_resolved_alerts() {
        let raw = json!({
            "schema": "carrack-alert-event/v1",
            "event_kind": "opened",
            "alert_id": "al-123",
            "alert_kind": "raw_retention_worker_stalled_critical",
            "severity": "critical",
            "resource_kind": "worker",
            "resource_id": "raw-retention",
            "detail": {"overdue": 12},
            "observed_at_ms": 1_795_845_600_000_u64
        })
        .to_string();
        let encoded = render_clio_event_v1(
            "al-123:opened:1795845600000",
            &raw,
            Some("https://control.example"),
        );
        assert!(encoded.len() <= MAX_CLIO_EVENT_BYTES);
        let clio: Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(clio["version"], 1);
        assert_eq!(clio["source"], "carrack");
        assert_eq!(clio["tier"], "L3");
        assert_eq!(clio["severity"], "critical");
        assert_eq!(clio["triage_policy"], "ai_first");
        assert_eq!(clio["episode_key"], "carrack:al-123");
        assert_eq!(
            clio["evidence_ref"],
            "clio://carrack/worker/raw-retention/al-123"
        );
        assert_eq!(clio["target_url"], "https://control.example/");
        assert_eq!(clio["created_at"], "2026-11-28T06:00:00Z");

        let hermes: Value = serde_json::from_str(&render_event_v1(
            "al-123:opened:1795845600000",
            &serde_json::from_str(&raw).unwrap(),
            None,
            false,
            true,
        ))
        .unwrap();
        assert_eq!(hermes["id"], clio["id"]);
        assert_eq!(hermes["tier"], "L3");
        assert_eq!(hermes["evidence_ref"]["evidence_id"], "al-123");
        assert_eq!(
            hermes["evidence_ref"]["window_ms"],
            json!([1_795_845_300_000_u64, 1_795_845_660_000_u64])
        );
        assert_eq!(
            hermes["evidence_ref"]["hints"][1]["kind"],
            "cloudflare_workers_logs"
        );

        let downgraded: Value = serde_json::from_str(&render_clio_event_v1_with_budget(
            "al-123:reopened:1795845700000",
            &raw,
            None,
            true,
        ))
        .unwrap();
        assert_eq!(downgraded["tier"], "L2");
        assert_eq!(downgraded["triage_policy"], "none");
        assert_eq!(downgraded["labels"]["paging_suppressed"], "episode_budget");

        let resolved_raw = raw.replace("\"opened\"", "\"resolved\"");
        let resolved: Value = serde_json::from_str(&render_clio_event_v1(
            "al-123:resolved:1795845600000",
            &resolved_raw,
            None,
        ))
        .unwrap();
        assert_eq!(resolved["tier"], "L2");
        assert_eq!(resolved["severity"], "info");
        assert_eq!(resolved["triage_policy"], "none");
        assert!(resolved.get("target_url").is_none());
    }

    #[test]
    fn critical_only_paging_and_episode_budget_storm_protection() {
        // Non-critical warnings never page externally.
        assert_eq!(
            decide_episode_paging(None, false, false, 1_000_000),
            PagingDecision::SuppressNonCritical
        );
        // Resolution for an unpaged warning alert does not page either.
        assert_eq!(
            decide_episode_paging(None, false, true, 1_000_000),
            PagingDecision::SuppressNonCritical
        );
        // First L3 critical alert opens a fresh window and pages.
        assert_eq!(
            decide_episode_paging(None, true, false, 1_000_000),
            PagingDecision::AllowPage {
                reset_window: true,
                is_recovery: false,
            }
        );
        let row1 = EpisodeBudgetRow {
            episode_key: "carrack:al-1".to_owned(),
            window_started_at_ms: 1_000_000,
            window_pages_sent: 1,
            suppressed_count: 0,
            last_paged_at_ms: Some(1_000_000),
            episode_paged: 1,
        };
        // Inside 5m cooldown -> storm suppressed.
        assert_eq!(
            decide_episode_paging(Some(&row1), true, false, 1_000_000 + 60_000),
            PagingDecision::SuppressStorm
        );
        // After 5m cooldown and under 3 pages -> allowed.
        assert_eq!(
            decide_episode_paging(
                Some(&row1),
                true,
                false,
                1_000_000 + EPISODE_PAGE_COOLDOWN_MS
            ),
            PagingDecision::AllowPage {
                reset_window: false,
                is_recovery: false,
            }
        );
        // Recovery for a paged L3 episode IS allowed once.
        assert_eq!(
            decide_episode_paging(Some(&row1), false, true, 1_000_000 + 10_000),
            PagingDecision::AllowPage {
                reset_window: false,
                is_recovery: true,
            }
        );
        // Once MAX_PAGES_PER_EPISODE_WINDOW (3) is reached inside the 1h window -> storm suppressed.
        let exhausted = EpisodeBudgetRow {
            window_pages_sent: MAX_PAGES_PER_EPISODE_WINDOW,
            last_paged_at_ms: Some(1_000_000 + 600_000),
            ..row1.clone()
        };
        assert_eq!(
            decide_episode_paging(Some(&exhausted), true, false, 1_000_000 + 1_200_000),
            PagingDecision::SuppressStorm
        );
        // After rolling 1h window expires -> fresh window resets cleanly.
        assert_eq!(
            decide_episode_paging(
                Some(&exhausted),
                true,
                false,
                1_000_000 + EPISODE_BUDGET_WINDOW_MS
            ),
            PagingDecision::AllowPage {
                reset_window: true,
                is_recovery: false,
            }
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end rusqlite test exercises FIFO ordering, retry budget preservation, and recovery crash safety"
    )]
    fn atomic_claim_fifo_ordering_retry_budget_preservation_and_recovery_crash_safety() {
        use rusqlite::{Connection, params};
        use std::fs;
        use std::path::Path;

        let db = Connection::open_in_memory().unwrap();
        let migrations_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
        let mut files: Vec<_> = fs::read_dir(&migrations_dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("sql"))
            .collect();
        files.sort();
        for file in files {
            db.execute_batch(&fs::read_to_string(&file).unwrap())
                .unwrap();
        }
        // Use a deterministic timestamp strictly ahead of live wall clock so
        // MAX(?now, unixepoch('subsec')*1000) equals the test timestamp.
        let t0: i64 = 4_000_000_000_000;
        let lease_ms: i64 = i64::try_from(DELIVERY_CLAIM_LEASE_MS).unwrap();
        let ttl_ms: i64 = i64::try_from(EPISODE_BUDGET_TTL_MS).unwrap();
        let win_ms: i64 = i64::try_from(EPISODE_BUDGET_WINDOW_MS).unwrap();
        let max_pages: i64 = i64::try_from(MAX_PAGES_PER_EPISODE_WINDOW).unwrap();
        let cooldown_ms: i64 = i64::try_from(EPISODE_PAGE_COOLDOWN_MS).unwrap();

        db.execute(
            "INSERT INTO control_alerts VALUES
               ('al-race', 'backup_stalled', 'critical', 'sink', 's1', NULL, NULL,
                'dedupe-race', 'open', '{}', ?1, ?1, NULL, NULL, NULL, NULL)",
            params![t0],
        )
        .unwrap();
        db.execute("DELETE FROM alert_delivery_outbox", []).unwrap();

        let open_payload = json!({
            "event_kind": "opened",
            "alert_id": "al-race",
            "alert_kind": "backup_stalled",
            "severity": "critical",
            "resource_kind": "sink",
            "resource_id": "s1",
            "detail": {},
            "observed_at_ms": t0
        })
        .to_string();
        let resolved_payload = json!({
            "event_kind": "resolved",
            "alert_id": "al-race",
            "alert_kind": "backup_stalled",
            "severity": "critical",
            "resource_kind": "sink",
            "resource_id": "s1",
            "detail": {},
            "observed_at_ms": t0 + 1_000
        })
        .to_string();

        db.execute(
            "INSERT INTO alert_delivery_outbox VALUES
               ('del-open', 'al-race', 'opened', ?1, 'pending', 1, ?2, NULL, 503, 'retry', ?3),
               ('del-resolved', 'al-race', 'resolved', ?4, 'pending', 0, ?3, NULL, NULL, NULL, ?5)",
            params![open_payload, t0 + 30_000, t0, resolved_payload, t0 + 1_000],
        )
        .unwrap();

        // FIFO: del-resolved must wait while del-open is still pending.
        let due_ids: Vec<String> = db
            .prepare(PENDING_DELIVERIES_SQL)
            .unwrap()
            .query_map(params![t0 + 5_000, 8_i64], |r| r.get(0))
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        assert!(due_ids.is_empty());

        assert_eq!(
            db.execute(
                CLAIM_DELIVERY_SQL,
                params![
                    "del-resolved",
                    "claim_worker_a",
                    "carrack:al-race",
                    t0 + 5_000,
                    lease_ms
                ],
            )
            .unwrap(),
            0
        );

        // Attempt 1 on del-open: only one concurrent dispatcher wins.
        let t1 = t0 + 30_000;
        assert_eq!(
            db.execute(
                CLAIM_DELIVERY_SQL,
                params![
                    "del-open",
                    "claim_worker_1",
                    "carrack:al-race",
                    t1,
                    lease_ms
                ],
            )
            .unwrap(),
            1
        );
        assert_eq!(
            db.execute(
                CLAIM_DELIVERY_SQL,
                params![
                    "del-open",
                    "claim_worker_2",
                    "carrack:al-race",
                    t1,
                    lease_ms
                ],
            )
            .unwrap(),
            0
        );

        // First claim reserves 1 budget slot and marks paging_decision='allow_page',
        // leaving episode_paged=0 until send settles as delivered.
        assert_eq!(
            db.execute(
                RESERVE_CRITICAL_BUDGET_INSERT_SQL,
                params!["del-open", "claim_worker_1", "carrack:al-race", t1, ttl_ms],
            )
            .unwrap(),
            1
        );
        assert_eq!(
            db.execute(
                MARK_CLAIM_ALLOW_PAGE_SQL,
                params!["del-open", "claim_worker_1", t1],
            )
            .unwrap(),
            1
        );
        let (pages_sent, paged_before_settle): (i64, i64) = db
            .query_row(
                "SELECT window_pages_sent, episode_paged FROM clio_episode_budgets WHERE episode_key = 'carrack:al-race'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(pages_sent, 1);
        assert_eq!(
            paged_before_settle, 0,
            "episode_paged must stay 0 before successful send"
        );

        // R2-H5: Simulate 4 consecutive transient send failures on the SAME critical delivery.
        // Retries MUST keep paging_decision='allow_page' and consume ZERO extra budget slots!
        for retry_idx in 1..=4_i64 {
            let t_fail = t1 + retry_idx * 40_000;
            let owner = format!("claim_worker_{retry_idx}");
            assert_eq!(
                db.execute(
                    SETTLE_FAILED_SQL,
                    params![
                        "pending",
                        retry_idx + 1,
                        t_fail + 30_000,
                        503_i64,
                        "transient",
                        "del-open",
                        &owner,
                        30_000_i64
                    ],
                )
                .unwrap(),
                1
            );
            assert_eq!(
                db.execute(PARK_CLAIM_FOR_RETRY_SQL, params!["del-open", &owner])
                    .unwrap(),
                1
            );

            let next_owner = format!("claim_worker_{}", retry_idx + 1);
            let t_retry = t_fail + 35_000;
            assert_eq!(
                db.execute(
                    CLAIM_DELIVERY_SQL,
                    params![
                        "del-open",
                        &next_owner,
                        "carrack:al-race",
                        t_retry,
                        lease_ms
                    ],
                )
                .unwrap(),
                1
            );
            assert_eq!(
                db.execute(
                    RESERVE_CRITICAL_BUDGET_UPDATE_SQL,
                    params![
                        "del-open",
                        &next_owner,
                        "carrack:al-race",
                        t_retry,
                        ttl_ms,
                        win_ms,
                        max_pages,
                        cooldown_ms
                    ],
                )
                .unwrap(),
                0
            );
            assert_eq!(
                db.execute(
                    INCREMENT_SUPPRESSED_IF_PENDING_SQL,
                    params!["del-open", &next_owner, "carrack:al-race", t_retry, ttl_ms],
                )
                .unwrap(),
                0
            );
            let persisted_decision: String = db
                .query_row(
                    "SELECT paging_decision FROM clio_delivery_claims WHERE delivery_id = 'del-open'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(persisted_decision, "allow_page");
        }
        let (pages_after_retries, suppressed_after_retries): (i64, i64) = db
            .query_row(
                "SELECT window_pages_sent, suppressed_count FROM clio_episode_budgets WHERE episode_key = 'carrack:al-race'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(pages_after_retries, 1, "retries must never burn own budget");
        assert_eq!(
            suppressed_after_retries, 0,
            "retries must never self-suppress"
        );

        // Attempt 5 finally succeeds -> settle_delivered flips episode_paged = 1 and deletes claim!
        let t_ok = t1 + 250_000;
        assert_eq!(
            db.execute(
                SETTLE_DELIVERED_SQL,
                params![
                    t_ok,
                    200_i64,
                    Option::<&str>::None,
                    "del-open",
                    "claim_worker_5"
                ],
            )
            .unwrap(),
            1
        );
        assert_eq!(
            db.execute(
                MARK_EPISODE_PAGED_ON_DELIVERED_SQL,
                params![
                    t_ok,
                    ttl_ms,
                    "carrack:al-race",
                    "del-open",
                    "claim_worker_5",
                    win_ms
                ],
            )
            .unwrap(),
            1
        );
        assert_eq!(
            db.execute(RELEASE_CLAIM_SQL, params!["del-open", "claim_worker_5"])
                .unwrap(),
            1
        );
        let paged_after_ok: i64 = db
            .query_row(
                "SELECT episode_paged FROM clio_episode_budgets WHERE episode_key = 'carrack:al-race'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(paged_after_ok, 1);

        // Recovery claim: marks paging_decision='allow_recovery' WITHOUT clearing episode_paged!
        let t_rec = t_ok + 1_000;
        assert_eq!(
            db.execute(
                CLAIM_DELIVERY_SQL,
                params![
                    "del-resolved",
                    "claim_rec_1",
                    "carrack:al-race",
                    t_rec,
                    lease_ms
                ],
            )
            .unwrap(),
            1
        );
        assert_eq!(
            db.execute(
                MARK_CLAIM_ALLOW_RECOVERY_SQL,
                params!["del-resolved", "claim_rec_1", "carrack:al-race"],
            )
            .unwrap(),
            1
        );
        // Crash simulation: claim_rec_1 disappears without settling; episode_paged MUST remain 1!
        let paged_after_crash: i64 = db
            .query_row(
                "SELECT episode_paged FROM clio_episode_budgets WHERE episode_key = 'carrack:al-race'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            paged_after_crash, 1,
            "crash after recovery claim must not clear episode_paged"
        );

        // After lease expires, claim_rec_2 takes over, still sees paging_decision='allow_recovery',
        // sends, and clears episode_paged = 0 ONLY on settle_delivered!
        let t_rec2 = t_rec + lease_ms + 1_000;
        assert_eq!(
            db.execute(
                CLAIM_DELIVERY_SQL,
                params![
                    "del-resolved",
                    "claim_rec_2",
                    "carrack:al-race",
                    t_rec2,
                    lease_ms
                ],
            )
            .unwrap(),
            1
        );
        let rec_decision: String = db
            .query_row(
                "SELECT paging_decision FROM clio_delivery_claims WHERE delivery_id = 'del-resolved'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(rec_decision, "allow_recovery");
        assert_eq!(
            db.execute(
                SETTLE_DELIVERED_SQL,
                params![
                    t_rec2,
                    200_i64,
                    Option::<&str>::None,
                    "del-resolved",
                    "claim_rec_2"
                ],
            )
            .unwrap(),
            1
        );
        assert_eq!(
            db.execute(
                CLEAR_EPISODE_PAGED_ON_RECOVERY_DELIVERED_SQL,
                params![
                    t_rec2,
                    ttl_ms,
                    "carrack:al-race",
                    "del-resolved",
                    "claim_rec_2"
                ],
            )
            .unwrap(),
            1
        );
        assert_eq!(
            db.execute(RELEASE_CLAIM_SQL, params!["del-resolved", "claim_rec_2"])
                .unwrap(),
            1
        );
        let paged_final: i64 = db
            .query_row(
                "SELECT episode_paged FROM clio_episode_budgets WHERE episode_key = 'carrack:al-race'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(paged_final, 0);

        // R3-M6: Even if clio_episode_budgets was absent before delivery settled,
        // MARK_EPISODE_PAGED_ON_DELIVERED_SQL atomically upserts episode_paged = 1.
        let t_upsert = t_rec2 + 10_000;
        db.execute(
            "INSERT INTO control_alerts (
                 alert_id, alert_kind, severity, resource_kind, resource_id, dedupe_key,
                 state, detail_json, first_observed_at_ms, last_observed_at_ms
             ) VALUES ('al-upsert', 'test', 'critical', 'sink', 's1', 'dk-upsert', 'open', '{}', ?1, ?1)",
            params![t_upsert],
        )
        .unwrap();
        db.execute(
            "INSERT INTO alert_delivery_outbox (
                 delivery_id, alert_id, event_kind, payload_json, state,
                 attempt_count, next_attempt_at_ms, created_at_ms
             ) VALUES ('del-upsert', 'al-upsert', 'opened', '{}', 'pending', 0, ?1, ?1)",
            params![t_upsert],
        )
        .unwrap();
        db.execute(
            "INSERT INTO clio_delivery_claims (
                 delivery_id, claim_owner, episode_key, paging_decision,
                 budget_reserved, claimed_at_ms, lease_expires_at_ms
             ) VALUES ('del-upsert', 'claim_upsert', 'carrack:al-upsert', 'allow_page', 1, ?1, ?2)",
            params![t_upsert, t_upsert + lease_ms],
        )
        .unwrap();
        assert_eq!(
            db.execute(
                SETTLE_DELIVERED_SQL,
                params![
                    t_upsert,
                    200_i64,
                    Option::<&str>::None,
                    "del-upsert",
                    "claim_upsert"
                ],
            )
            .unwrap(),
            1
        );
        assert_eq!(
            db.execute(
                MARK_EPISODE_PAGED_ON_DELIVERED_SQL,
                params![
                    t_upsert,
                    ttl_ms,
                    "carrack:al-upsert",
                    "del-upsert",
                    "claim_upsert",
                    win_ms
                ],
            )
            .unwrap(),
            1
        );
        let upserted_paged: i64 = db
            .query_row(
                "SELECT episode_paged FROM clio_episode_budgets WHERE episode_key = 'carrack:al-upsert'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            upserted_paged, 1,
            "settling an allow_page delivery must restore episode_paged=1 even if budget row was absent"
        );
    }

    #[test]
    fn send_timeout_clamps_strictly_inside_remaining_claim_lease() {
        assert_eq!(
            compute_send_timeout_ms(100_000, 40_000),
            Some(DELIVERY_SEND_TIMEOUT_MS)
        );
        assert_eq!(compute_send_timeout_ms(100_000, 88_000), Some(7_000));
        assert_eq!(compute_send_timeout_ms(100_000, 95_000), None);
        assert_eq!(compute_send_timeout_ms(100_000, 100_500), None);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end SQLite test for delayed page cooldown and email send-start barrier"
    )]
    fn delayed_page_advances_cooldown_without_recounting_and_email_send_start_fences_resend() {
        use rusqlite::{Connection, params};

        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE alert_delivery_outbox (
                 delivery_id TEXT PRIMARY KEY,
                 alert_id TEXT NOT NULL,
                 event_kind TEXT NOT NULL,
                 payload_json TEXT NOT NULL,
                 state TEXT NOT NULL,
                 attempt_count INTEGER NOT NULL DEFAULT 0,
                 next_attempt_at_ms INTEGER NOT NULL,
                 delivered_at_ms INTEGER,
                 last_http_status INTEGER,
                 last_error TEXT,
                 created_at_ms INTEGER NOT NULL
             );
             CREATE TABLE clio_delivery_claims (
                 delivery_id TEXT PRIMARY KEY,
                 claim_owner TEXT,
                 episode_key TEXT,
                 paging_decision TEXT NOT NULL DEFAULT 'pending',
                 budget_reserved INTEGER NOT NULL DEFAULT 0,
                 budget_reserved_at_ms INTEGER,
                 send_started_at_ms INTEGER,
                 send_channel TEXT,
                 claimed_at_ms INTEGER NOT NULL,
                 lease_expires_at_ms INTEGER NOT NULL
             ) WITHOUT ROWID;
             CREATE TABLE clio_episode_budgets (
                 episode_key TEXT PRIMARY KEY,
                 window_started_at_ms INTEGER NOT NULL,
                 window_pages_sent INTEGER NOT NULL,
                 suppressed_count INTEGER NOT NULL DEFAULT 0,
                 last_paged_at_ms INTEGER,
                 last_paged_severity TEXT,
                 episode_paged INTEGER NOT NULL DEFAULT 0,
                 expires_at_ms INTEGER NOT NULL,
                 updated_at_ms INTEGER NOT NULL
             ) WITHOUT ROWID;",
        )
        .unwrap();

        let now_live: i64 = db
            .query_row(
                "SELECT CAST(unixepoch('subsec') * 1000 AS INTEGER)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let t0 = now_live + 1_000_000;
        let t_retry_delivered = t0 + i64::try_from(EPISODE_PAGE_COOLDOWN_MS).unwrap() + 60_000;
        let ttl = i64::try_from(EPISODE_BUDGET_TTL_MS).unwrap();
        let window = i64::try_from(EPISODE_BUDGET_WINDOW_MS).unwrap();
        let cooldown = i64::try_from(EPISODE_PAGE_COOLDOWN_MS).unwrap();
        let max_pages = i64::try_from(MAX_PAGES_PER_EPISODE_WINDOW).unwrap();
        let lease = i64::try_from(DELIVERY_CLAIM_LEASE_MS).unwrap();
        let safety = i64::try_from(CLAIM_SEND_SAFETY_BUFFER_MS).unwrap();

        // R4-M9: delayed retry delivered within the same window MUST advance last_paged_at_ms
        // without double-counting window_pages_sent.
        db.execute(
            "INSERT INTO alert_delivery_outbox VALUES
               ('del-delay', 'al-delay', 'opened', '{}', 'delivered', 2, ?1, ?2, 200, NULL, ?1)",
            params![t0, t_retry_delivered],
        )
        .unwrap();
        db.execute(
            "INSERT INTO clio_delivery_claims VALUES
               ('del-delay', 'owner-delay-1', 'carrack:al-delay', 'allow_page', 1, ?1, NULL, NULL, ?2, ?3)",
            params![t0, t_retry_delivered, t_retry_delivered + lease],
        )
        .unwrap();
        db.execute(
            "INSERT INTO clio_episode_budgets VALUES
               ('carrack:al-delay', ?1, 1, 0, ?1, 'critical', 0, ?2, ?1)",
            params![t0, t0 + ttl],
        )
        .unwrap();
        assert_eq!(
            db.execute(
                MARK_EPISODE_PAGED_ON_DELIVERED_SQL,
                params![
                    t_retry_delivered,
                    ttl,
                    "carrack:al-delay",
                    "del-delay",
                    "owner-delay-1",
                    window
                ],
            )
            .unwrap(),
            1
        );
        let (window_count, last_paged_ms, is_episode_paged): (i64, i64, i64) = db
            .query_row(
                "SELECT window_pages_sent, last_paged_at_ms, episode_paged
                   FROM clio_episode_budgets WHERE episode_key = 'carrack:al-delay'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(
            window_count, 1,
            "same-window delayed delivery must preserve reservation count without double-counting"
        );
        assert_eq!(
            last_paged_ms, t_retry_delivered,
            "delayed delivery must advance cooldown timestamp to actual delivery time"
        );
        assert_eq!(is_episode_paged, 1);

        // F22: delayed retry delivered ACROSS the 1h window boundary MUST charge the new window
        // so at most 2 more pages (total 3, never 4) can be admitted in the delivery hour.
        let t_cross_delivered = t0 + window + 60_000;
        db.execute(
            "INSERT INTO alert_delivery_outbox VALUES
               ('del-cross', 'al-cross', 'opened', '{}', 'delivered', 2, ?1, ?2, 200, NULL, ?1)",
            params![t0, t_cross_delivered],
        )
        .unwrap();
        db.execute(
            "INSERT INTO clio_delivery_claims VALUES
               ('del-cross', 'owner-cross-1', 'carrack:al-cross', 'allow_page', 1, ?1, NULL, NULL, ?2, ?3)",
            params![t0, t_cross_delivered, t_cross_delivered + lease],
        )
        .unwrap();
        db.execute(
            "INSERT INTO clio_episode_budgets VALUES
               ('carrack:al-cross', ?1, 2, 1, ?1, 'critical', 0, ?2, ?1)",
            params![t0, t0 + ttl],
        )
        .unwrap();
        assert_eq!(
            db.execute(
                MARK_EPISODE_PAGED_ON_DELIVERED_SQL,
                params![
                    t_cross_delivered,
                    ttl,
                    "carrack:al-cross",
                    "del-cross",
                    "owner-cross-1",
                    window
                ],
            )
            .unwrap(),
            1
        );
        let (cross_win_start, cross_count): (i64, i64) = db
            .query_row(
                "SELECT window_started_at_ms, window_pages_sent
                   FROM clio_episode_budgets WHERE episode_key = 'carrack:al-cross'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(cross_win_start, t_cross_delivered);
        assert_eq!(cross_count, 1);
        // Only 2 more pages may be admitted within the new 1h window; the 3rd additional (4th total) MUST be suppressed!
        for i in 1_i64..=3 {
            let del_id = format!("del-cross-next-{i}");
            let owner = format!("owner-cross-next-{i}");
            let t_next = t_cross_delivered + i * (cooldown + 60_000);
            db.execute(
                "INSERT INTO clio_delivery_claims VALUES
                   (?1, ?2, 'carrack:al-cross', 'pending', 0, NULL, NULL, NULL, ?3, ?4)",
                params![del_id, owner, t_next, t_next + lease],
            )
            .unwrap();
            let admitted = db
                .execute(
                    RESERVE_CRITICAL_BUDGET_UPDATE_SQL,
                    params![
                        del_id,
                        owner,
                        "carrack:al-cross",
                        t_next,
                        ttl,
                        window,
                        max_pages,
                        cooldown
                    ],
                )
                .unwrap();
            if i <= 2 {
                assert_eq!(
                    admitted, 1,
                    "page {i} after cross-window delivery should be admitted"
                );
            } else {
                assert_eq!(
                    admitted, 0,
                    "4th page in the delivery hour MUST be suppressed"
                );
            }
        }

        // R4-M2: email send-start barrier is owner-fenced and survives claim expiry.
        db.execute(
            "INSERT INTO alert_delivery_outbox VALUES
               ('del-email', 'al-email', 'opened', '{}', 'pending', 0, ?1, NULL, NULL, NULL, ?1)",
            params![t0],
        )
        .unwrap();
        assert_eq!(
            db.execute(
                CLAIM_DELIVERY_SQL,
                params!["del-email", "owner-email-1", "carrack:al-email", t0, lease],
            )
            .unwrap(),
            1
        );
        // Wrong owner cannot mark send-start.
        assert_eq!(
            db.execute(
                MARK_EMAIL_SEND_STARTED_SQL,
                params!["del-email", "wrong-owner-1", t0, safety],
            )
            .unwrap(),
            0
        );
        // Insufficient lease headroom cannot mark send-start.
        assert_eq!(
            db.execute(
                MARK_EMAIL_SEND_STARTED_SQL,
                params!["del-email", "owner-email-1", t0 + lease - safety, safety],
            )
            .unwrap(),
            0
        );
        // Active owner with sufficient lease headroom records send-start.
        assert_eq!(
            db.execute(
                MARK_EMAIL_SEND_STARTED_SQL,
                params!["del-email", "owner-email-1", t0 + 1_000, safety],
            )
            .unwrap(),
            1
        );
        // After lease expiry (simulating crash after binding accept), re-claim MUST preserve
        // send_started_at_ms + send_channel so dispatch dead-letters without resending.
        let t_after_expiry = t0 + lease + 5_000;
        assert_eq!(
            db.execute(
                CLAIM_DELIVERY_SQL,
                params![
                    "del-email",
                    "owner-email-2",
                    "carrack:al-email",
                    t_after_expiry,
                    lease
                ],
            )
            .unwrap(),
            1
        );
        let (started, channel): (Option<i64>, Option<String>) = db
            .query_row(
                "SELECT send_started_at_ms, send_channel
                   FROM clio_delivery_claims
                  WHERE delivery_id = 'del-email' AND claim_owner = 'owner-email-2'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(started, Some(t0 + 1_000));
        assert_eq!(channel.as_deref(), Some("email"));
        // Second send-start attempt is blocked even for the new owner.
        assert_eq!(
            db.execute(
                MARK_EMAIL_SEND_STARTED_SQL,
                params!["del-email", "owner-email-2", t_after_expiry, safety],
            )
            .unwrap(),
            0
        );

        // R5-M9: Delayed delivery right before window rollover MUST still enforce
        // cooldown after window_started_at_ms expires!
        let win_ms = i64::try_from(EPISODE_BUDGET_WINDOW_MS).unwrap();
        let cd_ms = i64::try_from(EPISODE_PAGE_COOLDOWN_MS).unwrap();
        let max_pages = i64::try_from(MAX_PAGES_PER_EPISODE_WINDOW).unwrap();
        let t_late_delivery = t0 + win_ms - 1_000;
        let t_after_rollover = t0 + win_ms + 1_000; // Only 2s after delivery!
        db.execute(
            "INSERT INTO clio_episode_budgets VALUES
               ('carrack:al-rollover', ?1, 1, 0, ?2, 'critical', 1, ?3, ?2)",
            params![t0, t_late_delivery, t_late_delivery + ttl],
        )
        .unwrap();
        db.execute(
            "INSERT INTO alert_delivery_outbox VALUES
               ('del-roll-1', 'al-rollover', 'opened', '{}', 'pending', 0, ?1, NULL, NULL, NULL, ?1)",
            params![t_after_rollover],
        )
        .unwrap();
        db.execute(
            "INSERT INTO clio_delivery_claims VALUES
               ('del-roll-1', 'owner-roll-1', 'carrack:al-rollover', 'pending', 0, NULL, NULL, NULL, ?1, ?2)",
            params![t_after_rollover, t_after_rollover + lease],
        )
        .unwrap();
        assert_eq!(
            db.execute(
                RESERVE_CRITICAL_BUDGET_UPDATE_SQL,
                params![
                    "del-roll-1",
                    "owner-roll-1",
                    "carrack:al-rollover",
                    t_after_rollover,
                    ttl,
                    win_ms,
                    max_pages,
                    cd_ms
                ],
            )
            .unwrap(),
            0,
            "window rollover MUST NOT bypass delayed-delivery cooldown"
        );
        // Once cooldown elapses after the delayed delivery, rollover reset succeeds!
        let t_after_cooldown = t_late_delivery + cd_ms;
        assert_eq!(
            db.execute(
                RESERVE_CRITICAL_BUDGET_UPDATE_SQL,
                params![
                    "del-roll-1",
                    "owner-roll-1",
                    "carrack:al-rollover",
                    t_after_cooldown,
                    ttl,
                    win_ms,
                    max_pages,
                    cd_ms
                ],
            )
            .unwrap(),
            1,
            "critical page after both window rollover and cooldown should succeed"
        );
        // Pure Rust reference decision matches SQL identically across rollover.
        let rolled_row = EpisodeBudgetRow {
            episode_key: "carrack:al-rollover".to_owned(),
            window_started_at_ms: u64::try_from(t0).unwrap(),
            window_pages_sent: 1,
            suppressed_count: 0,
            last_paged_at_ms: Some(u64::try_from(t_late_delivery).unwrap()),
            episode_paged: 1,
        };
        assert_eq!(
            decide_episode_paging(
                Some(&rolled_row),
                true,
                false,
                u64::try_from(t_after_rollover).unwrap()
            ),
            PagingDecision::SuppressStorm
        );
        assert_eq!(
            decide_episode_paging(
                Some(&rolled_row),
                true,
                false,
                u64::try_from(t_after_cooldown).unwrap()
            ),
            PagingDecision::AllowPage {
                reset_window: true,
                is_recovery: false
            }
        );
    }
}
