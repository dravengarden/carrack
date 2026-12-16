//! Authenticated, lease-checked operator cutover from V1 raw retention to
//! V2 quorum-controlled retention.

use super::{commit_v2_dataset_retention_cutover, value_u64};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use worker::d1::D1Database;
use worker::wasm_bindgen::JsValue;
use worker::{Request, Response, Result};

const CUTOVER_LEASE_MS: u64 = 5 * 60 * 1000;

const CLAIM_CUTOVER_LEASE_SQL: &str = "UPDATE task_raw_retention_worker
    SET lease_owner = ?1, lease_expires_at_ms = ?2
  WHERE worker_id = 'raw-retention'
    AND lease_expires_at_ms <= MAX(?3, CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER))";

const RELEASE_CUTOVER_LEASE_SQL: &str = "UPDATE task_raw_retention_worker
    SET lease_owner = NULL, lease_expires_at_ms = 0
  WHERE worker_id = 'raw-retention' AND lease_owner = ?1";

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CutoverInput {
    schema: String,
    audit_reason: String,
    #[serde(default)]
    quarantine_fenced_decisions: bool,
}

#[derive(Deserialize)]
struct AuditRow {
    detail_json: String,
}

#[derive(Deserialize)]
struct HoldRow {
    scope_kind: String,
    scope_id: String,
    expires_at_ms: Option<u64>,
    released_at_ms: Option<u64>,
}

#[derive(Deserialize)]
struct OwnerRow {
    retention_owner: String,
    hold_id: Option<String>,
}

struct CutoverOutcome {
    quarantined: u64,
    committed: bool,
    hold_id: String,
}

enum CutoverError {
    IdempotencyConflict,
    Blocked(String),
    Internal(worker::Error),
}

impl From<worker::Error> for CutoverError {
    fn from(error: worker::Error) -> Self {
        Self::Internal(error)
    }
}

fn valid_dataset_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn valid_audit_reason(value: &str) -> bool {
    let trimmed = value.trim();
    (10..=512).contains(&trimmed.len()) && !trimmed.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn deterministic_v2_hold_id(dataset_id: &str) -> String {
    let digest = Sha256::digest(format!("v2-quorum-retention-hold:v1\0{dataset_id}"));
    format!("hold_v2_ret_{}", &hex::encode(digest)[..32])
}

fn fresh_v2_hold_id(dataset_id: &str, lease_owner: &str) -> String {
    let digest = Sha256::digest(format!(
        "v2-quorum-retention-hold:v1\0{dataset_id}\0{lease_owner}"
    ));
    format!("hold_v2_ret_{}", &hex::encode(digest)[..32])
}

fn validate_cutover_request(
    dataset_id: &str,
    idempotency_key: &str,
    body: &str,
) -> std::result::Result<CutoverInput, (&'static str, &'static str)> {
    if body.len() > 4096
        || !(16..=128).contains(&idempotency_key.len())
        || idempotency_key.bytes().any(|b| b < 0x20 || b == 0x7f)
        || !valid_dataset_id(dataset_id)
    {
        return Err((
            "invalid_request",
            "Expected valid dataset_id, bounded body, and idempotency-key header",
        ));
    }
    let input: CutoverInput = serde_json::from_str(body).map_err(|_| {
        (
            "invalid_request",
            "Expected typed V2 dataset retention cutover payload",
        )
    })?;
    if input.schema != "carrack-v2-dataset-retention-cutover/v1"
        || !valid_audit_reason(&input.audit_reason)
    {
        return Err((
            "invalid_request",
            "Expected cutover schema and bounded printable audit_reason",
        ));
    }
    Ok(input)
}

/// Handles `POST /api/v1/retention/datasets/<dataset_id>:v2-cutover`.
///
/// Acquires an exclusive `cutover:*` lease on `task_raw_retention_worker`,
/// re-checks idempotency under the lease, selects a qualifying non-expiring
/// dataset hold ID (allocating a fresh audited ID if the deterministic ID is
/// occupied by a historical released/expiring hold), commits optional
/// quarantine + hold + `v2_quorum_controller` ownership + audits inside ONE
/// atomic D1 batch, verifies V2 ownership, and always releases the lease.
pub async fn handle(
    request: &mut Request,
    database: &D1Database,
    dataset_id: &str,
) -> Result<Response> {
    let body = request.text().await?;
    let key = request
        .headers()
        .get("idempotency-key")?
        .unwrap_or_default();
    let input = match validate_cutover_request(dataset_id, &key, &body) {
        Ok(parsed) => parsed,
        Err((code, message)) => return crate::http::error_response(code, message, 400),
    };
    let intent_detail = serde_json::json!({
        "dataset_id": dataset_id,
        "request": input,
    })
    .to_string();
    let intent_audit_id = format!(
        "audit_{}",
        &hex::encode(Sha256::digest(format!(
            "v2-dataset-retention-cutover:v1\0{dataset_id}\0{key}"
        )))[..40]
    );
    if has_conflicting_intent(database, &intent_audit_id, &intent_detail).await? {
        return crate::http::error_response(
            "idempotency_conflict",
            "Cutover idempotency-key was bound to another request",
            409,
        );
    }

    let now_ms = worker::Date::now().as_millis();
    let mut random = [0_u8; 16];
    getrandom::getrandom(&mut random)
        .map_err(|error| worker::Error::RustError(error.to_string()))?;
    let lease_owner = format!("cutover:{}", hex::encode(random));
    let claim = database.prepare(CLAIM_CUTOVER_LEASE_SQL).bind(&[
        JsValue::from_str(&lease_owner),
        value_u64(now_ms.saturating_add(CUTOVER_LEASE_MS))?,
        value_u64(now_ms)?,
    ])?;
    if crate::d1_compat::run_changes(&claim).await? != 1 {
        return crate::http::error_response(
            "raw_retention_lease_busy",
            "Raw-retention worker lease is currently held; retry cutover after active pass completes",
            409,
        );
    }

    let outcome = execute_leased_cutover(
        database,
        dataset_id,
        &lease_owner,
        now_ms,
        &input,
        &intent_audit_id,
        &intent_detail,
    )
    .await;

    // Always release the cutover lease regardless of success or error.
    let _ = database
        .prepare(RELEASE_CUTOVER_LEASE_SQL)
        .bind(&[JsValue::from_str(&lease_owner)])?
        .run()
        .await;

    match outcome {
        Ok(result) => Ok(Response::from_json(&serde_json::json!({
            "schema": "carrack-v2-dataset-retention-cutover-result/v1",
            "dataset_id": dataset_id,
            "retention_owner": "v2_quorum_controller",
            "hold_id": result.hold_id,
            "quarantined_decisions": result.quarantined,
            "committed": result.committed,
        }))?
        .with_headers(crate::http::no_store_headers()?)),
        Err(CutoverError::IdempotencyConflict) => crate::http::error_response(
            "idempotency_conflict",
            "Cutover idempotency-key was bound to another request",
            409,
        ),
        Err(CutoverError::Blocked(message)) => crate::http::error_response(
            "v2_cutover_blocked",
            &format!("V2 dataset retention cutover rejected: {message}"),
            409,
        ),
        Err(CutoverError::Internal(error)) => crate::http::error_response(
            "v2_cutover_blocked",
            &format!("V2 dataset retention cutover rejected: {error}"),
            409,
        ),
    }
}

async fn has_conflicting_intent(
    database: &D1Database,
    intent_audit_id: &str,
    intent_detail: &str,
) -> Result<bool> {
    let previous = database
        .prepare("SELECT detail_json FROM audit_events WHERE audit_event_id = ?1")
        .bind(&[JsValue::from_str(intent_audit_id)])?
        .first::<AuditRow>(None)
        .await?;
    Ok(previous.is_some_and(|row| row.detail_json != intent_detail))
}

async fn resolve_qualifying_hold_id(
    database: &D1Database,
    dataset_id: &str,
    lease_owner: &str,
) -> Result<String> {
    let default_id = deterministic_v2_hold_id(dataset_id);
    let existing = database
        .prepare(
            "SELECT scope_kind, scope_id, expires_at_ms, released_at_ms
               FROM retention_holds
              WHERE retention_hold_id = ?1",
        )
        .bind(&[JsValue::from_str(&default_id)])?
        .first::<HoldRow>(None)
        .await?;
    match existing {
        None => Ok(default_id),
        Some(row)
            if row.scope_kind == "dataset"
                && row.scope_id == dataset_id
                && row.expires_at_ms.is_none()
                && row.released_at_ms.is_none() =>
        {
            Ok(default_id)
        }
        Some(_) => Ok(fresh_v2_hold_id(dataset_id, lease_owner)),
    }
}

async fn execute_leased_cutover(
    database: &D1Database,
    dataset_id: &str,
    lease_owner: &str,
    now_ms: u64,
    input: &CutoverInput,
    intent_audit_id: &str,
    intent_detail: &str,
) -> std::result::Result<CutoverOutcome, CutoverError> {
    // Re-check idempotency under the exclusive cutover lease so two concurrent
    // requests carrying the same idempotency-key with different payloads can
    // never both receive a successful response.
    if has_conflicting_intent(database, intent_audit_id, intent_detail).await? {
        return Err(CutoverError::IdempotencyConflict);
    }

    let hold_id = resolve_qualifying_hold_id(database, dataset_id, lease_owner).await?;
    let batch = commit_v2_dataset_retention_cutover(
        database,
        dataset_id,
        &hold_id,
        lease_owner,
        "operator",
        now_ms,
        input.audit_reason.trim(),
        input.quarantine_fenced_decisions,
        Some((intent_audit_id, intent_detail)),
    )
    .await?;

    let effective_hold_id = if batch.committed {
        hold_id
    } else {
        // Re-check idempotency before returning replay success.
        if has_conflicting_intent(database, intent_audit_id, intent_detail).await? {
            return Err(CutoverError::IdempotencyConflict);
        }
        // Distinguish a true idempotent replay (dataset already owned by V2)
        // from an unexpected non-commit where the dataset is still under V1.
        let owner = database
            .prepare(
                "SELECT retention_owner, hold_id
                   FROM dataset_retention_owners
                  WHERE dataset_id = ?1",
            )
            .bind(&[JsValue::from_str(dataset_id)])?
            .first::<OwnerRow>(None)
            .await?;
        match owner {
            Some(row)
                if row.retention_owner == "v2_quorum_controller"
                    && row.hold_id.as_deref().is_some_and(|id| !id.is_empty()) =>
            {
                row.hold_id.unwrap_or(hold_id)
            }
            _ => {
                return Err(CutoverError::Blocked(
                    "cutover did not commit; dataset remains under v1 retention".to_owned(),
                ));
            }
        }
    };
    Ok(CutoverOutcome {
        quarantined: batch.quarantined_decisions,
        committed: batch.committed,
        hold_id: effective_hold_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dataset_id_and_hold_id_validation() {
        assert!(valid_dataset_id("hyperliquid-realtime"));
        assert!(!valid_dataset_id(""));
        assert!(!valid_dataset_id("../escape"));
        assert!(!valid_dataset_id("bad/path"));
        let hold_a = deterministic_v2_hold_id("hyperliquid-realtime");
        let hold_b = deterministic_v2_hold_id("hyperliquid-realtime");
        assert_eq!(hold_a, hold_b);
        assert!(hold_a.starts_with("hold_v2_ret_"));
        let fresh = fresh_v2_hold_id("hyperliquid-realtime", "cutover:abcd");
        assert!(fresh.starts_with("hold_v2_ret_"));
        assert_ne!(fresh, hold_a);
    }

    #[test]
    fn validate_cutover_request_enforces_schema_bounds_controls_and_unknown_fields() {
        let valid_key = "idem-cutover-key-0123456789";
        let valid_body = r#"{"schema":"carrack-v2-dataset-retention-cutover/v1","audit_reason":"enable v2 quorum retention for dataset"}"#;
        let parsed = validate_cutover_request("hl-mainnet-archive", valid_key, valid_body).unwrap();
        assert!(!parsed.quarantine_fenced_decisions);

        let with_quarantine = r#"{"schema":"carrack-v2-dataset-retention-cutover/v1","audit_reason":"quarantine prequeued v2 decisions","quarantine_fenced_decisions":true}"#;
        assert!(
            validate_cutover_request("hl-mainnet-archive", valid_key, with_quarantine)
                .unwrap()
                .quarantine_fenced_decisions
        );

        assert!(validate_cutover_request("../bad", valid_key, valid_body).is_err());
        assert!(validate_cutover_request("hl-mainnet-archive", "short", valid_body).is_err());
        assert!(
            validate_cutover_request("hl-mainnet-archive", "idem-cutover-key-\0bad", valid_body)
                .is_err()
        );
        assert!(
            validate_cutover_request(
                "hl-mainnet-archive",
                valid_key,
                r#"{"schema":"wrong/v1","audit_reason":"long enough reason"}"#
            )
            .is_err()
        );
        assert!(
            validate_cutover_request(
                "hl-mainnet-archive",
                valid_key,
                r#"{"schema":"carrack-v2-dataset-retention-cutover/v1","audit_reason":"short"}"#
            )
            .is_err()
        );
        assert!(
            validate_cutover_request(
                "hl-mainnet-archive",
                valid_key,
                r#"{"schema":"carrack-v2-dataset-retention-cutover/v1","audit_reason":"embedded nul \u0000 reason"}"#
            )
            .is_err()
        );
        assert!(
            validate_cutover_request(
                "hl-mainnet-archive",
                valid_key,
                r#"{"schema":"carrack-v2-dataset-retention-cutover/v1","audit_reason":"long enough reason","extra":true}"#
            )
            .is_err()
        );
    }
}
