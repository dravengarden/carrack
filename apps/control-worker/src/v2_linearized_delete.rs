//! Linearized V2 `delete_committed` authority, transaction-resolved deciding
//! policy evaluation, epoch-pinned paginated `pending_reconcile_cursor`,
//! post-delete verification, and bounded Class B `ingest_copy_deletions`
//! compaction (Carrack Architecture V2 Revision 12, §4.3 & §8.2).

use std::collections::BTreeSet;

use carrack_backup_contract::dataset_policy::{
    DiscardPolicyMode, EffectiveDatasetPolicy, MAX_D1_SAFE_INTEGER, Replayability,
    RetrospectiveScope,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use worker::d1::D1Database;
use worker::{Date, Request, Response, Result};

use crate::d1_compat;
use crate::dataset_policy_support::{
    IDEMPOTENCY_TTL_MS, MAX_PRESET_REQUEST_BYTES, conflict_or_replay, find_idempotency,
    json_response, read_idempotent_json, replay_idempotency, sha256_hex, valid_audit_reason,
    value_opt_string, value_string, value_u64,
};
use crate::http::error_response;

const MAX_RECONCILE_PAGE_LIMIT: u64 = 100;
const DEFAULT_RECONCILE_PAGE_LIMIT: u64 = 50;
const MAX_COMPACT_BATCH_LIMIT: u64 = 500;

/// Copy table managed by the V2 linearized delete controller.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum V2CopyTable {
    /// Class C compacted packs + permanent tombstones (never deleted).
    StagingCopies,
    /// Class B bounded 5m ingest packs (compacted only after `deletion_verified`).
    IngestCopyDeletions,
}

impl V2CopyTable {
    /// Exact SQL table identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StagingCopies => "staging_copies",
            Self::IngestCopyDeletions => "ingest_copy_deletions",
        }
    }

    /// Parses exact SQL table name.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "staging_copies" => Some(Self::StagingCopies),
            "ingest_copy_deletions" => Some(Self::IngestCopyDeletions),
            _ => None,
        }
    }
}

/// One activation row joined with its immutable `EffectiveDatasetPolicy` and
/// verified approval presence, used for pure deciding-policy resolution.
#[derive(Clone, Debug)]
pub struct ActivationPolicySnapshot {
    /// Strictly monotonic per-dataset activation sequence (`>= 1`).
    pub activation_seq: u64,
    /// Exhaustive transition classification stored at activation time.
    pub change_class: String,
    /// Content-addressed digest of `effective_policy`.
    pub policy_content_digest_hex: String,
    /// Optional closed retrospective scope (present only on approved overrides).
    pub retrospective_scope: Option<RetrospectiveScope>,
    /// True iff `approval_ref` matched a verified row in `dataset_policy_approvals`
    /// with matching `retrospective_scope_digest_hex`.
    pub approval_verified: bool,
    /// Materialized effective policy for this activation.
    pub effective_policy: EffectiveDatasetPolicy,
}

/// Transaction-resolved deciding policy for one copy.
#[derive(Clone, Debug)]
pub struct ResolvedDecidingPolicy<'a> {
    /// Birth activation or latest approved retrospective override covering the copy.
    pub effective_base_seq: u64,
    /// Canonical deciding activation sequence stored on `delete_committed`.
    pub deciding_activation_seq: u64,
    /// Policy digest of `deciding_activation_seq`.
    pub deciding_policy_digest_hex: &'a str,
    /// All non-superseded governing activations whose safety floors must hold
    /// simultaneously (`effective_base_seq` + every later `safety_tightening_existing_principals`).
    pub governing: Vec<&'a ActivationPolicySnapshot>,
}

/// Returns `true` iff a copy `(generation_seq, generation_id, copy_created_at_ms)`
/// falls inside the closed `RetrospectiveScope` using AND semantics across all
/// populated selector bounds.
#[must_use]
pub fn retrospective_scope_matches(
    scope: &RetrospectiveScope,
    generation_seq: u64,
    generation_id: &str,
    copy_created_at_ms: u64,
) -> bool {
    let has_any = scope.min_generation_number.is_some()
        || !scope.explicit_generation_ids.is_empty()
        || scope.max_copy_created_at_ms.is_some();
    if !has_any {
        return false;
    }
    if let (Some(min_g), Some(max_g)) = (scope.min_generation_number, scope.max_generation_number) {
        if generation_seq < min_g || generation_seq > max_g {
            return false;
        }
    } else if scope.min_generation_number.is_some() || scope.max_generation_number.is_some() {
        return false;
    }
    if !scope.explicit_generation_ids.is_empty()
        && !scope
            .explicit_generation_ids
            .iter()
            .any(|id| id == generation_id)
    {
        return false;
    }
    if let Some(max_ts) = scope.max_copy_created_at_ms
        && copy_created_at_ms > max_ts
    {
        return false;
    }
    true
}

/// Resolves the canonical deciding policy and complete governing activation set
/// for a copy born at `bound_activation_seq`.
///
/// Forward-only relaxations (`retrospective_scope = None`) NEVER weaken older
/// copies, even if followed by a later `safety_tightening_existing_principals`
/// that tightens relative to the skipped relaxation.
#[must_use]
pub fn resolve_deciding_policy<'a>(
    bound_activation_seq: u64,
    generation_seq: u64,
    generation_id: &str,
    copy_created_at_ms: u64,
    activations: &'a [ActivationPolicySnapshot],
) -> Option<ResolvedDecidingPolicy<'a>> {
    let mut effective_base_seq = bound_activation_seq;
    for act in activations {
        if act.activation_seq <= bound_activation_seq {
            continue;
        }
        if act.approval_verified
            && let Some(scope) = act.retrospective_scope.as_ref()
            && retrospective_scope_matches(scope, generation_seq, generation_id, copy_created_at_ms)
            && act.activation_seq > effective_base_seq
        {
            effective_base_seq = act.activation_seq;
        }
    }
    let mut governing: Vec<&'a ActivationPolicySnapshot> = activations
        .iter()
        .filter(|act| {
            act.activation_seq == effective_base_seq
                || (act.activation_seq > effective_base_seq
                    && act.change_class == "safety_tightening_existing_principals")
        })
        .collect();
    governing.sort_by_key(|act| act.activation_seq);
    if governing.first().map(|act| act.activation_seq) != Some(effective_base_seq) {
        return None;
    }
    let deciding = *governing.last()?;
    Some(ResolvedDecidingPolicy {
        effective_base_seq,
        deciding_activation_seq: deciding.activation_seq,
        deciding_policy_digest_hex: &deciding.policy_content_digest_hex,
        governing,
    })
}

#[derive(Deserialize)]
pub(crate) struct HoldEpochRow {
    pub(crate) hold_epoch: u64,
    pub(crate) policy_epoch: u64,
}

#[derive(Deserialize, Serialize)]
struct PendingReconcileItemRow {
    copy_table: String,
    dataset_id: String,
    physical_key: String,
    incarnation_id: String,
    generation_seq: u64,
    deciding_activation_seq: u64,
    deciding_policy_digest: String,
    delete_branch: String,
    delete_committed_at_ms: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CommitCopyDeleteRequest {
    copy_table: V2CopyTable,
    physical_key: String,
    incarnation_id: String,
    #[serde(default)]
    pressure_evict_eligible: bool,
    audit_reason: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct VerifyCopyDeletedRequest {
    copy_table: V2CopyTable,
    physical_key: String,
    incarnation_id: String,
    absence_probe_http_status: u16,
    absence_observed_at_ms: u64,
    absence_evidence_sha256: String,
    audit_reason: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CompactIngestDeletionsRequest {
    verified_before_ms: u64,
    limit: u64,
    audit_reason: String,
}

#[derive(Deserialize)]
struct CopyStateRow {
    physical_key: String,
    incarnation_id: String,
    dataset_id: String,
    generation_seq: u64,
    artifact_id: Option<String>,
    artifact_copy_id: Option<String>,
    source_task_id: Option<String>,
    bound_activation_seq: u64,
    encoded_bytes: u64,
    cipher_sha256: String,
    state: String,
    deletion_protection: u64,
    last_prerequisite_accepted_at_ms: Option<u64>,
    warm_cache_expires_at_ms: u64,
    delete_committed_at_ms: Option<u64>,
    created_at_ms: u64,
}

#[derive(Deserialize)]
struct GenerationInfoRow {
    generation_id: String,
    generation_kind: String,
    logical_membership_root_sha256: String,
}

#[derive(Deserialize)]
struct ActivationDbRow {
    activation_seq: u64,
    change_class: String,
    policy_content_digest_hex: String,
    retrospective_scope_json: Option<String>,
    approval_verified: u64,
    payload_json: String,
}

#[derive(Deserialize)]
struct OwnerRow {
    retention_owner: String,
}

#[derive(Deserialize)]
struct CountRow {
    count: u64,
}

#[derive(Deserialize)]
struct QualifyingReplicaRow {
    generation_seq: u64,
    sink_id: String,
    account_id: String,
    physical_destination_key: String,
    endpoint_generation: String,
    failure_domain: String,
    is_non_deletable_or_local: u64,
    uses_managed_third_party_issuer: u64,
    evidence_accepted_at_ms: u64,
}

#[derive(Deserialize)]
struct DiscardReceiptDbRow {
    discard_mode: String,
    transform_config_digest_hex: Option<String>,
    output_root_sha256: String,
    upstream_retention_horizon_ms: Option<u64>,
    delivery_ack_sinks_json: String,
    accepted_at_ms: u64,
    parent_committed_and_matching: u64,
}

#[derive(Clone, Debug, Default)]
struct ReconcileQueryParams {
    dataset_id: Option<String>,
    after_table: Option<V2CopyTable>,
    after_dataset_id: Option<String>,
    after_key: Option<String>,
    after_incarnation: Option<String>,
    expected_hold_epoch: Option<u64>,
    expected_policy_epoch: Option<u64>,
    limit: u64,
}

#[derive(Clone, Copy)]
pub(crate) struct ReconcileCursor<'a> {
    pub(crate) table: V2CopyTable,
    pub(crate) dataset_id: &'a str,
    pub(crate) physical_key: &'a str,
    pub(crate) incarnation_id: &'a str,
}

pub(crate) async fn current_epochs(database: &D1Database) -> Result<HoldEpochRow> {
    database
        .prepare("SELECT hold_epoch, policy_epoch FROM control_hold_state WHERE singleton = 1")
        .first::<HoldEpochRow>(None)
        .await?
        .ok_or_else(|| {
            worker::Error::RustError("control_hold_state singleton row is missing".to_owned())
        })
}

async fn query_table_pending_reconcile(
    database: &D1Database,
    table: V2CopyTable,
    dataset_id: Option<&str>,
    cursor: Option<(&str, &str, &str)>,
    limit: u64,
) -> Result<Vec<PendingReconcileItemRow>> {
    let table_name = table.as_str();
    match (dataset_id, cursor) {
        (Some(ds), Some((_, after_key, after_inc))) => {
            let sql = format!(
                "SELECT '{table_name}' AS copy_table, dataset_id, physical_key, incarnation_id,
                        generation_seq, deciding_activation_seq, deciding_policy_digest,
                        delete_branch, delete_committed_at_ms
                   FROM {table_name}
                  WHERE state = 'delete_committed'
                    AND dataset_id = ?1
                    AND (physical_key, incarnation_id) > (?2, ?3)
                  ORDER BY dataset_id ASC, physical_key ASC, incarnation_id ASC
                  LIMIT ?4"
            );
            database
                .prepare(sql)
                .bind(&[
                    value_string(ds),
                    value_string(after_key),
                    value_string(after_inc),
                    value_u64(limit)?,
                ])?
                .all()
                .await?
                .results::<PendingReconcileItemRow>()
        }
        (Some(ds), None) => {
            let sql = format!(
                "SELECT '{table_name}' AS copy_table, dataset_id, physical_key, incarnation_id,
                        generation_seq, deciding_activation_seq, deciding_policy_digest,
                        delete_branch, delete_committed_at_ms
                   FROM {table_name}
                  WHERE state = 'delete_committed'
                    AND dataset_id = ?1
                  ORDER BY dataset_id ASC, physical_key ASC, incarnation_id ASC
                  LIMIT ?2"
            );
            database
                .prepare(sql)
                .bind(&[value_string(ds), value_u64(limit)?])?
                .all()
                .await?
                .results::<PendingReconcileItemRow>()
        }
        (None, Some((after_ds, after_key, after_inc))) => {
            let sql = format!(
                "SELECT '{table_name}' AS copy_table, dataset_id, physical_key, incarnation_id,
                        generation_seq, deciding_activation_seq, deciding_policy_digest,
                        delete_branch, delete_committed_at_ms
                   FROM {table_name}
                  WHERE state = 'delete_committed'
                    AND (dataset_id, physical_key, incarnation_id) > (?1, ?2, ?3)
                  ORDER BY dataset_id ASC, physical_key ASC, incarnation_id ASC
                  LIMIT ?4"
            );
            database
                .prepare(sql)
                .bind(&[
                    value_string(after_ds),
                    value_string(after_key),
                    value_string(after_inc),
                    value_u64(limit)?,
                ])?
                .all()
                .await?
                .results::<PendingReconcileItemRow>()
        }
        (None, None) => {
            let sql = format!(
                "SELECT '{table_name}' AS copy_table, dataset_id, physical_key, incarnation_id,
                        generation_seq, deciding_activation_seq, deciding_policy_digest,
                        delete_branch, delete_committed_at_ms
                   FROM {table_name}
                  WHERE state = 'delete_committed'
                  ORDER BY dataset_id ASC, physical_key ASC, incarnation_id ASC
                  LIMIT ?1"
            );
            database
                .prepare(sql)
                .bind(&[value_u64(limit)?])?
                .all()
                .await?
                .results::<PendingReconcileItemRow>()
        }
    }
}

/// Builds an epoch-pinned paginated `pending_reconcile_cursor` JSON object
/// covering in-scope copies currently in `delete_committed`.
///
/// # Errors
///
/// Returns a Workers runtime error on D1 query failures.
pub(crate) async fn pending_reconcile_cursor_value(
    database: &D1Database,
    dataset_id: Option<&str>,
    cursor: Option<ReconcileCursor<'_>>,
    limit: u64,
) -> Result<Value> {
    let epochs = current_epochs(database).await?;
    let fetch_limit = limit.saturating_add(1);
    let mut items = Vec::new();
    let include_staging = !matches!(
        cursor.map(|c| c.table),
        Some(V2CopyTable::IngestCopyDeletions)
    );
    if include_staging {
        let tbl_cursor = cursor
            .filter(|c| c.table == V2CopyTable::StagingCopies)
            .map(|c| (c.dataset_id, c.physical_key, c.incarnation_id));
        items.extend(
            query_table_pending_reconcile(
                database,
                V2CopyTable::StagingCopies,
                dataset_id,
                tbl_cursor,
                fetch_limit,
            )
            .await?,
        );
    }
    let remaining = fetch_limit.saturating_sub(items.len() as u64);
    if remaining > 0 {
        let tbl_cursor = cursor
            .filter(|c| c.table == V2CopyTable::IngestCopyDeletions)
            .map(|c| (c.dataset_id, c.physical_key, c.incarnation_id));
        items.extend(
            query_table_pending_reconcile(
                database,
                V2CopyTable::IngestCopyDeletions,
                dataset_id,
                tbl_cursor,
                remaining,
            )
            .await?,
        );
    }
    let has_more = items.len() as u64 > limit;
    if has_more {
        items.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    }
    let next_cursor = if has_more {
        items.last().map(|last| {
            json!({
                "hold_epoch": epochs.hold_epoch,
                "policy_epoch": epochs.policy_epoch,
                "dataset_id": dataset_id,
                "after_table": last.copy_table,
                "after_dataset_id": last.dataset_id,
                "after_key": last.physical_key,
                "after_incarnation": last.incarnation_id,
            })
        })
    } else {
        None
    };
    Ok(json!({
        "hold_epoch": epochs.hold_epoch,
        "policy_epoch": epochs.policy_epoch,
        "dataset_id": dataset_id,
        "items": items,
        "page_limit": limit,
        "has_more": has_more,
        "next_cursor": next_cursor,
    }))
}

fn parse_reconcile_query(
    request: &Request,
) -> Result<std::result::Result<ReconcileQueryParams, Response>> {
    let url = request.url()?;
    let mut params = ReconcileQueryParams {
        limit: DEFAULT_RECONCILE_PAGE_LIMIT,
        ..Default::default()
    };
    let mut seen = BTreeSet::new();
    for (name, value) in url.query_pairs() {
        if !seen.insert(name.to_string()) {
            return Ok(Err(error_response(
                "invalid_pending_reconcile_query",
                "Duplicate query parameter in pending-reconcile request",
                400,
            )?));
        }
        match name.as_ref() {
            "dataset_id" => params.dataset_id = Some(value.into_owned()),
            "after_table" => {
                let Some(parsed) = V2CopyTable::parse(value.as_ref()) else {
                    return Ok(Err(error_response(
                        "invalid_pending_reconcile_query",
                        "Invalid after_table parameter",
                        400,
                    )?));
                };
                params.after_table = Some(parsed);
            }
            "after_dataset_id" => params.after_dataset_id = Some(value.into_owned()),
            "after_key" => params.after_key = Some(value.into_owned()),
            "after_incarnation" => params.after_incarnation = Some(value.into_owned()),
            "expected_hold_epoch" => {
                let Ok(v) = value.parse::<u64>() else {
                    return Ok(Err(error_response(
                        "invalid_pending_reconcile_query",
                        "Invalid expected_hold_epoch parameter",
                        400,
                    )?));
                };
                params.expected_hold_epoch = Some(v);
            }
            "expected_policy_epoch" => {
                let Ok(v) = value.parse::<u64>() else {
                    return Ok(Err(error_response(
                        "invalid_pending_reconcile_query",
                        "Invalid expected_policy_epoch parameter",
                        400,
                    )?));
                };
                params.expected_policy_epoch = Some(v);
            }
            "limit" => {
                let Ok(v) = value.parse::<u64>() else {
                    return Ok(Err(error_response(
                        "invalid_pending_reconcile_query",
                        "Invalid limit parameter",
                        400,
                    )?));
                };
                if !(1..=MAX_RECONCILE_PAGE_LIMIT).contains(&v) {
                    return Ok(Err(error_response(
                        "invalid_pending_reconcile_query",
                        "Pending-reconcile limit must be between 1 and 100",
                        400,
                    )?));
                }
                params.limit = v;
            }
            _ => {
                return Ok(Err(error_response(
                    "invalid_pending_reconcile_query",
                    "Unknown query parameter in pending-reconcile request",
                    400,
                )?));
            }
        }
    }
    let has_cursor_tuple = params.after_table.is_some()
        || params.after_dataset_id.is_some()
        || params.after_key.is_some()
        || params.after_incarnation.is_some();
    if has_cursor_tuple
        && (params.after_table.is_none()
            || params.after_dataset_id.is_none()
            || params.after_key.is_none()
            || params.after_incarnation.is_none())
    {
        return Ok(Err(error_response(
            "invalid_pending_reconcile_query",
            "after_table, after_dataset_id, after_key, and after_incarnation must be supplied together",
            400,
        )?));
    }
    Ok(Ok(params))
}

/// Read an epoch-pinned paginated page of in-scope `delete_committed` copies.
///
/// # Errors
///
/// Returns a Workers runtime error for URL, D1, or serialization failures.
pub async fn get_pending_reconcile(request: &Request, database: &D1Database) -> Result<Response> {
    let params = match parse_reconcile_query(request)? {
        Ok(p) => p,
        Err(resp) => return Ok(resp),
    };
    let epochs = current_epochs(database).await?;
    if params
        .expected_hold_epoch
        .is_some_and(|expected| expected != epochs.hold_epoch)
        || params
            .expected_policy_epoch
            .is_some_and(|expected| expected != epochs.policy_epoch)
    {
        return json_response(
            &json!({
                "error": "pending_reconcile_epoch_advanced",
                "message": "Control hold or policy epoch advanced since cursor was issued; restart scan from new epochs",
                "current_hold_epoch": epochs.hold_epoch,
                "current_policy_epoch": epochs.policy_epoch
            }),
            409,
        );
    }
    let cursor = match (
        params.after_table,
        params.after_dataset_id.as_deref(),
        params.after_key.as_deref(),
        params.after_incarnation.as_deref(),
    ) {
        (Some(table), Some(dataset_id), Some(physical_key), Some(incarnation_id)) => {
            Some(ReconcileCursor {
                table,
                dataset_id,
                physical_key,
                incarnation_id,
            })
        }
        _ => None,
    };
    let page = pending_reconcile_cursor_value(
        database,
        params.dataset_id.as_deref(),
        cursor,
        params.limit,
    )
    .await?;
    json_response(&json!({ "pending_reconcile_cursor": page }), 200)
}

async fn load_copy_row(
    database: &D1Database,
    table: V2CopyTable,
    physical_key: &str,
    incarnation_id: &str,
) -> Result<Option<CopyStateRow>> {
    let table_name = table.as_str();
    let sql = format!(
        "SELECT physical_key, incarnation_id, dataset_id, generation_seq,
                artifact_id, artifact_copy_id, source_task_id, bound_activation_seq,
                encoded_bytes, cipher_sha256, state, deletion_protection,
                last_prerequisite_accepted_at_ms, warm_cache_expires_at_ms,
                delete_committed_at_ms, created_at_ms
           FROM {table_name}
          WHERE physical_key = ?1 AND incarnation_id = ?2"
    );
    database
        .prepare(sql)
        .bind(&[value_string(physical_key), value_string(incarnation_id)])?
        .first::<CopyStateRow>(None)
        .await
}

async fn load_activation_snapshots(
    database: &D1Database,
    dataset_id: &str,
    bound_activation_seq: u64,
) -> Result<Vec<ActivationPolicySnapshot>> {
    let rows = database
        .prepare(
            "SELECT act.activation_seq, act.change_class, act.policy_content_digest_hex,
                    act.retrospective_scope_json,
                    CASE
                        WHEN act.approval_ref IS NOT NULL
                         AND EXISTS (
                             SELECT 1 FROM dataset_policy_approvals ap
                              WHERE ap.approval_ref = act.approval_ref
                                AND ap.dataset_id = act.dataset_id
                                AND ap.retrospective_scope_digest_hex = act.retrospective_scope_digest_hex
                         )
                        THEN 1 ELSE 0
                    END AS approval_verified,
                    rev.payload_json
               FROM dataset_policy_activations act
               JOIN policy_and_topology_revisions rev
                 ON rev.record_kind = 'effective_dataset_policy'
                AND rev.content_digest_hex = act.policy_content_digest_hex
              WHERE act.dataset_id = ?1
                AND act.activation_seq >= ?2
              ORDER BY act.activation_seq ASC",
        )
        .bind(&[value_string(dataset_id), value_u64(bound_activation_seq)?])?
        .all()
        .await?
        .results::<ActivationDbRow>()?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let effective_policy: EffectiveDatasetPolicy = serde_json::from_str(&row.payload_json)?;
        let retrospective_scope = row
            .retrospective_scope_json
            .as_deref()
            .map(serde_json::from_str::<RetrospectiveScope>)
            .transpose()?;
        out.push(ActivationPolicySnapshot {
            activation_seq: row.activation_seq,
            change_class: row.change_class,
            policy_content_digest_hex: row.policy_content_digest_hex,
            retrospective_scope,
            approval_verified: row.approval_verified == 1,
            effective_policy,
        });
    }
    Ok(out)
}

async fn count_active_holds_and_refs(
    database: &D1Database,
    table: V2CopyTable,
    copy: &CopyStateRow,
) -> Result<(u64, u64, u64)> {
    let retention_holds = database
        .prepare(
            "SELECT COUNT(*) AS count FROM retention_holds h
              WHERE h.released_at_ms IS NULL
                AND (
                    h.expires_at_ms IS NULL
                    OR h.expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
                )
                AND (
                    (h.scope_kind = 'global' AND h.scope_id = '*')
                    OR (h.scope_kind = 'dataset' AND h.scope_id = ?1)
                    OR (h.scope_kind = 'artifact' AND ?2 IS NOT NULL AND h.scope_id = ?2)
                    OR (h.scope_kind = 'artifact_copy' AND ?3 IS NOT NULL AND h.scope_id = ?3)
                    OR (h.scope_kind = 'task' AND (
                        (?4 IS NOT NULL AND h.scope_id = ?4)
                        OR EXISTS (
                            SELECT 1 FROM v2_copy_active_references r
                             WHERE r.copy_table = ?5
                               AND r.physical_key = ?6
                               AND r.incarnation_id = ?7
                               AND r.task_id = h.scope_id
                        )
                        OR (?3 IS NOT NULL AND EXISTS (
                            SELECT 1 FROM artifact_copy_leases acl
                             WHERE acl.artifact_copy_id = ?3 AND acl.task_id = h.scope_id
                        ))
                    ))
                )",
        )
        .bind(&[
            value_string(&copy.dataset_id),
            value_opt_string(copy.artifact_id.as_deref()),
            value_opt_string(copy.artifact_copy_id.as_deref()),
            value_opt_string(copy.source_task_id.as_deref()),
            value_string(table.as_str()),
            value_string(&copy.physical_key),
            value_string(&copy.incarnation_id),
        ])?
        .first::<CountRow>(None)
        .await?
        .map_or(0, |r| r.count);
    let consumer_leases = database
        .prepare(
            "SELECT COUNT(*) AS count FROM v2_extended_holds eh
              WHERE eh.scope_kind = 'consumer_lease'
                AND eh.target_copy_table = ?1
                AND eh.target_physical_key = ?2
                AND eh.target_incarnation_id = ?3
                AND eh.released_at_ms IS NULL
                AND (
                    eh.expires_at_ms IS NULL
                    OR eh.expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
                )",
        )
        .bind(&[
            value_string(table.as_str()),
            value_string(&copy.physical_key),
            value_string(&copy.incarnation_id),
        ])?
        .first::<CountRow>(None)
        .await?
        .map_or(0, |r| r.count);
    let active_refs = database
        .prepare(
            "SELECT (
                (SELECT COUNT(*) FROM v2_copy_active_references ref
                  WHERE ref.copy_table = ?1 AND ref.physical_key = ?2 AND ref.incarnation_id = ?3
                    AND ref.released_at_ms IS NULL
                    AND ref.lease_expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER))
                + (SELECT COUNT(*) FROM artifact_copy_leases acl
                    WHERE ?4 IS NOT NULL AND acl.artifact_copy_id = ?4
                      AND acl.released_at_ms IS NULL
                      AND acl.lease_expires_at_ms > CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER))
                + (SELECT COUNT(*) FROM materialization_obligations mo
                    WHERE mo.state IN ('pending', 'claimed') AND mo.reference_key = ?2)
             ) AS count",
        )
        .bind(&[
            value_string(table.as_str()),
            value_string(&copy.physical_key),
            value_string(&copy.incarnation_id),
            value_opt_string(copy.artifact_copy_id.as_deref()),
        ])?
        .first::<CountRow>(None)
        .await?
        .map_or(0, |r| r.count);
    Ok((retention_holds, consumer_leases, active_refs))
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum BranchCheck {
    Satisfied,
    SafetyDelayNotElapsed,
    Unsatisfied,
}

fn policy_quorum_satisfied_by_generation(
    policy: &EffectiveDatasetPolicy,
    copy: &CopyStateRow,
    replicas: &[&QualifyingReplicaRow],
    now_ms: u64,
) -> BranchCheck {
    let backup = &policy.policy.backup;
    if backup.min_authoritative_replicas < 1 {
        return BranchCheck::Unsatisfied;
    }
    let matching: Vec<&QualifyingReplicaRow> = replicas
        .iter()
        .copied()
        .filter(|rep| {
            let issuer_ok =
                rep.uses_managed_third_party_issuer == 0 || backup.allow_managed_third_party_issuer;
            let principal_ok = policy.approved_sink_principals.iter().any(|ap| {
                ap.sink_id == rep.sink_id
                    && ap.account_id == rep.account_id
                    && ap.endpoint_generation == rep.endpoint_generation
                    && ap.physical_destination_key == rep.physical_destination_key
            });
            issuer_ok && principal_ok
        })
        .collect();
    let distinct_dests: BTreeSet<&str> = matching
        .iter()
        .map(|r| r.physical_destination_key.as_str())
        .collect();
    let distinct_domains: BTreeSet<&str> =
        matching.iter().map(|r| r.failure_domain.as_str()).collect();
    let distinct_local_or_worm: BTreeSet<&str> = matching
        .iter()
        .filter(|r| r.is_non_deletable_or_local == 1)
        .map(|r| r.failure_domain.as_str())
        .collect();
    let covered_sinks: BTreeSet<&str> = matching.iter().map(|r| r.sink_id.as_str()).collect();
    let required_ok = backup
        .required_sinks
        .iter()
        .all(|sink| covered_sinks.contains(sink.as_str()));
    let max_evidence_ts = matching
        .iter()
        .map(|r| r.evidence_accepted_at_ms)
        .max()
        .unwrap_or(u64::MAX);
    let delay_anchor = copy
        .last_prerequisite_accepted_at_ms
        .map_or(max_evidence_ts, |stored| stored.max(max_evidence_ts));
    let delay_ok = delay_anchor
        .checked_add(policy.policy.retention.safety_delay_ms)
        .is_some_and(|ready| now_ms >= ready);
    let quorum_ok = required_ok
        && distinct_dests.len() >= usize::from(backup.min_authoritative_replicas)
        && distinct_domains.len() >= usize::from(backup.min_distinct_failure_domains)
        && distinct_local_or_worm.len() >= usize::from(backup.min_non_deletable_or_local_domains);
    if !quorum_ok {
        BranchCheck::Unsatisfied
    } else if !delay_ok {
        BranchCheck::SafetyDelayNotElapsed
    } else {
        BranchCheck::Satisfied
    }
}

async fn check_branch_quorum_satisfied(
    database: &D1Database,
    table: V2CopyTable,
    copy: &CopyStateRow,
    governing: &[&ActivationPolicySnapshot],
    now_ms: u64,
) -> Result<BranchCheck> {
    let rows = if table == V2CopyTable::StagingCopies {
        database
            .prepare(
                "SELECT generation_seq, sink_id, account_id, physical_destination_key,
                        endpoint_generation, failure_domain, is_non_deletable_or_local,
                        uses_managed_third_party_issuer, evidence_accepted_at_ms
                   FROM v2_live_qualifying_replicas
                  WHERE dataset_id = ?1
                    AND (
                        generation_seq = ?2
                        OR generation_seq IN (
                            SELECT rl.successor_generation_seq
                              FROM repack_coverage_links rl
                             WHERE rl.physical_key = ?3
                               AND rl.incarnation_id = ?4
                               AND rl.dataset_id = ?1
                        )
                    )",
            )
            .bind(&[
                value_string(&copy.dataset_id),
                value_u64(copy.generation_seq)?,
                value_string(&copy.physical_key),
                value_string(&copy.incarnation_id),
            ])?
            .all()
            .await?
            .results::<QualifyingReplicaRow>()?
    } else {
        database
            .prepare(
                "SELECT generation_seq, sink_id, account_id, physical_destination_key,
                        endpoint_generation, failure_domain, is_non_deletable_or_local,
                        uses_managed_third_party_issuer, evidence_accepted_at_ms
                   FROM v2_live_qualifying_replicas
                  WHERE dataset_id = ?1 AND generation_seq = ?2",
            )
            .bind(&[
                value_string(&copy.dataset_id),
                value_u64(copy.generation_seq)?,
            ])?
            .all()
            .await?
            .results::<QualifyingReplicaRow>()?
    };
    if governing.is_empty() {
        return Ok(BranchCheck::Unsatisfied);
    }
    let candidate_gens: BTreeSet<u64> = rows.iter().map(|r| r.generation_seq).collect();
    let mut overall = BranchCheck::Satisfied;
    for gov in governing {
        let mut best_for_gov = BranchCheck::Unsatisfied;
        for &gen_seq in &candidate_gens {
            let gen_rows: Vec<&QualifyingReplicaRow> = rows
                .iter()
                .filter(|r| r.generation_seq == gen_seq)
                .collect();
            match policy_quorum_satisfied_by_generation(
                &gov.effective_policy,
                copy,
                &gen_rows,
                now_ms,
            ) {
                BranchCheck::Satisfied => {
                    best_for_gov = BranchCheck::Satisfied;
                    break;
                }
                BranchCheck::SafetyDelayNotElapsed => {
                    best_for_gov = BranchCheck::SafetyDelayNotElapsed;
                }
                BranchCheck::Unsatisfied => {}
            }
        }
        match best_for_gov {
            BranchCheck::Unsatisfied => return Ok(BranchCheck::Unsatisfied),
            BranchCheck::SafetyDelayNotElapsed => overall = BranchCheck::SafetyDelayNotElapsed,
            BranchCheck::Satisfied => {}
        }
    }
    Ok(overall)
}

fn discard_receipt_satisfies_policy(
    policy: &EffectiveDatasetPolicy,
    copy: &CopyStateRow,
    gen_row: &GenerationInfoRow,
    member_recorded_at_ms: Option<u64>,
    receipt: &DiscardReceiptDbRow,
    now_ms: u64,
) -> BranchCheck {
    if policy.policy.backup.min_authoritative_replicas != 0
        || policy.policy.replayability == Replayability::UnreplayableRealtime
        || gen_row.generation_kind != "discard_only"
        || receipt.output_root_sha256 != gen_row.logical_membership_root_sha256
        || member_recorded_at_ms.is_none_or(|recorded| recorded > receipt.accepted_at_ms)
    {
        return BranchCheck::Unsatisfied;
    }
    let Some(discard_policy) = policy.policy.backup.discard_policy.as_ref() else {
        return BranchCheck::Unsatisfied;
    };
    let mode_ok = match (policy.policy.replayability, receipt.discard_mode.as_str()) {
        (Replayability::DerivedRecomputable, "derived_recomputable") => {
            receipt.parent_committed_and_matching == 1
                && discard_policy
                    .recompute_spec_digest_hex
                    .as_deref()
                    .is_none_or(|expected| {
                        receipt.transform_config_digest_hex.as_deref() == Some(expected)
                    })
        }
        (Replayability::ReplayableUpstream, "replayable_upstream") => receipt
            .upstream_retention_horizon_ms
            .is_some_and(|horizon| horizon > now_ms),
        _ => false,
    };
    if !mode_ok {
        return BranchCheck::Unsatisfied;
    }
    let acks: Vec<String> =
        serde_json::from_str(&receipt.delivery_ack_sinks_json).unwrap_or_default();
    let all_acks = discard_policy
        .required_delivery_ack_sinks
        .iter()
        .all(|req| acks.iter().any(|ack| ack == req));
    let ack_ok = match discard_policy.mode {
        DiscardPolicyMode::StagingTtlDiscard => true,
        DiscardPolicyMode::DeliveryAckThenDiscard => all_acks,
        DiscardPolicyMode::DeliveryAckOrTtlDiscard => {
            all_acks || now_ms >= copy.warm_cache_expires_at_ms
        }
    };
    if !ack_ok {
        return BranchCheck::Unsatisfied;
    }
    let delay_anchor = copy
        .last_prerequisite_accepted_at_ms
        .map_or(receipt.accepted_at_ms, |stored| {
            stored.max(receipt.accepted_at_ms)
        });
    let delay_ok = delay_anchor
        .checked_add(policy.policy.retention.safety_delay_ms)
        .is_some_and(|ready| now_ms >= ready);
    if delay_ok {
        BranchCheck::Satisfied
    } else {
        BranchCheck::SafetyDelayNotElapsed
    }
}

async fn check_branch_discard_authorized(
    database: &D1Database,
    copy: &CopyStateRow,
    gen_row: &GenerationInfoRow,
    member_recorded_at_ms: Option<u64>,
    governing: &[&ActivationPolicySnapshot],
    now_ms: u64,
) -> Result<BranchCheck> {
    let receipts = database
        .prepare(
            "SELECT der.discard_mode, der.transform_config_digest_hex,
                    der.output_root_sha256, der.upstream_retention_horizon_ms,
                    der.delivery_ack_sinks_json,
                    der.accepted_at_ms,
                    CASE
                        WHEN der.discard_mode = 'derived_recomputable'
                         AND EXISTS (
                             SELECT 1 FROM archive_generations_v2 pg
                              WHERE pg.dataset_id = der.parent_dataset_id
                                AND pg.generation_seq = der.parent_generation_seq
                                AND pg.state = 'committed'
                                AND pg.logical_membership_root_sha256 = der.parent_generation_root_sha256
                         )
                        THEN 1 ELSE 0
                    END AS parent_committed_and_matching
               FROM discard_evidence_receipts der
              WHERE der.dataset_id = ?1
                AND der.generation_seq = ?2
                AND der.state = 'accepted'",
        )
        .bind(&[
            value_string(&copy.dataset_id),
            value_u64(copy.generation_seq)?,
        ])?
        .all()
        .await?
        .results::<DiscardReceiptDbRow>()?;
    if governing.is_empty() {
        return Ok(BranchCheck::Unsatisfied);
    }
    let mut overall = BranchCheck::Satisfied;
    for gov in governing {
        let mut best = BranchCheck::Unsatisfied;
        for r in &receipts {
            match discard_receipt_satisfies_policy(
                &gov.effective_policy,
                copy,
                gen_row,
                member_recorded_at_ms,
                r,
                now_ms,
            ) {
                BranchCheck::Satisfied => {
                    best = BranchCheck::Satisfied;
                    break;
                }
                BranchCheck::SafetyDelayNotElapsed => {
                    best = BranchCheck::SafetyDelayNotElapsed;
                }
                BranchCheck::Unsatisfied => {}
            }
        }
        match best {
            BranchCheck::Unsatisfied => return Ok(BranchCheck::Unsatisfied),
            BranchCheck::SafetyDelayNotElapsed => overall = BranchCheck::SafetyDelayNotElapsed,
            BranchCheck::Satisfied => {}
        }
    }
    Ok(overall)
}

fn push_branch_check_blocker(
    check: BranchCheck,
    unsatisfied_code: &'static str,
    blockers: &mut Vec<&'static str>,
) {
    match check {
        BranchCheck::Satisfied => {}
        BranchCheck::SafetyDelayNotElapsed => {
            if !blockers.contains(&"safety_delay_not_elapsed") {
                blockers.push("safety_delay_not_elapsed");
            }
        }
        BranchCheck::Unsatisfied => blockers.push(unsatisfied_code),
    }
}

#[derive(Deserialize)]
struct MemberRecordedRow {
    recorded_at_ms: u64,
}

#[derive(Clone, Copy, Deserialize)]
struct StagingPressureSnapshot {
    live_staging_bytes: u64,
    effective_max_staging_bytes: Option<u64>,
}

struct CommitPreflightOutcome {
    blockers: Vec<&'static str>,
    delete_branch: Option<&'static str>,
    pressure: StagingPressureSnapshot,
}

async fn load_staging_pressure_snapshot(
    database: &D1Database,
    dataset_id: &str,
) -> Result<StagingPressureSnapshot> {
    let row = database
        .prepare(
            "SELECT
                COALESCE(
                    (SELECT SUM(sc.encoded_bytes)
                       FROM staging_copies sc
                      WHERE sc.state IN ('active', 'delete_requested')
                        AND sc.dataset_id = ?1),
                    0
                )
                + COALESCE(
                    (SELECT SUM(icd.encoded_bytes)
                       FROM ingest_copy_deletions icd
                      WHERE icd.state IN ('active', 'delete_requested')
                        AND icd.dataset_id = ?1),
                    0
                ) AS live_staging_bytes,
                (SELECT COALESCE(
                    (SELECT CAST(json_extract(tc.tunables_json, '$.max_staging_bytes') AS INTEGER)
                       FROM dataset_tunable_configs tc
                      WHERE tc.dataset_id = dap.dataset_id
                        AND tc.activation_seq = dap.active_activation_seq
                        AND tc.allowed_envelope_digest_hex = dap.active_allowed_envelope_digest_hex),
                    CAST(json_extract(rev.payload_json, '$.policy.retention.max_staging_bytes') AS INTEGER)
                )
                   FROM dataset_active_policies dap
                   JOIN policy_and_topology_revisions rev
                     ON rev.record_kind = 'effective_dataset_policy'
                    AND rev.content_digest_hex = dap.active_policy_content_digest_hex
                  WHERE dap.dataset_id = ?1) AS effective_max_staging_bytes",
        )
        .bind(&[value_string(dataset_id)])?
        .first::<StagingPressureSnapshot>(None)
        .await?;
    Ok(row.unwrap_or(StagingPressureSnapshot {
        live_staging_bytes: 0,
        effective_max_staging_bytes: None,
    }))
}

async fn load_member_recorded_at_ms(
    database: &D1Database,
    table: V2CopyTable,
    copy: &CopyStateRow,
) -> Result<Option<u64>> {
    let row = database
        .prepare(
            "SELECT recorded_at_ms FROM archive_generation_members_v2
              WHERE dataset_id = ?1 AND generation_seq = ?2 AND copy_table = ?3
                AND physical_key = ?4 AND incarnation_id = ?5
                AND encoded_bytes = ?6 AND cipher_sha256 = ?7",
        )
        .bind(&[
            value_string(&copy.dataset_id),
            value_u64(copy.generation_seq)?,
            value_string(table.as_str()),
            value_string(&copy.physical_key),
            value_string(&copy.incarnation_id),
            value_u64(copy.encoded_bytes)?,
            value_string(&copy.cipher_sha256),
        ])?
        .first::<MemberRecordedRow>(None)
        .await?;
    Ok(row.map(|r| r.recorded_at_ms))
}

async fn evaluate_commit_preflight(
    database: &D1Database,
    table: V2CopyTable,
    copy: &CopyStateRow,
    gen_row: &GenerationInfoRow,
    resolved: &ResolvedDecidingPolicy<'_>,
    pressure_evict_eligible: bool,
    now_ms: u64,
) -> Result<CommitPreflightOutcome> {
    let mut blockers = Vec::new();
    let owner = database
        .prepare("SELECT retention_owner FROM dataset_retention_owners WHERE dataset_id = ?1")
        .bind(&[value_string(&copy.dataset_id)])?
        .first::<OwnerRow>(None)
        .await?;
    if owner.as_ref().map(|r| r.retention_owner.as_str()) != Some("v2_quorum_controller") {
        blockers.push("retention_owner_not_v2");
    }
    if copy.state != "delete_requested" {
        blockers.push("copy_not_delete_requested");
    }
    if copy.deletion_protection != 0
        || resolved
            .governing
            .iter()
            .any(|g| g.effective_policy.policy.retention.deletion_protection)
    {
        blockers.push("deletion_protection_enabled");
    }
    let max_safety_delay = resolved
        .governing
        .iter()
        .map(|g| g.effective_policy.policy.retention.safety_delay_ms)
        .max()
        .unwrap_or(0);
    let delay_elapsed = copy
        .last_prerequisite_accepted_at_ms
        .and_then(|ts| ts.checked_add(max_safety_delay))
        .is_some_and(|ready| now_ms >= ready);
    if !delay_elapsed {
        blockers.push("safety_delay_not_elapsed");
    }
    let pressure = load_staging_pressure_snapshot(database, &copy.dataset_id).await?;
    if now_ms < copy.warm_cache_expires_at_ms {
        if !pressure_evict_eligible {
            blockers.push("warm_cache_active");
        } else if pressure
            .effective_max_staging_bytes
            .is_none_or(|max| pressure.live_staging_bytes <= max)
        {
            blockers.push("warm_cache_pressure_threshold_not_exceeded");
        }
    }
    let member_recorded_at_ms = load_member_recorded_at_ms(database, table, copy).await?;
    if member_recorded_at_ms.is_none() {
        blockers.push("missing_generation_membership_proof");
    }
    let (holds, leases, refs) = count_active_holds_and_refs(database, table, copy).await?;
    if holds > 0 {
        blockers.push("active_retention_hold");
    }
    if leases > 0 {
        blockers.push("active_consumer_lease");
    }
    if refs > 0 {
        blockers.push("active_copy_reference");
    }
    let all_quorum = resolved
        .governing
        .iter()
        .all(|g| g.effective_policy.policy.backup.min_authoritative_replicas >= 1);
    let all_discard = resolved.governing.iter().all(|g| {
        g.effective_policy.policy.backup.min_authoritative_replicas == 0
            && g.effective_policy.policy.replayability != Replayability::UnreplayableRealtime
    });
    let delete_branch = if all_quorum {
        let check =
            check_branch_quorum_satisfied(database, table, copy, &resolved.governing, now_ms)
                .await?;
        push_branch_check_blocker(check, "quorum_not_satisfied", &mut blockers);
        Some("quorum_satisfied")
    } else if all_discard {
        let check = check_branch_discard_authorized(
            database,
            copy,
            gen_row,
            member_recorded_at_ms,
            &resolved.governing,
            now_ms,
        )
        .await?;
        push_branch_check_blocker(check, "discard_not_authorized", &mut blockers);
        Some("discard_authorized")
    } else {
        blockers.push("conflicting_governing_policy_branches");
        None
    };
    Ok(CommitPreflightOutcome {
        blockers,
        delete_branch,
        pressure,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "single internal builder binding copy key, unique commit marker, audit detail, and idempotency record"
)]
fn build_commit_delete_audit_and_idempotency(
    database: &D1Database,
    table: V2CopyTable,
    input: &CommitCopyDeleteRequest,
    commit_request_id: &str,
    scope: &str,
    idempotency_key: &str,
    request_hash: &str,
    response_json: &str,
    audit_detail_json: &str,
    now_ms: u64,
) -> Result<(
    worker::d1::D1PreparedStatement,
    worker::d1::D1PreparedStatement,
)> {
    let table_name = table.as_str();
    let audit_id = format!("audit_v2del_{}", &commit_request_id[..32]);
    let resource_id = format!(
        "{table_name}:{}:{}",
        input.physical_key, input.incarnation_id
    );
    let audit_stmt = database
        .prepare(format!(
            "INSERT INTO audit_events (
                 audit_event_id, actor, action, resource_kind, resource_id,
                 detail_json, created_at_ms
             )
             SELECT ?1, 'control-api-token', 'v2_copy_delete_committed', ?2, ?3, ?4, ?5
              WHERE EXISTS (
                  SELECT 1 FROM {table_name}
                   WHERE physical_key = ?6 AND incarnation_id = ?7
                     AND state = 'delete_committed'
                     AND commit_request_id = ?8
              )"
        ))
        .bind(&[
            value_string(&audit_id),
            value_string(table_name),
            value_string(&resource_id),
            value_string(audit_detail_json),
            value_u64(now_ms)?,
            value_string(&input.physical_key),
            value_string(&input.incarnation_id),
            value_string(commit_request_id),
        ])?;
    let idem_stmt = database
        .prepare(format!(
            "INSERT OR IGNORE INTO idempotency_records (
                 scope, idempotency_key, request_sha256_hex, response_status,
                 response_json, created_at_ms, expires_at_ms
             )
             SELECT ?1, ?2, ?3, 200, ?4, ?5, ?6
              WHERE EXISTS (
                  SELECT 1 FROM {table_name}
                   WHERE physical_key = ?7 AND incarnation_id = ?8
                     AND state = 'delete_committed'
                     AND commit_request_id = ?9
              )"
        ))
        .bind(&[
            value_string(scope),
            value_string(idempotency_key),
            value_string(request_hash),
            value_string(response_json),
            value_u64(now_ms)?,
            value_u64(now_ms.saturating_add(IDEMPOTENCY_TTL_MS))?,
            value_string(&input.physical_key),
            value_string(&input.incarnation_id),
            value_string(commit_request_id),
        ])?;
    Ok((audit_stmt, idem_stmt))
}

/// Atomically adjudicate and commit a V2 copy from `delete_requested` to
/// `delete_committed` using live D1 execution time, live `control_hold_state`
/// epochs, transaction-resolved governing policies, all 7 hold scopes, active
/// references, and mutually exclusive Branch A/B authority.
///
/// # Errors
///
/// Returns a Workers runtime error on request, D1, or serialization failures.
struct LoadedDeleteContext {
    epochs: HoldEpochRow,
    copy: CopyStateRow,
    gen_row: GenerationInfoRow,
    activations: Vec<ActivationPolicySnapshot>,
}

async fn load_delete_context(
    database: &D1Database,
    input: &CommitCopyDeleteRequest,
) -> Result<std::result::Result<LoadedDeleteContext, Response>> {
    let epochs = current_epochs(database).await?;
    let Some(copy) = load_copy_row(
        database,
        input.copy_table,
        &input.physical_key,
        &input.incarnation_id,
    )
    .await?
    else {
        return Ok(Err(error_response(
            "v2_copy_not_found",
            "V2 copy row was not found",
            404,
        )?));
    };
    let Some(gen_row) = database
        .prepare(
            "SELECT generation_id, generation_kind, logical_membership_root_sha256
               FROM archive_generations_v2
              WHERE dataset_id = ?1 AND generation_seq = ?2",
        )
        .bind(&[
            value_string(&copy.dataset_id),
            value_u64(copy.generation_seq)?,
        ])?
        .first::<GenerationInfoRow>(None)
        .await?
    else {
        return Ok(Err(error_response(
            "v2_generation_not_found",
            "Bound archive_generations_v2 row was not found",
            409,
        )?));
    };
    let activations =
        load_activation_snapshots(database, &copy.dataset_id, copy.bound_activation_seq).await?;
    Ok(Ok(LoadedDeleteContext {
        epochs,
        copy,
        gen_row,
        activations,
    }))
}

/// Atomically adjudicate and commit a V2 copy from `delete_requested` to
/// `delete_committed` using live D1 execution time, live `control_hold_state`
/// epochs, transaction-resolved governing policies, all 7 hold scopes, active
/// references, and mutually exclusive Branch A/B authority.
///
/// # Errors
///
/// Returns a Workers runtime error on request, D1, or serialization failures.
pub async fn commit_copy_delete(request: &mut Request, database: &D1Database) -> Result<Response> {
    let now_ms = Date::now().as_millis();
    let scope = "v2-retention:commit-delete";
    let (idempotency_key, input) = match read_idempotent_json::<CommitCopyDeleteRequest>(
        request,
        MAX_PRESET_REQUEST_BYTES,
        "invalid_v2_delete_request",
        "V2 delete commit payload is invalid",
    )
    .await?
    {
        Ok(value) => value,
        Err(resp) => return Ok(resp),
    };
    let request_hash = sha256_hex(serde_json::to_vec(&input)?);
    if let Some(existing) = find_idempotency(database, scope, &idempotency_key).await? {
        return replay_idempotency(&existing, &request_hash);
    }
    if input.physical_key.trim().is_empty()
        || input.incarnation_id.trim().is_empty()
        || !valid_audit_reason(&input.audit_reason)
    {
        return error_response(
            "invalid_v2_delete_request",
            "Copy key, incarnation, and audit_reason (>= 8 chars) are required",
            400,
        );
    }
    let ctx = match load_delete_context(database, &input).await? {
        Ok(loaded) => loaded,
        Err(resp) => return Ok(resp),
    };
    let Some(resolved) = resolve_deciding_policy(
        ctx.copy.bound_activation_seq,
        ctx.copy.generation_seq,
        &ctx.gen_row.generation_id,
        ctx.copy.created_at_ms,
        &ctx.activations,
    ) else {
        return conflict_or_replay(
            database,
            scope,
            &idempotency_key,
            &request_hash,
            "v2_deciding_policy_unresolvable",
            "Could not resolve bound deciding policy for copy",
        )
        .await;
    };
    let preflight = evaluate_commit_preflight(
        database,
        input.copy_table,
        &ctx.copy,
        &ctx.gen_row,
        &resolved,
        input.pressure_evict_eligible,
        now_ms,
    )
    .await?;
    if !preflight.blockers.is_empty() || preflight.delete_branch.is_none() {
        return json_response(
            &json!({
                "error": "v2_delete_blocked",
                "message": "Copy did not satisfy linearized delete_committed prerequisites",
                "copy_table": input.copy_table.as_str(),
                "dataset_id": ctx.copy.dataset_id,
                "physical_key": ctx.copy.physical_key,
                "incarnation_id": ctx.copy.incarnation_id,
                "hold_epoch": ctx.epochs.hold_epoch,
                "policy_epoch": ctx.epochs.policy_epoch,
                "effective_base_seq": resolved.effective_base_seq,
                "deciding_activation_seq": resolved.deciding_activation_seq,
                "deciding_policy_digest": resolved.deciding_policy_digest_hex,
                "blockers": preflight.blockers
            }),
            409,
        );
    }
    execute_linearized_commit_update(
        database,
        &input,
        &ctx.copy,
        &ctx.epochs,
        &resolved,
        preflight.delete_branch.unwrap_or("quorum_satisfied"),
        preflight.pressure,
        scope,
        &idempotency_key,
        &request_hash,
        now_ms,
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "single atomic linearized D1 commit batch binding snapshot epochs, policy, and idempotency"
)]
async fn execute_linearized_commit_update(
    database: &D1Database,
    input: &CommitCopyDeleteRequest,
    copy: &CopyStateRow,
    epochs: &HoldEpochRow,
    resolved: &ResolvedDecidingPolicy<'_>,
    delete_branch: &str,
    pressure: StagingPressureSnapshot,
    scope: &str,
    idempotency_key: &str,
    request_hash: &str,
    now_ms: u64,
) -> Result<Response> {
    let table_name = input.copy_table.as_str();
    let response_value = json!({
        "copy_delete_commit": {
            "copy_table": table_name,
            "dataset_id": copy.dataset_id,
            "physical_key": copy.physical_key,
            "incarnation_id": copy.incarnation_id,
            "generation_seq": copy.generation_seq,
            "state": "delete_committed",
            "hold_epoch": epochs.hold_epoch,
            "policy_epoch": epochs.policy_epoch,
            "deciding_activation_seq": resolved.deciding_activation_seq,
            "deciding_policy_digest": resolved.deciding_policy_digest_hex,
            "delete_branch": delete_branch,
            "pressure_evict_eligible": input.pressure_evict_eligible,
            "live_staging_bytes": pressure.live_staging_bytes,
            "effective_max_staging_bytes": pressure.effective_max_staging_bytes,
            "audit_reason": input.audit_reason,
            "committed_at_ms": now_ms
        }
    });
    let response_json = serde_json::to_string(&response_value)?;
    let audit_detail = serde_json::to_string(&json!({
        "dataset_id": copy.dataset_id,
        "generation_seq": copy.generation_seq,
        "hold_epoch": epochs.hold_epoch,
        "policy_epoch": epochs.policy_epoch,
        "deciding_activation_seq": resolved.deciding_activation_seq,
        "deciding_policy_digest": resolved.deciding_policy_digest_hex,
        "delete_branch": delete_branch,
        "pressure_evict_eligible": input.pressure_evict_eligible,
        "live_staging_bytes": pressure.live_staging_bytes,
        "effective_max_staging_bytes": pressure.effective_max_staging_bytes,
        "audit_reason": input.audit_reason
    }))?;
    let commit_request_id = sha256_hex(format!("{scope}\0{idempotency_key}\0{request_hash}"));
    let update_stmt = build_commit_delete_update_stmt(
        database,
        table_name,
        input,
        epochs,
        resolved,
        delete_branch,
        &commit_request_id,
    )?;
    let (audit_stmt, idem_stmt) = build_commit_delete_audit_and_idempotency(
        database,
        input.copy_table,
        input,
        &commit_request_id,
        scope,
        idempotency_key,
        request_hash,
        &response_json,
        &audit_detail,
        now_ms,
    )?;
    let Ok(counts) =
        d1_compat::batch_changes(database, vec![update_stmt, audit_stmt, idem_stmt]).await
    else {
        return conflict_or_replay(
            database,
            scope,
            idempotency_key,
            request_hash,
            "v2_delete_linearized_gate_rejected",
            "Linearized D1 delete_committed gate rejected transition (live hold, epoch, clock, or proof check failed)",
        )
        .await;
    };
    if counts.first().copied().unwrap_or(0) == 0 {
        return conflict_or_replay(
            database,
            scope,
            idempotency_key,
            request_hash,
            "v2_delete_epoch_conflict",
            "Copy state, hold_epoch, or policy_epoch changed concurrently before commit",
        )
        .await;
    }
    json_response(&response_value, 200)
}

fn build_commit_delete_update_stmt(
    database: &D1Database,
    table_name: &str,
    input: &CommitCopyDeleteRequest,
    epochs: &HoldEpochRow,
    resolved: &ResolvedDecidingPolicy<'_>,
    delete_branch: &str,
    commit_request_id: &str,
) -> Result<worker::d1::D1PreparedStatement> {
    database
        .prepare(format!(
            "UPDATE {table_name}
                SET state = 'delete_committed',
                    hold_epoch = ?3,
                    policy_epoch = ?4,
                    pressure_evict_eligible = ?5,
                    deciding_activation_seq = ?6,
                    deciding_policy_digest = ?7,
                    delete_branch = ?8,
                    commit_request_id = ?9,
                    delete_committed_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER),
                    updated_at_ms = CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
              WHERE physical_key = ?1
                AND incarnation_id = ?2
                AND state = 'delete_requested'
                AND (SELECT hold_epoch FROM control_hold_state WHERE singleton = 1) = ?3
                AND (SELECT policy_epoch FROM control_hold_state WHERE singleton = 1) = ?4"
        ))
        .bind(&[
            value_string(&input.physical_key),
            value_string(&input.incarnation_id),
            value_u64(epochs.hold_epoch)?,
            value_u64(epochs.policy_epoch)?,
            value_u64(u64::from(input.pressure_evict_eligible))?,
            value_u64(resolved.deciding_activation_seq)?,
            value_string(resolved.deciding_policy_digest_hex),
            value_string(delete_branch),
            value_string(commit_request_id),
        ])
}

fn valid_hex64_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[expect(
    clippy::too_many_arguments,
    reason = "single atomic verify-deleted batch binding copy key, unique verify marker, absence evidence, audit, and idempotency"
)]
fn build_verify_deleted_batch(
    database: &D1Database,
    input: &VerifyCopyDeletedRequest,
    dataset_id: &str,
    verify_request_id: &str,
    scope: &str,
    idempotency_key: &str,
    request_hash: &str,
    response_json: &str,
    now_ms: u64,
) -> Result<Vec<worker::d1::D1PreparedStatement>> {
    let table_name = input.copy_table.as_str();
    let audit_id = format!("audit_v2ver_{}", &verify_request_id[..32]);
    let audit_detail = serde_json::to_string(&json!({
        "dataset_id": dataset_id,
        "absence_probe_http_status": input.absence_probe_http_status,
        "absence_observed_at_ms": input.absence_observed_at_ms,
        "absence_evidence_sha256": input.absence_evidence_sha256,
        "audit_reason": input.audit_reason
    }))?;
    let resource_id = format!(
        "{table_name}:{}:{}",
        input.physical_key, input.incarnation_id
    );
    let update_stmt = database
        .prepare(format!(
            "UPDATE {table_name}
                SET state = 'deletion_verified',
                    verify_request_id = ?3,
                    deletion_absence_evidence_sha256 = ?4,
                    deletion_verified_at_ms = MAX(
                        delete_committed_at_ms,
                        CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
                    ),
                    updated_at_ms = MAX(
                        delete_committed_at_ms,
                        CAST(round(unixepoch('now', 'subsec') * 1000.0) AS INTEGER)
                    )
              WHERE physical_key = ?1
                AND incarnation_id = ?2
                AND state = 'delete_committed'"
        ))
        .bind(&[
            value_string(&input.physical_key),
            value_string(&input.incarnation_id),
            value_string(verify_request_id),
            value_string(&input.absence_evidence_sha256),
        ])?;
    let audit_stmt = database
        .prepare(format!(
            "INSERT INTO audit_events (
                 audit_event_id, actor, action, resource_kind, resource_id,
                 detail_json, created_at_ms
             )
             SELECT ?1, 'control-api-token', 'v2_copy_deletion_verified', ?2, ?3, ?4, ?5
              WHERE EXISTS (
                  SELECT 1 FROM {table_name}
                   WHERE physical_key = ?6 AND incarnation_id = ?7
                     AND state = 'deletion_verified'
                     AND verify_request_id = ?8
              )"
        ))
        .bind(&[
            value_string(&audit_id),
            value_string(table_name),
            value_string(&resource_id),
            value_string(&audit_detail),
            value_u64(now_ms)?,
            value_string(&input.physical_key),
            value_string(&input.incarnation_id),
            value_string(verify_request_id),
        ])?;
    let idem_stmt = database
        .prepare(format!(
            "INSERT OR IGNORE INTO idempotency_records (
                 scope, idempotency_key, request_sha256_hex, response_status,
                 response_json, created_at_ms, expires_at_ms
             )
             SELECT ?1, ?2, ?3, 200, ?4, ?5, ?6
              WHERE EXISTS (
                  SELECT 1 FROM {table_name}
                   WHERE physical_key = ?7 AND incarnation_id = ?8
                     AND state = 'deletion_verified'
                     AND verify_request_id = ?9
              )"
        ))
        .bind(&[
            value_string(scope),
            value_string(idempotency_key),
            value_string(request_hash),
            value_string(response_json),
            value_u64(now_ms)?,
            value_u64(now_ms.saturating_add(IDEMPOTENCY_TTL_MS))?,
            value_string(&input.physical_key),
            value_string(&input.incarnation_id),
            value_string(verify_request_id),
        ])?;
    Ok(vec![update_stmt, audit_stmt, idem_stmt])
}

/// Mark a `delete_committed` V2 copy as `deletion_verified` after independent
/// absence confirmation (`404` probe evidence observed at or after commit).
///
/// # Errors
///
/// Returns a Workers runtime error on request, D1, or serialization failures.
fn valid_verify_deleted_request(input: &VerifyCopyDeletedRequest, now_ms: u64) -> bool {
    !input.physical_key.trim().is_empty()
        && !input.incarnation_id.trim().is_empty()
        && input.absence_probe_http_status == 404
        && input.absence_observed_at_ms > 0
        && input.absence_observed_at_ms <= now_ms.saturating_add(60_000)
        && valid_hex64_digest(&input.absence_evidence_sha256)
        && valid_audit_reason(&input.audit_reason)
}

async fn handle_verify_deleted_batch_error(
    database: &D1Database,
    input: &VerifyCopyDeletedRequest,
    scope: &str,
    idempotency_key: &str,
    request_hash: &str,
) -> Result<Response> {
    if let Some(existing) = find_idempotency(database, scope, idempotency_key).await? {
        return replay_idempotency(&existing, request_hash);
    }
    if let Some(current) = load_copy_row(
        database,
        input.copy_table,
        &input.physical_key,
        &input.incarnation_id,
    )
    .await?
        && current.state == "delete_committed"
    {
        return error_response(
            "v2_verify_deleted_transient_failure",
            "Transient D1 error while verifying deletion; retry safely with the same Idempotency-Key",
            503,
        );
    }
    error_response(
        "v2_copy_not_delete_committed",
        "Copy left delete_committed state concurrently",
        409,
    )
}

pub async fn verify_copy_deleted(request: &mut Request, database: &D1Database) -> Result<Response> {
    let now_ms = Date::now().as_millis();
    let scope = "v2-retention:verify-deleted";
    let (idempotency_key, input) = match read_idempotent_json::<VerifyCopyDeletedRequest>(
        request,
        MAX_PRESET_REQUEST_BYTES,
        "invalid_v2_verify_deleted_request",
        "V2 verify-deleted payload is invalid",
    )
    .await?
    {
        Ok(value) => value,
        Err(resp) => return Ok(resp),
    };
    let request_hash = sha256_hex(serde_json::to_vec(&input)?);
    if let Some(existing) = find_idempotency(database, scope, &idempotency_key).await? {
        return replay_idempotency(&existing, &request_hash);
    }
    if !valid_verify_deleted_request(&input, now_ms) {
        return error_response(
            "invalid_v2_verify_deleted_request",
            "Copy key, incarnation, HTTP 404 absence_probe_http_status, valid absence_observed_at_ms, 64-hex absence_evidence_sha256, and audit_reason (>= 8 chars) are required",
            400,
        );
    }
    let Some(copy) = load_copy_row(
        database,
        input.copy_table,
        &input.physical_key,
        &input.incarnation_id,
    )
    .await?
    else {
        return error_response("v2_copy_not_found", "V2 copy row was not found", 404);
    };
    if copy.state != "delete_committed"
        || copy
            .delete_committed_at_ms
            .is_none_or(|committed| input.absence_observed_at_ms < committed)
    {
        return conflict_or_replay(
            database,
            scope,
            &idempotency_key,
            &request_hash,
            "v2_copy_not_delete_committed",
            "Only delete_committed copies with post-commit absence evidence may transition to deletion_verified",
        )
        .await;
    }
    let verify_request_id = sha256_hex(format!("{scope}\0{idempotency_key}\0{request_hash}"));
    let response_value = json!({
        "copy_deletion_verified": {
            "copy_table": input.copy_table.as_str(),
            "dataset_id": copy.dataset_id,
            "physical_key": copy.physical_key,
            "incarnation_id": copy.incarnation_id,
            "state": "deletion_verified",
            "absence_evidence_sha256": input.absence_evidence_sha256,
            "deletion_verified_at_ms": now_ms,
            "audit_reason": input.audit_reason
        }
    });
    let response_json = serde_json::to_string(&response_value)?;
    let stmts = build_verify_deleted_batch(
        database,
        &input,
        &copy.dataset_id,
        &verify_request_id,
        scope,
        &idempotency_key,
        &request_hash,
        &response_json,
        now_ms,
    )?;
    let Ok(counts) = d1_compat::batch_changes(database, stmts).await else {
        return handle_verify_deleted_batch_error(
            database,
            &input,
            scope,
            &idempotency_key,
            &request_hash,
        )
        .await;
    };
    if counts.first().copied().unwrap_or(0) == 0 {
        return conflict_or_replay(
            database,
            scope,
            &idempotency_key,
            &request_hash,
            "v2_copy_not_delete_committed",
            "Copy left delete_committed state concurrently",
        )
        .await;
    }
    json_response(&response_value, 200)
}

#[derive(Deserialize)]
struct CompactCandidateKeyRow {
    deletion_verified_at_ms: u64,
    physical_key: String,
    incarnation_id: String,
}

/// Bounded Class B compaction of `ingest_copy_deletions` deleting ONLY rows
/// already confirmed `deletion_verified` at or before `verified_before_ms`,
/// committing `DELETE`, `audit_events`, and `idempotency_records` in ONE atomic
/// D1 batch.
///
/// # Errors
///
/// Returns a Workers runtime error on request, D1, or serialization failures.
pub async fn compact_ingest_copy_deletions(
    request: &mut Request,
    database: &D1Database,
) -> Result<Response> {
    let now_ms = Date::now().as_millis();
    let scope = "v2-retention:compact-ingest-deletions";
    let (idempotency_key, input) = match read_idempotent_json::<CompactIngestDeletionsRequest>(
        request,
        MAX_PRESET_REQUEST_BYTES,
        "invalid_ingest_compaction_request",
        "V2 ingest compaction payload is invalid",
    )
    .await?
    {
        Ok(value) => value,
        Err(resp) => return Ok(resp),
    };
    let request_hash = sha256_hex(serde_json::to_vec(&input)?);
    if let Some(existing) = find_idempotency(database, scope, &idempotency_key).await? {
        return replay_idempotency(&existing, &request_hash);
    }
    if input.verified_before_ms == 0
        || input.verified_before_ms > MAX_D1_SAFE_INTEGER
        || !(1..=MAX_COMPACT_BATCH_LIMIT).contains(&input.limit)
        || !valid_audit_reason(&input.audit_reason)
    {
        return error_response(
            "invalid_ingest_compaction_request",
            "verified_before_ms (> 0), limit (1..=500), and audit_reason (>= 8 chars) are required",
            400,
        );
    }
    let pinned =
        load_compact_candidate_keys(database, input.verified_before_ms, input.limit).await?;
    let planned_count = pinned.len() as u64;
    let initial_response = build_compaction_response(planned_count, &input, now_ms);
    let initial_json = serde_json::to_string(&initial_response)?;
    let stmts = build_compact_ingest_batch(
        database,
        &input,
        pinned.last(),
        planned_count,
        scope,
        &idempotency_key,
        &request_hash,
        &initial_json,
        now_ms,
    )?;
    let counts = d1_compat::batch_changes(database, stmts).await?;
    if counts.last().copied().unwrap_or(0) == 0
        && let Some(existing) = find_idempotency(database, scope, &idempotency_key).await?
    {
        return replay_idempotency(&existing, &request_hash);
    }
    let deleted_rows = if pinned.is_empty() {
        0
    } else {
        counts.first().copied().unwrap_or(0)
    };
    let final_response = build_compaction_response(deleted_rows, &input, now_ms);
    if deleted_rows != planned_count {
        update_compaction_idempotency_response(
            database,
            scope,
            &idempotency_key,
            &serde_json::to_string(&final_response)?,
        )
        .await?;
    }
    json_response(&final_response, 200)
}

fn build_compaction_response(
    deleted_rows: u64,
    input: &CompactIngestDeletionsRequest,
    now_ms: u64,
) -> serde_json::Value {
    json!({
        "ingest_copy_deletions_compaction": {
            "deleted_rows": deleted_rows,
            "verified_before_ms": input.verified_before_ms,
            "limit": input.limit,
            "audit_reason": input.audit_reason,
            "compacted_at_ms": now_ms
        }
    })
}

async fn load_compact_candidate_keys(
    database: &D1Database,
    verified_before_ms: u64,
    limit: u64,
) -> Result<Vec<CompactCandidateKeyRow>> {
    database
        .prepare(
            "SELECT deletion_verified_at_ms, physical_key, incarnation_id
               FROM ingest_copy_deletions
              WHERE state = 'deletion_verified'
                AND deletion_verified_at_ms <= ?1
              ORDER BY deletion_verified_at_ms ASC, physical_key ASC, incarnation_id ASC
              LIMIT ?2",
        )
        .bind(&[value_u64(verified_before_ms)?, value_u64(limit)?])?
        .all()
        .await?
        .results::<CompactCandidateKeyRow>()
}

#[allow(clippy::too_many_arguments)]
fn build_compact_ingest_batch(
    database: &D1Database,
    input: &CompactIngestDeletionsRequest,
    upper_bound: Option<&CompactCandidateKeyRow>,
    planned_count: u64,
    scope: &str,
    idempotency_key: &str,
    request_hash: &str,
    initial_json: &str,
    now_ms: u64,
) -> Result<Vec<worker::D1PreparedStatement>> {
    let audit_id = format!(
        "audit_v2cmp_{}",
        &sha256_hex(format!("{scope}\0{idempotency_key}\0{request_hash}"))[..32]
    );
    let audit_detail = serde_json::to_string(&json!({
        "planned_rows": planned_count,
        "verified_before_ms": input.verified_before_ms,
        "limit": input.limit,
        "audit_reason": input.audit_reason
    }))?;
    let mut stmts = Vec::with_capacity(3);
    if let Some(last) = upper_bound {
        stmts.push(
            database
                .prepare(
                    "DELETE FROM ingest_copy_deletions
                      WHERE state = 'deletion_verified'
                        AND deletion_verified_at_ms <= ?1
                        AND (deletion_verified_at_ms, physical_key, incarnation_id) <= (?2, ?3, ?4)
                        AND NOT EXISTS (
                            SELECT 1 FROM idempotency_records
                             WHERE scope = ?5 AND idempotency_key = ?6
                        )",
                )
                .bind(&[
                    value_u64(input.verified_before_ms)?,
                    value_u64(last.deletion_verified_at_ms)?,
                    value_string(&last.physical_key),
                    value_string(&last.incarnation_id),
                    value_string(scope),
                    value_string(idempotency_key),
                ])?,
        );
    }
    stmts.push(
        database
            .prepare(
                "INSERT INTO audit_events (
                     audit_event_id, actor, action, resource_kind, resource_id,
                     detail_json, created_at_ms
                 )
                 SELECT ?1, 'control-api-token', 'v2_ingest_copy_deletions_compacted',
                        'ingest_copy_deletions', 'batch', ?2, ?3
                  WHERE NOT EXISTS (
                      SELECT 1 FROM idempotency_records
                       WHERE scope = ?4 AND idempotency_key = ?5
                  )",
            )
            .bind(&[
                value_string(&audit_id),
                value_string(&audit_detail),
                value_u64(now_ms)?,
                value_string(scope),
                value_string(idempotency_key),
            ])?,
    );
    stmts.push(
        database
            .prepare(
                "INSERT OR IGNORE INTO idempotency_records (
                     scope, idempotency_key, request_sha256_hex, response_status,
                     response_json, created_at_ms, expires_at_ms
                 ) VALUES (?1, ?2, ?3, 200, ?4, ?5, ?6)",
            )
            .bind(&[
                value_string(scope),
                value_string(idempotency_key),
                value_string(request_hash),
                value_string(initial_json),
                value_u64(now_ms)?,
                value_u64(now_ms.saturating_add(IDEMPOTENCY_TTL_MS))?,
            ])?,
    );
    Ok(stmts)
}

async fn update_compaction_idempotency_response(
    database: &D1Database,
    scope: &str,
    idempotency_key: &str,
    final_json: &str,
) -> Result<()> {
    let upd = database
        .prepare(
            "UPDATE idempotency_records
                SET response_json = ?1
              WHERE scope = ?2 AND idempotency_key = ?3",
        )
        .bind(&[
            value_string(final_json),
            value_string(scope),
            value_string(idempotency_key),
        ])?;
    let _ = d1_compat::run_changes(&upd).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use carrack_backup_contract::dataset_policy::{
        ArchiveLifecycleMode, BackupPlacementPolicy, CompactionTargetPolicy, CostGuardrailsPolicy,
        CostOverBudgetAction, DatasetPolicyOverrides, DatasetPolicyPreset, DatasetPolicyTemplate,
        DatasetSpec, EncryptionMode, FreshnessAlertTier, FreshnessSloPolicy, IngestFlushPolicy,
        IngestMode, PackFormat, PackingPolicy, PinnedPresetRef, PriorityClass, QuotaSharePolicy,
        RETROSPECTIVE_SCOPE_SCHEMA, SchedulingPolicy, ScrubPolicy, SinkAuthorityClass,
        SinkInventoryEntry, SinkTransportClass, SloCostPolicy, StagingRetentionPolicy,
        compile_effective_dataset_policy, compile_preset_digest,
    };

    fn sample_sinks() -> Vec<SinkInventoryEntry> {
        vec![
            SinkInventoryEntry {
                sink_id: "gdrive-main".to_owned(),
                account_id: "g-1".to_owned(),
                physical_destination_key: "google-drive:g-1:root".to_owned(),
                endpoint_generation: "eg-1".to_owned(),
                capability_revision: "a".repeat(64),
                authority_class: SinkAuthorityClass::AuthoritativeBackup,
                transport_class: SinkTransportClass::CloudApi,
                failure_domain: "google".to_owned(),
                is_non_deletable_or_local: false,
                uses_managed_third_party_issuer: false,
                carrenc1_supported: true,
                max_encoded_pack_bytes: 512 * 1024 * 1024,
                tags: BTreeMap::default(),
                active: true,
            },
            SinkInventoryEntry {
                sink_id: "aliyun-main".to_owned(),
                account_id: "a-1".to_owned(),
                physical_destination_key: "aliyun-drive:a-1:root".to_owned(),
                endpoint_generation: "eg-1".to_owned(),
                capability_revision: "b".repeat(64),
                authority_class: SinkAuthorityClass::AuthoritativeBackup,
                transport_class: SinkTransportClass::CloudApi,
                failure_domain: "aliyun".to_owned(),
                is_non_deletable_or_local: false,
                uses_managed_third_party_issuer: false,
                carrenc1_supported: true,
                max_encoded_pack_bytes: 512 * 1024 * 1024,
                tags: BTreeMap::default(),
                active: true,
            },
            SinkInventoryEntry {
                sink_id: "local-zfs".to_owned(),
                account_id: "hawk-zfs".to_owned(),
                physical_destination_key: "zfs:hawk:pool0".to_owned(),
                endpoint_generation: "eg-1".to_owned(),
                capability_revision: "c".repeat(64),
                authority_class: SinkAuthorityClass::AuthoritativeBackup,
                transport_class: SinkTransportClass::LocalArchive,
                failure_domain: "hawk-local".to_owned(),
                is_non_deletable_or_local: true,
                uses_managed_third_party_issuer: false,
                carrenc1_supported: true,
                max_encoded_pack_bytes: 512 * 1024 * 1024,
                tags: BTreeMap::default(),
                active: true,
            },
        ]
    }

    fn sample_packing() -> PackingPolicy {
        PackingPolicy {
            pack_format: PackFormat::Carrpkv2,
            member_zstd_level: None,
            extent_bytes: None,
            compaction_enabled: true,
            ingest_flush: IngestFlushPolicy {
                max_flush_age_ms: 300_000,
                target_ingest_bytes: 32 * 1024 * 1024,
                max_members: 4_096,
            },
            compaction_target: CompactionTargetPolicy {
                min_pack_bytes: 64 * 1024 * 1024,
                target_pack_bytes: 128 * 1024 * 1024,
                max_encoded_pack_bytes: 256 * 1024 * 1024,
                max_flush_age_ms: 1_800_000,
                max_members: 16_384,
            },
        }
    }

    fn sample_policy(min_replicas: u8, safety_delay_ms: u64) -> EffectiveDatasetPolicy {
        let sinks = sample_sinks();
        let required: Vec<String> = sinks
            .iter()
            .take(usize::from(min_replicas))
            .map(|s| s.sink_id.clone())
            .collect();
        let preset = DatasetPolicyPreset {
            schema: carrack_backup_contract::dataset_policy::DATASET_POLICY_PRESET_SCHEMA
                .to_owned(),
            preset_id: "test-preset".to_owned(),
            preset_revision: 1,
            template: DatasetPolicyTemplate {
                replayability: Replayability::ReplayableUpstream,
                ingest_mode: IngestMode::StreamCollector,
                layout_spec_ref: "layout:test:v1".to_owned(),
                packing: sample_packing(),
                encryption_mode: EncryptionMode::Carrenc1Required,
                backup: BackupPlacementPolicy {
                    required_sinks: required,
                    candidate_selector: None,
                    min_authoritative_replicas: min_replicas,
                    min_distinct_failure_domains: min_replicas,
                    min_non_deletable_or_local_domains: u8::from(min_replicas >= 3),
                    allow_managed_third_party_issuer: false,
                    drive_checksum_plus_envelope_verify: false,
                    discard_policy: None,
                    single_sink_recovery: (min_replicas == 1).then(|| {
                        carrack_backup_contract::dataset_policy::SingleSinkRecoveryPolicy {
                            checkpoint_anchor: "external_trusted_head".to_owned(),
                            backup_repair_mode: carrack_backup_contract::dataset_policy::SingleSinkBackupRepairMode::UnavailableManualRecovery,
                            verified_replay_source: None,
                        }
                    }),
                    async_mirrors: Vec::new(),
                    read_preference: Vec::new(),
                },
                scheduling: SchedulingPolicy {
                    topology_legs: Vec::new(),
                    executor_pool_id: "default".to_owned(),
                    priority_class: PriorityClass::Normal,
                    quota_share: QuotaSharePolicy {
                        weight: 100,
                        max_daily_file_creates: None,
                        max_daily_upload_bytes: None,
                    },
                },
                delivery_subscriptions: Vec::new(),
                retention: StagingRetentionPolicy {
                    safety_delay_ms,
                    warm_cache_ttl_ms: 3_600_000,
                    max_staging_bytes: 10 * 1024 * 1024 * 1024,
                    archive_lifecycle: ArchiveLifecycleMode::Permanent,
                    deletion_protection: false,
                },
                scrub: ScrubPolicy {
                    inventory_cadence_days: 7,
                    full_scrub_cycle_days: 30,
                },
                slo_cost: SloCostPolicy {
                    freshness_alert_tier: FreshnessAlertTier::L2Digest,
                    freshness_slo: FreshnessSloPolicy {
                        max_ingest_lag_ms: 600_000,
                        max_backup_rpo_lag_ms: 3_600_000,
                        max_consumer_lag_ms: 3_600_000,
                    },
                    cost_guardrails: CostGuardrailsPolicy {
                        monthly_staging_budget_cents: 500,
                        monthly_transfer_budget_cents: 500,
                        over_budget_action: CostOverBudgetAction::AlertOnly,
                    },
                },
                tunable_bounds: None,
            },
        };
        let preset_digest = compile_preset_digest(&preset).expect("preset digest");
        let spec = DatasetSpec {
            schema: carrack_backup_contract::dataset_policy::DATASET_SPEC_SCHEMA.to_owned(),
            dataset_id: "ds-test".to_owned(),
            archive_id: "ds-test".to_owned(),
            physical_root_slug: "ds-test".to_owned(),
            catalog_ids: Vec::new(),
            pinned_preset: PinnedPresetRef {
                preset_id: preset.preset_id.clone(),
                preset_revision: preset.preset_revision,
                preset_digest_hex: preset_digest,
            },
            overrides: DatasetPolicyOverrides::default(),
        };
        compile_effective_dataset_policy(&spec, &preset, &sinks).expect("compile policy")
    }

    fn snap(
        seq: u64,
        change_class: &str,
        min_replicas: u8,
        safety_delay_ms: u64,
        scope: Option<RetrospectiveScope>,
        approval_verified: bool,
    ) -> ActivationPolicySnapshot {
        let effective_policy = sample_policy(min_replicas, safety_delay_ms);
        ActivationPolicySnapshot {
            activation_seq: seq,
            change_class: change_class.to_owned(),
            policy_content_digest_hex: effective_policy.policy_content_digest_hex.clone(),
            retrospective_scope: scope,
            approval_verified,
            effective_policy,
        }
    }

    #[test]
    fn forward_only_relaxation_never_weakens_older_copy_even_with_later_tightening() {
        // Sandwich attack: seq 1 Gold (3 replicas, 3600s) -> seq 2 forward-only Bronze (1 replica, 60s)
        // -> seq 3 tightening relative to seq 2 Silver (2 replicas, 7200s).
        let history = vec![
            snap(1, "initial_activation", 3, 3_600_000, None, true),
            snap(
                2,
                "privileged_authorization_or_relaxation",
                1,
                60_000,
                None,
                true,
            ),
            snap(
                3,
                "safety_tightening_existing_principals",
                2,
                7_200_000,
                None,
                false,
            ),
        ];
        let resolved = resolve_deciding_policy(1, 1, "gen-1", 10_000, &history).expect("resolved");
        assert_eq!(resolved.effective_base_seq, 1);
        assert_eq!(resolved.deciding_activation_seq, 3);
        // BOTH seq 1 (Gold 3-replica floor) AND seq 3 (7200s delay floor) MUST govern!
        let gov_seqs: Vec<u64> = resolved
            .governing
            .iter()
            .map(|g| g.activation_seq)
            .collect();
        assert_eq!(gov_seqs, vec![1, 3]);
    }

    #[test]
    fn approved_retrospective_scope_applies_only_to_matching_population() {
        let scope = RetrospectiveScope {
            schema: RETROSPECTIVE_SCOPE_SCHEMA.to_owned(),
            min_generation_number: Some(1),
            max_generation_number: Some(2),
            explicit_generation_ids: vec!["gen-2".to_owned()],
            max_copy_created_at_ms: Some(50_000),
        };
        let history = vec![
            snap(1, "initial_activation", 3, 3_600_000, None, true),
            snap(
                2,
                "privileged_authorization_or_relaxation",
                1,
                60_000,
                Some(scope.clone()),
                true,
            ),
        ];
        // Exact match on range + explicit_id + timestamp -> seq 2 governs!
        let matched = resolve_deciding_policy(1, 2, "gen-2", 40_000, &history).expect("matched");
        assert_eq!(matched.effective_base_seq, 2);
        assert_eq!(matched.deciding_activation_seq, 2);
        assert_eq!(matched.governing.len(), 1);
        // Wrong explicit_generation_id -> stays on seq 1!
        let wrong_id = resolve_deciding_policy(1, 1, "gen-1", 40_000, &history).expect("wrong_id");
        assert_eq!(wrong_id.effective_base_seq, 1);
        assert_eq!(wrong_id.deciding_activation_seq, 1);
        // Copy created after max_copy_created_at_ms -> stays on seq 1!
        let too_new = resolve_deciding_policy(1, 2, "gen-2", 60_000, &history).expect("too_new");
        assert_eq!(too_new.effective_base_seq, 1);
        assert_eq!(too_new.deciding_activation_seq, 1);
        // Unverified approval -> stays on seq 1!
        let unverified_history = vec![
            snap(1, "initial_activation", 3, 3_600_000, None, true),
            snap(
                2,
                "privileged_authorization_or_relaxation",
                1,
                60_000,
                Some(scope),
                false,
            ),
        ];
        let unverified = resolve_deciding_policy(1, 2, "gen-2", 40_000, &unverified_history)
            .expect("unverified");
        assert_eq!(unverified.effective_base_seq, 1);
        assert_eq!(unverified.deciding_activation_seq, 1);
    }

    #[test]
    fn four_step_retrospective_sandwich_preserves_retro_base_and_later_tightening() {
        let scope = RetrospectiveScope {
            schema: RETROSPECTIVE_SCOPE_SCHEMA.to_owned(),
            min_generation_number: Some(1),
            max_generation_number: Some(5),
            explicit_generation_ids: Vec::new(),
            max_copy_created_at_ms: None,
        };
        let history = vec![
            snap(1, "initial_activation", 3, 3_600_000, None, true),
            snap(
                2,
                "privileged_authorization_or_relaxation",
                2,
                1_800_000,
                Some(scope),
                true,
            ),
            snap(
                3,
                "privileged_authorization_or_relaxation",
                1,
                60_000,
                None,
                true,
            ),
            snap(
                4,
                "safety_tightening_existing_principals",
                1,
                3_600_000,
                None,
                false,
            ),
        ];
        let resolved = resolve_deciding_policy(1, 2, "gen-2", 10_000, &history).expect("resolved");
        assert_eq!(resolved.effective_base_seq, 2);
        assert_eq!(resolved.deciding_activation_seq, 4);
        let gov_seqs: Vec<u64> = resolved
            .governing
            .iter()
            .map(|g| g.activation_seq)
            .collect();
        assert_eq!(gov_seqs, vec![2, 4]);
    }
}
