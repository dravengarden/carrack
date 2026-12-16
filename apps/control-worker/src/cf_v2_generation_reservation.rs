//! First-birth reservation for the isolated Google-only canary. Reserving a
//! prepared checkpoint is not acceptance: no commit signature, replica proof,
//! or retention owner is manufactured here.

use carrack_backup_contract::dataset_policy::{
    ArchiveLifecycleMode, DatasetPolicyOverrides, NullableOverride, ScrubPolicy,
    SingleSinkBackupRepairMode, SingleSinkRecoveryPolicy, StagingRetentionPolicy,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use worker::d1::D1Database;
use worker::{Env, Request, Response, Result};

use crate::dataset_policy_support::{
    IDEMPOTENCY_TTL_MS, MAX_PRESET_REQUEST_BYTES, conflict_or_replay, find_idempotency,
    json_response, read_idempotent_json, replay_idempotency, sha256_hex, valid_audit_reason,
    value_string, value_u64,
};
use crate::http::error_response;

const CANARY_DATASET_VAR: &str = "CARRACK_V2_CANARY_DATASET_ID";
const MAX_STAGING_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const SAFETY_DELAY_MS: u64 = 60_000;

fn migration_overrides(google_sink: &str) -> DatasetPolicyOverrides {
    DatasetPolicyOverrides {
        required_sinks: Some(vec![google_sink.to_owned()]),
        candidate_selector: NullableOverride::Clear,
        min_authoritative_replicas: Some(1),
        min_distinct_failure_domains: Some(1),
        min_non_deletable_or_local_domains: Some(0),
        allow_managed_third_party_issuer: Some(false),
        drive_checksum_plus_envelope_verify: Some(true),
        discard_policy: NullableOverride::Clear,
        single_sink_recovery: NullableOverride::Set {
            value: SingleSinkRecoveryPolicy {
                checkpoint_anchor: "external_trusted_head".into(),
                backup_repair_mode: SingleSinkBackupRepairMode::UnavailableManualRecovery,
                verified_replay_source: None,
            },
        },
        async_mirrors: Some(Vec::new()),
        read_preference: Some(vec![google_sink.to_owned()]),
        retention: Some(StagingRetentionPolicy {
            safety_delay_ms: SAFETY_DELAY_MS,
            warm_cache_ttl_ms: 0,
            max_staging_bytes: MAX_STAGING_BYTES,
            archive_lifecycle: ArchiveLifecycleMode::Permanent,
            deletion_protection: false,
        }),
        scrub: Some(ScrubPolicy {
            inventory_cadence_days: 7,
            full_scrub_cycle_days: 30,
        }),
        // Compile exact new bounds instead of inheriting a broader warm-cache
        // envelope. This profile is for a new, explicitly approved dataset.
        tunable_bounds: NullableOverride::Clear,
        ..DatasetPolicyOverrides::default()
    }
}

/// A pure policy compiler input, not an activation or an authorization.
pub(crate) async fn profile(request: &Request, db: &D1Database) -> Result<Response> {
    let url = request.url()?;
    let values = url.query_pairs().collect::<Vec<_>>();
    let [(name, sink_id)] = values.as_slice() else {
        return error_response(
            "invalid_google_migration_profile",
            "One explicit Google sink_id is required",
            400,
        );
    };
    if name != "sink_id" || !carrack_cf_data_plane::auth::valid_safe_id(sink_id, 128) {
        return error_response("invalid_google_migration_profile", "Invalid sink_id", 400);
    }
    let present = db
        .prepare(
            "SELECT sink_id FROM v2_archive_sink_inventory
          WHERE sink_id = ?1 AND status = 'active' AND authority_class = 'authoritative_backup'
            AND carrenc1_supported = 1
            AND json_extract(tags_json, '$.cf_provider_kind') = 'google_drive'",
        )
        .bind(&[value_string(sink_id)])?
        .first::<String>(Some("sink_id"))
        .await?;
    if present.is_none() {
        return error_response(
            "google_migration_sink_not_active",
            "Explicit active Google Drive sink required",
            409,
        );
    }
    json_response(
        &json!({
            "overrides": migration_overrides(sink_id),
            "requires_policy_approval": true,
            "requires_generation_birth": true,
            "authorizes_dispatch": false,
            "authorizes_deletion": false,
        }),
        200,
    )
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReserveRequest {
    dataset_id: String,
    generation_id: String,
    expected_activation_seq: u64,
    expected_policy_digest_hex: String,
    reserved_checkpoint_sha256: String,
    namespace_root_sha256: String,
    logical_membership_root_sha256: String,
    key_backup_receipt_id: String,
    audit_reason: String,
}

impl ReserveRequest {
    fn valid(&self) -> bool {
        let id = |value: &str| carrack_cf_data_plane::auth::valid_safe_id(value, 128);
        let digest = |value: &str| {
            value.len() == 64
                && value
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        };
        id(&self.dataset_id)
            && id(&self.generation_id)
            && !self.key_backup_receipt_id.is_empty()
            && self.key_backup_receipt_id.len() <= 128
            && self.expected_activation_seq > 0
            && digest(&self.expected_policy_digest_hex)
            && digest(&self.reserved_checkpoint_sha256)
            && digest(&self.namespace_root_sha256)
            && digest(&self.logical_membership_root_sha256)
            && valid_audit_reason(&self.audit_reason)
    }
}

// The exact active policy, isolated first generation, escrow receipt, current
// pinned issuer, and Google sink allowlist are resolved in the D1 transaction.
// Never infer a birth activation from the current head during a later grant.
const RESERVE_SQL: &str = "
INSERT INTO archive_generations_v2 (
    dataset_id, generation_seq, generation_id, predecessor_generation_seq, generation_kind,
    archive_id, physical_root_slug, activation_seq, catalog_ids_json, state,
    reserved_checkpoint_sha256, namespace_root_sha256, logical_membership_root_sha256,
    key_ids_json, key_id_set_digest_hex, reserved_at_ms
)
SELECT dap.dataset_id, 1, ?2, 0, 'standard', dap.archive_id, dap.physical_root_slug,
       dap.active_activation_seq, json_extract(rev.payload_json, '$.catalog_ids'), 'reserved',
       ?5, ?6, ?7, r.key_ids_json, r.key_id_set_digest_hex,
       CAST(round(unixepoch('now','subsec')*1000.0) AS INTEGER)
  FROM dataset_active_policies dap
  JOIN policy_and_topology_revisions rev ON rev.record_kind = 'effective_dataset_policy'
   AND rev.content_digest_hex = dap.active_policy_content_digest_hex
  JOIN recovery_verification_receipts r ON r.receipt_id = ?8
   AND r.receipt_kind = 'key_backup_verified_receipt' AND r.archive_id = dap.archive_id
  JOIN crypto_keyring_cutover_state ks ON ks.singleton = 1 AND ks.mode = 'crypto_attested_only'
  JOIN crypto_attested_archive_keys k ON k.archive_id = dap.archive_id
   AND k.key_id = json_extract(r.key_ids_json, '$[0]') AND k.status = 'active'
   AND k.issuer_pubkey_hex = ks.attestation_issuer_pubkey_hex
  JOIN v2_archive_sink_inventory s ON s.sink_id = json_extract(rev.payload_json, '$.policy.backup.required_sinks[0]')
   AND s.status = 'active' AND s.carrenc1_supported = 1 AND s.authority_class = 'authoritative_backup'
 WHERE dap.dataset_id = ?1 AND dap.active_activation_seq = ?3
   AND dap.active_policy_content_digest_hex = ?4
   AND json_array_length(r.key_ids_json) = 1 AND r.offline_copy_count >= 2
   AND r.export_bundle_sha256 IS NOT NULL AND r.verified_at_ms >= k.created_at_ms
   AND EXISTS (SELECT 1 FROM json_each(r.offline_failure_domains_json) WHERE lower(value) = 'falcon')
   AND EXISTS (SELECT 1 FROM json_each(r.offline_failure_domains_json) WHERE lower(value) = 'macbook-air')
   AND NOT EXISTS (SELECT 1 FROM crypto_attested_archive_keys other
       WHERE other.archive_id = dap.archive_id AND other.key_id != k.key_id)
   AND NOT EXISTS (SELECT 1 FROM archive_generations_v2 g WHERE g.dataset_id = dap.dataset_id)
   AND NOT EXISTS (SELECT 1 FROM v2_write_attempts a WHERE a.dataset_id = dap.dataset_id)
   AND NOT EXISTS (SELECT 1 FROM dataset_retention_owners o WHERE o.dataset_id = dap.dataset_id)
   AND NOT EXISTS (SELECT 1 FROM backup_sets bs WHERE bs.dataset_id = dap.dataset_id OR bs.backup_set_id = dap.archive_id)
   AND json_array_length(json_extract(rev.payload_json, '$.policy.backup.required_sinks')) = 1
   AND json_extract(rev.payload_json, '$.policy.backup.min_authoritative_replicas') = 1
   AND json_extract(rev.payload_json, '$.policy.backup.min_distinct_failure_domains') = 1
   AND json_extract(rev.payload_json, '$.policy.backup.drive_checksum_plus_envelope_verify') = 1
   AND json_extract(rev.payload_json, '$.policy.retention.warm_cache_ttl_ms') = 0
   AND json_extract(rev.payload_json, '$.policy.retention.safety_delay_ms') <= 3600000
   AND json_extract(rev.payload_json, '$.policy.retention.max_staging_bytes') <= 8589934592
   AND json_extract(rev.payload_json, '$.policy.scrub.full_scrub_cycle_days') <= 30
   AND json_extract(s.tags_json, '$.cf_provider_kind') = 'google_drive'
   AND json_extract(s.tags_json, '$.cf_policy_allows_lookup_verify') = 'true'
   AND json_extract(s.tags_json, '$.cf_lookup_verify_datasets') = dap.dataset_id
   AND (dap.dataset_id!='canary-v2-google-001' OR (
       dap.archive_id=dap.dataset_id AND dap.physical_root_slug=dap.dataset_id
       AND s.sink_id='gdrive-canary' AND s.account_id='gdrive-acct-1' AND s.endpoint_generation='gdrive-canary-eg1'
       AND json_extract(rev.payload_json,'$.policy.packing.pack_format')='carrpkv2_member_codecs_v4'
       AND json_extract(rev.payload_json,'$.policy.packing.member_zstd_level')=3
       AND json_extract(rev.payload_json,'$.policy.packing.extent_bytes')=536870912
       AND s.transport_class='cloud_api'
       AND json_extract(rev.payload_json,'$.policy.retention.safety_delay_ms')=60000
       AND json_extract(rev.payload_json,'$.policy.retention.max_staging_bytes')=8589934592
       AND json_extract(rev.payload_json,'$.policy.retention.deletion_protection')=0
       AND json_extract(rev.payload_json,'$.policy.retention.archive_lifecycle.mode')='permanent'
       AND EXISTS (SELECT 1 FROM v2_keyring_audits a WHERE a.audit_id=(SELECT audit_id FROM v2_keyring_audits ORDER BY recorded_at_ms DESC,audit_id DESC LIMIT 1)
       AND a.status='clean' AND a.control_key_id_set_digest_hex=r.key_id_set_digest_hex AND a.key_ids_json=r.key_ids_json
       AND a.key_backup_receipt_id=r.receipt_id AND a.export_sha256_hex=r.export_bundle_sha256)
   ))";

#[expect(
    clippy::too_many_lines,
    reason = "reservation, exact escrow binding and audit are one transaction"
)]
pub(crate) async fn reserve(request: &mut Request, env: &Env, db: &D1Database) -> Result<Response> {
    let scope = "v2-google-canary:reserve-generation";
    let (idempotency_key, input) = match read_idempotent_json::<ReserveRequest>(
        request,
        MAX_PRESET_REQUEST_BYTES,
        "invalid_generation_reservation",
        "Invalid first-generation reservation",
    )
    .await?
    {
        Ok(value) => value,
        Err(response) => return Ok(response),
    };
    if !input.valid()
        || !env
            .var(CANARY_DATASET_VAR)
            .is_ok_and(|v| v.to_string() == input.dataset_id)
    {
        return error_response(
            "generation_reservation_outside_canary",
            "Exact isolated canary dataset and valid frozen roots required",
            409,
        );
    }
    // The immutable first birth must not strand the one-time capability
    // ceremony. Check the exact environment + D1 capability before doing
    // any admission work; 0125 also checks it inside the insert transaction.
    if input.dataset_id == crate::cf_v2_phase1_common::CANARY_ID
        && !crate::cf_v2_phase1_identity::canary_grants_enabled(env, db, &input.dataset_id).await?
    {
        return error_response(
            "canary_capability_required",
            "Enable the isolated canary tracked-grant capability before reserving",
            409,
        );
    }
    let request_hash = sha256_hex(serde_json::to_vec(&input)?);
    if let Some(existing) = find_idempotency(db, scope, &idempotency_key).await? {
        return replay_idempotency(&existing, &request_hash);
    }
    let response = json!({
        "dataset_id": input.dataset_id,
        "generation_id": input.generation_id,
        "generation_seq": 1,
        "activation_seq": input.expected_activation_seq,
        "state": "reserved",
        "reserved_checkpoint_sha256": input.reserved_checkpoint_sha256,
        "namespace_root_sha256": input.namespace_root_sha256,
        "logical_membership_root_sha256": input.logical_membership_root_sha256,
        "key_backup_receipt_id": input.key_backup_receipt_id,
        "authorizes_deletion": false,
    });
    let insert = db.prepare(RESERVE_SQL).bind(&[
        value_string(&input.dataset_id),
        value_string(&input.generation_id),
        value_u64(input.expected_activation_seq)?,
        value_string(&input.expected_policy_digest_hex),
        value_string(&input.reserved_checkpoint_sha256),
        value_string(&input.namespace_root_sha256),
        value_string(&input.logical_membership_root_sha256),
        value_string(&input.key_backup_receipt_id),
    ])?;
    let now = worker::Date::now().as_millis();
    let audit_id = format!(
        "audit_v2_gen_{}",
        &sha256_hex(format!("{idempotency_key}\0{request_hash}"))[..32]
    );
    let audit = db.prepare(
        "INSERT INTO audit_events (audit_event_id, actor, action, resource_kind, resource_id, detail_json, created_at_ms)
          SELECT ?1, 'control-api-token', 'v2_generation_reserved', 'dataset', ?2, ?3, ?4
          WHERE changes() = 1 AND EXISTS (
            SELECT 1 FROM archive_generations_v2 WHERE dataset_id = ?2 AND generation_id = ?5
          )"
    ).bind(&[value_string(&audit_id), value_string(&input.dataset_id),
        value_string(&serde_json::to_string(&json!({"reservation":response,"audit_reason":input.audit_reason}))?),
        value_u64(now)?, value_string(&input.generation_id)])?;
    let idem = db.prepare(
        "INSERT INTO idempotency_records (scope, idempotency_key, request_sha256_hex, response_status,
            response_json, created_at_ms, expires_at_ms)
         SELECT ?1, ?2, ?3, 201, ?4, ?5, ?6
          WHERE EXISTS (SELECT 1 FROM audit_events WHERE audit_event_id = ?7)"
    ).bind(&[value_string(scope), value_string(&idempotency_key),value_string(&request_hash),
        value_string(&serde_json::to_string(&response)?),value_u64(now)?,
        value_u64(now.saturating_add(IDEMPOTENCY_TTL_MS))?,value_string(&audit_id)])?;
    let charge = crate::cf_v2_rollout_budget::Charge::coordination()?;
    let admitted = match crate::cf_v2_rollout_budget::admit(
        db,
        env,
        &input.dataset_id,
        Some(1),
        &format!("reserve:{}", sha256_hex(&idempotency_key)),
        &charge,
        now,
    )
    .await?
    {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    let charge_count = usize::from(admitted.is_some());
    let mut writes: Vec<_> = admitted.into_iter().collect();
    writes.extend([insert, audit, idem]);
    if input.dataset_id == crate::cf_v2_phase1_common::CANARY_ID {
        writes.push(db.prepare("INSERT INTO v2_generation_escrow_bindings(dataset_id,generation_seq,audit_id,key_backup_receipt_id,export_sha256_hex)
            VALUES(?1,1,(SELECT audit_id FROM v2_keyring_audits ORDER BY recorded_at_ms DESC,audit_id DESC LIMIT 1),?2,
                (SELECT export_bundle_sha256 FROM recovery_verification_receipts WHERE receipt_id=?2))")
            .bind(&[value_string(&input.dataset_id),value_string(&input.key_backup_receipt_id)])?);
    }
    match crate::d1_compat::batch_changes(db, writes).await {
        Ok(counts) if counts.get(charge_count).copied() == Some(1) => json_response(&response, 201),
        _ => conflict_or_replay(db, scope, &idempotency_key, &request_hash,
            "generation_reservation_conflict", "Current canary policy, exact first key escrow, sink allowlist, or generation state does not permit reservation").await,
    }
}

pub(crate) async fn has_generation_escrow(
    db: &D1Database,
    dataset: &str,
    generation: u64,
    archive: &str,
    key: &str,
) -> Result<bool> {
    Ok(db.prepare(
        "SELECT r.receipt_id
           FROM archive_generations_v2 g
           JOIN recovery_verification_receipts r ON r.archive_id = g.archive_id
            AND r.receipt_kind = 'key_backup_verified_receipt'
            AND r.key_id_set_digest_hex = g.key_id_set_digest_hex
            AND r.key_ids_json = g.key_ids_json
           JOIN crypto_attested_archive_keys k ON k.archive_id = g.archive_id AND k.key_id = ?4
           JOIN crypto_keyring_cutover_state s ON s.singleton = 1
            AND s.mode = 'crypto_attested_only' AND s.attestation_issuer_pubkey_hex = k.issuer_pubkey_hex
          WHERE g.dataset_id = ?1 AND g.generation_seq = ?2 AND g.archive_id = ?3
            AND g.state = 'reserved' AND k.status = 'active'
            AND r.verified_at_ms >= k.created_at_ms AND r.offline_copy_count >= 2
            AND (g.dataset_id!='canary-v2-google-001' OR EXISTS(SELECT 1 FROM v2_generation_escrow_bindings e
                JOIN v2_canary_generation_escrow_live l USING(dataset_id,generation_seq)
                WHERE e.dataset_id=g.dataset_id AND e.generation_seq=g.generation_seq AND e.key_backup_receipt_id=r.receipt_id
                AND e.export_sha256_hex=r.export_bundle_sha256))
            AND EXISTS (SELECT 1 FROM json_each(g.key_ids_json) WHERE value = ?4)
            AND EXISTS (SELECT 1 FROM json_each(r.offline_failure_domains_json) WHERE lower(value) = 'falcon')
            AND EXISTS (SELECT 1 FROM json_each(r.offline_failure_domains_json) WHERE lower(value) = 'macbook-air')"
    ).bind(&[value_string(dataset),value_u64(generation)?,value_string(archive),value_string(key)])?
      .first::<String>(Some("receipt_id")).await?.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_profile_is_google_only_and_restore_first() {
        let profile = migration_overrides("google-canary");
        assert_eq!(profile.required_sinks.unwrap(), ["google-canary"]);
        assert_eq!(profile.min_authoritative_replicas, Some(1));
        assert_eq!(profile.drive_checksum_plus_envelope_verify, Some(true));
        let r = profile.retention.unwrap();
        assert_eq!(r.warm_cache_ttl_ms, 0);
        assert_eq!(r.safety_delay_ms, 60_000);
        assert_eq!(r.max_staging_bytes, 8 * 1024 * 1024 * 1024);
        assert_eq!(r.archive_lifecycle, ArchiveLifecycleMode::Permanent);
        assert_eq!(profile.scrub.unwrap().full_scrub_cycle_days, 30);
    }
}

/// Shadow reservation is a separate lane. Reserve and freeze a complete
/// signed window atomically: no incomplete reservation can consume capacity
/// or claim members. M2 will add a separate successor path against the
/// same head, not loosen the ordinary guard.
#[allow(
    dead_code,
    reason = "P2-11 wires shadow reservation; P2-04/P2-08 use these contracts"
)]
pub(crate) mod shadow {
    use crate::cf_v2_dual_run_enrollment::{AcceptedPair, repair_capability};
    use crate::cf_v2_phase1_common::{
        digest, invalid,
        shadow::{
            self as common, ACTOR, AttemptSlotRef, HeadRef, Operation, ReservationRef,
            SupersessionTarget, canonical_digest, require, safe_id,
        },
    };
    use crate::cf_v2_phase1_generation::shadow::{
        FreezeInput, freeze_statements, original_data_plan, verify_freeze, verify_frozen_plan,
    };
    use crate::cf_v2_phase1_identity::shadow::fresh_escrow;
    use crate::cf_v2_rollout_budget::shadow::{
        CampaignBudget, CapacityLane, CapacitySnapshot, GenerationPlan, Projection,
    };
    use crate::dataset_policy_support::value_opt_string;
    use crate::dataset_policy_support::{value_string, value_u64};
    use carrack_backup_pack::recovery_v2::{DataObjectPlan, FullObjectPlan, ObjectPlanEntry};
    use serde::{Deserialize, Serialize};
    use serde_json::Value;
    use serde_json::json;
    use worker::{Env, Request, Response, Result, d1::D1Database};

    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct WindowMember {
        pub(crate) intake_seq: u64,
        pub(crate) expected_claim_revision: u64,
        pub(crate) accepted_pair: AcceptedPair,
        /// P2-04 provider-owned exact raw-source pin digest, verified by
        /// the assigned preparation lane (never a directory listing).
        pub(crate) source_pin_sha256_hex: String,
    }

    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct FrozenWindow {
        pub(crate) source_manifest_sha256_hex: String,
        pub(crate) source_pin_sha256_hex: String,
        pub(crate) layout_spec_ref: String,
        pub(crate) encoder_revision: String,
        pub(crate) retained_until_ms: u64,
        /// Increasing shadow intake sequence, not acceptance or event time.
        pub(crate) members: Vec<WindowMember>,
    }

    impl FrozenWindow {
        /// Commitment to the complete receipt-pair/pin projection. Claim
        /// revisions are CAS tokens, not source identity, so abandonment
        /// does not change the underlying source pin.
        pub(crate) fn pin_digest(&self) -> Result<String> {
            let pairs = self
                .members
                .iter()
                .map(|m| (m.intake_seq, &m.accepted_pair, &m.source_pin_sha256_hex))
                .collect::<Vec<_>>();
            canonical_digest(&(
                "carrack-v2-shadow-window-pin/v1",
                &self.source_manifest_sha256_hex,
                &self.layout_spec_ref,
                &self.encoder_revision,
                self.retained_until_ms,
                pairs,
            ))
        }

        fn valid(&self, now: u64) -> Result<bool> {
            Ok((1..=common::MAX_MEMBERS).contains(&self.members.len())
                && self
                    .members
                    .windows(2)
                    .all(|m| m[0].intake_seq < m[1].intake_seq)
                && self.members.iter().all(|m| {
                    m.intake_seq > 0
                        && common::exact_integer(m.intake_seq)
                        && common::exact_integer(m.expected_claim_revision)
                        && digest(&m.source_pin_sha256_hex)
                        && digest(&m.accepted_pair.receipt_sha256_hex)
                        && digest(&m.accepted_pair.materialization_receipt_sha256_hex)
                        && m.accepted_pair.materialization_attempt > 0
                })
                && digest(&self.source_manifest_sha256_hex)
                && self.source_pin_sha256_hex == self.pin_digest()?
                && !self.layout_spec_ref.is_empty()
                && self.layout_spec_ref.len() <= 512
                && !self.encoder_revision.is_empty()
                && self.encoder_revision.len() <= 256
                && self.retained_until_ms > now
                && common::exact_integer(self.retained_until_ms))
        }
    }

    /// The full plan uses the existing canonical V4 D/R wire representation.
    /// Its data root and source manifest root must match the independently
    /// escrowed signed prepared checkpoint. Every D1 projection is scoped
    /// to the reservation, never sequence alone.
    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct ReserveRequest {
        pub(crate) reservation: ReservationRef,
        pub(crate) predecessor: HeadRef,
        pub(crate) expected_activation_seq: u64,
        pub(crate) expected_policy_revision: u64,
        pub(crate) expected_policy_digest_hex: String,
        pub(crate) expected_capability_revision: u64,
        pub(crate) expected_integrity_revision: u64,
        pub(crate) expected_capacity_revision: u64,
        pub(crate) expected_keyring_audit_id: String,
        pub(crate) expected_grant_revision: u64,
        pub(crate) window: FrozenWindow,
        pub(crate) signed_checkpoint_b64: String,
        pub(crate) ed25519_verify_public_key_b64: String,
        pub(crate) object_plan: FullObjectPlan,
        pub(crate) audit_reason: String,
    }

    impl ReserveRequest {
        fn validate(&self, now: u64) -> Result<()> {
            common::valid_reason(&self.audit_reason)?;
            require(
                self.reservation.valid()
                    && self.predecessor.valid()
                    && self.predecessor.generation_seq.checked_add(1)
                        == Some(self.reservation.generation_seq)
                    && self.expected_activation_seq > 0
                    && self.expected_policy_revision > 0
                    && self.expected_capability_revision > 0
                    && self.expected_grant_revision > 0
                    && digest(&self.expected_policy_digest_hex)
                    && self.window.valid(now)?,
                "Invalid finite shadow reservation/window or predecessor",
            )
        }
    }

    #[derive(Deserialize)]
    struct Scope {
        dataset_id: String,
        archive_id: String,
        max_baseline_pairs: u64,
        layout_spec_ref: String,
        maximum_batch_members: u64,
        max_generation_objects: u64,
        max_generation_stored_bytes: u64,
        max_encoded_object_bytes: u64,
    }

    // Repeat these exact predicates when inserting the reservation, not
    // merely at preview. The migration guards also enforce live head,
    // capacity, budget, baseline, hold and freshness in the transaction.
    const RESERVE_SCOPE_SQL:&str="SELECT e.dataset_id,e.archive_id,e.max_baseline_pairs+e.extra_pairs AS max_baseline_pairs,s.maximum_batch_members,
        json_extract(a.compiled_policy_json,'$.spec.layout_spec_ref') AS layout_spec_ref,
        a.max_generation_objects,a.max_generation_stored_bytes,a.max_encoded_object_bytes
      FROM v2_shadow_enrollments e JOIN v2_shadow_current_policies c USING(enrollment_id)
      JOIN v2_shadow_capabilities cap USING(enrollment_id,activation_seq)
      JOIN v2_shadow_policy_activations a USING(enrollment_id,activation_seq)
      JOIN v2_shadow_integrity_holds i USING(enrollment_id) JOIN v2_shadow_baseline_seals b USING(enrollment_id)
      JOIN v2_shadow_fresh_keyring k USING(enrollment_id) JOIN v2_shadow_fresh_sink f USING(enrollment_id,activation_seq)
      JOIN v2_archive_sink_inventory inventory ON inventory.sink_id=a.sink_id
      JOIN segment_stream_sources s ON s.stream_id=e.stream_id AND s.dataset_id=e.source_dataset_id
      JOIN datasets d ON d.dataset_id=e.source_dataset_id JOIN sources src ON src.source_id=d.source_id
      WHERE e.enrollment_id=?1 AND c.activation_seq=?2 AND c.revision=?3 AND a.policy_content_digest_hex=?4
        AND cap.revision=?5 AND i.revision=?6 AND k.audit_id=?7 AND f.grant_revision=?8
        AND cap.wave=1 AND cap.admission_enabled=1 AND c.state='active' AND i.open_incidents=0 AND i.drill_hold=0
        AND inventory.uses_managed_third_party_issuer=0 AND inventory.max_encoded_pack_bytes>=a.max_encoded_object_bytes
        AND s.state='active' AND d.status='active' AND src.status='active'
        AND (src.provider_kind='hyperliquid' OR (src.source_id='hyperliquid' AND src.provider_kind='s3-compatible'))
        AND NOT EXISTS(SELECT 1 FROM v2_shadow_open_pair_holds x WHERE x.enrollment_id=e.enrollment_id)";

    fn scope_values(input: &ReserveRequest) -> Result<Vec<worker::wasm_bindgen::JsValue>> {
        Ok(vec![
            value_string(&input.reservation.enrollment_id),
            value_u64(input.expected_activation_seq)?,
            value_u64(input.expected_policy_revision)?,
            value_string(&input.expected_policy_digest_hex),
            value_u64(input.expected_capability_revision)?,
            value_u64(input.expected_integrity_revision)?,
            value_string(&input.expected_keyring_audit_id),
            value_u64(input.expected_grant_revision)?,
        ])
    }

    async fn previous_target(db: &D1Database, enrollment: &str) -> Result<Option<GenerationPlan>> {
        #[derive(Deserialize)]
        struct Size {
            plaintext_bytes: u64,
        }
        #[derive(Deserialize)]
        struct Target {
            reservation_id: String,
        }
        let targets=db.prepare("SELECT reservation_id FROM v2_shadow_unqualified_windows WHERE enrollment_id=?1 ORDER BY generation_seq LIMIT 2")
            .bind(&[value_string(enrollment)])?.all().await?.results::<Target>()?;
        require(
            targets.len() <= 1,
            "Ordinary admission requires bounded drill targets",
        )?;
        let Some(target) = targets.first() else {
            return Ok(None);
        };
        let sizes=db.prepare("SELECT plaintext_bytes FROM v2_shadow_object_plan WHERE reservation_id=?1 ORDER BY ordinal LIMIT 25")
            .bind(&[value_string(&target.reservation_id)])?.all().await?.results::<Size>()?;
        GenerationPlan::from_plaintext(&sizes.iter().map(|s| s.plaintext_bytes).collect::<Vec<_>>())
            .map(Some)
    }

    /// The exact member rows are written in canonical intake order. A
    /// stale claim revision or changed pair becomes a NOT NULL violation;
    /// hence no subset of the proposed window can silently reserve.
    pub(crate) const WINDOW_MEMBERS_SQL:&str="INSERT INTO v2_shadow_window_members(reservation_id,intake_seq,member_ordinal,source_pin_sha256_hex)
        SELECT ?1,(SELECT i.intake_seq FROM v2_shadow_intake i JOIN v2_shadow_current_claims c USING(intake_seq)
          WHERE i.enrollment_id=?2 AND i.intake_seq=json_extract(j.value,'$.intake_seq') AND c.state='pending' AND c.revision=json_extract(j.value,'$.expected_claim_revision')
          AND i.stream_id=json_extract(j.value,'$.accepted_pair.stream_id') AND i.receipt_key=json_extract(j.value,'$.accepted_pair.receipt_key')
          AND i.receipt_sha256_hex=json_extract(j.value,'$.accepted_pair.receipt_sha256_hex')
          AND i.batch_task_id=json_extract(j.value,'$.accepted_pair.batch_task_id') AND i.materialization_attempt=json_extract(j.value,'$.accepted_pair.materialization_attempt')
          AND i.materialization_receipt_sha256_hex=json_extract(j.value,'$.accepted_pair.materialization_receipt_sha256_hex')),
          ?4+CAST(j.key AS INTEGER)+1,json_extract(j.value,'$.source_pin_sha256_hex')
        FROM json_each(?3) j ORDER BY CAST(j.key AS INTEGER)";

    #[expect(
        clippy::too_many_lines,
        reason = "one atomic reserve/freeze includes complete capacity, escrow, membership, and exact plan CAS"
    )]
    pub(crate) async fn reserve(
        env: &Env,
        db: &D1Database,
        key: &str,
        input: &ReserveRequest,
    ) -> Result<Value> {
        let r = &input.reservation;
        let op = Operation::new(&format!("reserve:{}", r.enrollment_id), key, input)?;
        if let Some(replay) = op.replay(db).await? {
            return Ok(replay);
        }
        require(
            common::admission_enabled(env),
            "Shadow ordinary admission is disabled",
        )?;
        let now = common::now(db).await?;
        input.validate(now)?;
        let scope = db
            .prepare(RESERVE_SCOPE_SQL)
            .bind(&scope_values(input)?)?
            .first::<Scope>(None)
            .await?
            .ok_or_else(|| {
                invalid("Shadow policy, capability, source, escrow or integrity revision changed")
            })?;
        require(
            scope.layout_spec_ref == input.window.layout_spec_ref,
            "Frozen layout differs from current approval",
        )?;
        let escrow = fresh_escrow(db, &r.enrollment_id, input.expected_activation_seq).await?;
        require(
            escrow.audit_id == input.expected_keyring_audit_id
                && escrow.grant_revision == input.expected_grant_revision,
            "Stale escrow or credential grant revision",
        )?;
        let frozen = verify_freeze(input, &scope.archive_id, &scope.dataset_id, &escrow)?;
        let plan = GenerationPlan::from_plaintext(
            &input
                .object_plan
                .iter()
                .map(carrack_backup_pack::recovery_v2::ObjectPlanEntry::plaintext_bytes)
                .collect::<Vec<_>>(),
        )?;
        require(
            input.object_plan.len() as u64 <= scope.max_generation_objects
                && plan.stored_bytes() <= scope.max_generation_stored_bytes
                && plan.max_ordinal_bytes() <= scope.max_encoded_object_bytes,
            "Frozen plan exceeds approved geometry",
        )?;
        let capacity = CapacitySnapshot::load(db, &scope.archive_id, r.generation_seq).await?;
        require(
            capacity.ordinary(&plan)? == input.expected_capacity_revision,
            "Shadow capacity revision changed",
        )?;
        let other = previous_target(db, &r.enrollment_id).await?;
        let projection = Projection::generation(
            &plan,
            scope.max_baseline_pairs,
            scope.maximum_batch_members,
            r.generation_seq,
            other.as_ref(),
            plan.ceiling_bytes(),
        )?;
        let budget = CampaignBudget::load(db, &r.enrollment_id, Some(&r.reservation_id)).await?;
        let charge = budget.generation_statement(
            db,
            &r.reservation_id,
            &format!("reserve:{}", op.id()),
            &projection,
            now,
        )?;
        let mut values = scope_values(input)?;
        values.extend([
            value_string(&r.reservation_id),
            value_u64(r.generation_seq)?,
            value_opt_string(input.predecessor.reservation_id.as_deref()),
            value_string(&input.predecessor.checkpoint_sha256),
            value_string(&frozen.checkpoint_sha256_hex),
            value_string(&frozen.checkpoint.namespace_root),
            value_string(&frozen.checkpoint.logical_membership_root),
            value_u64(plan.stored_bytes())?,
            value_u64(plan.footprint_bytes())?,
            value_u64(input.expected_capacity_revision)?,
            value_u64(input.object_plan.len() as u64)?,
            value_u64(plan.max_ordinal_bytes())?,
            value_u64(now)?,
            value_string(op.id()),
            value_string(op.request_digest()),
            value_string(ACTOR),
            value_string(&input.audit_reason),
        ]);
        let sql=format!("INSERT INTO v2_shadow_generations(reservation_id,enrollment_id,archive_id,generation_seq,activation_seq,predecessor_reservation_id,
          predecessor_checkpoint_sha256,kind,state,reserved_checkpoint_sha256,namespace_root_sha256,logical_membership_root_sha256,planned_stored_bytes,
          planned_r2_footprint_bytes,expected_capacity_revision,planned_object_count,max_ordinal_bytes,reserved_at_ms,operation_id,request_sha256_hex,actor,audit_reason)
          VALUES(?9,?1,(SELECT archive_id FROM ({RESERVE_SCOPE_SQL})),?10,?2,?11,?12,'ordinary','reserved',?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,?24,?25)");
        let reserve = db.prepare(sql).bind(&values)?;
        let window=db.prepare("INSERT INTO v2_shadow_windows(reservation_id,source_manifest_sha256_hex,source_pin_sha256_hex,member_count,layout_spec_ref,encoder_revision,retained_until_ms,frozen_at_ms)
          VALUES(?1,?2,?3,?4,?5,?6,?7,?8)")
            .bind(&[value_string(&r.reservation_id),value_string(&input.window.source_manifest_sha256_hex),value_string(&input.window.source_pin_sha256_hex),
                value_u64(input.window.members.len() as u64)?,value_string(&input.window.layout_spec_ref),value_string(&input.window.encoder_revision),
                value_u64(input.window.retained_until_ms)?,value_u64(now)?])?;
        let mut writes = vec![charge, reserve, window];
        for (page, members) in input.window.members.chunks(common::MAX_PAGE).enumerate() {
            writes.push(db.prepare(WINDOW_MEMBERS_SQL).bind(&[
                value_string(&r.reservation_id),
                value_string(&r.enrollment_id),
                value_string(&serde_json::to_string(members)?),
                value_u64((page * common::MAX_PAGE) as u64)?,
            ])?);
        }
        // 0129 creates all revision-1 slots from the signing row. Wave 2
        // attempt-set replacements cannot be manufactured by this path.
        writes.extend(freeze_statements(db, &input.into(), &frozen, now)?);
        writes.push(escrow.bind_reservation(db, &r.reservation_id)?);
        op.complete(db,writes,"shadow_window_reserved_frozen",&r.reservation_id,&input.audit_reason,now,
            json!({"reservation":r,"predecessor":input.predecessor,"activation_seq":input.expected_activation_seq,"state":"reserved",
                "checkpoint_sha256_hex":frozen.checkpoint_sha256_hex,"frozen_plan_digest_hex":frozen.full_plan_digest,
                "source_pin_sha256_hex":input.window.source_pin_sha256_hex,"member_count":input.window.members.len(),
                "object_count":input.object_plan.len(),"reserved_bytes":plan.footprint_bytes(),"attempt_set_revision":1,
                "estimated_cost_nano_usd":projection.charge().cost()?})).await
    }

    pub(crate) async fn reserve_handler(
        request: &mut Request,
        env: &Env,
        db: &D1Database,
    ) -> Result<Response> {
        let (key, input) = match common::read::<ReserveRequest>(request, 8 * 1024 * 1024).await? {
            Ok(v) => v,
            Err(r) => return Ok(r),
        };
        common::response(reserve(env, db, &key, &input).await)
    }

    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct ReserveSuccessorRequest {
        pub(crate) reservation: ReservationRef,
        pub(crate) predecessor: HeadRef,
        pub(crate) target: SupersessionTarget,
        pub(crate) source_pin_id: String,
        pub(crate) expected_activation_seq: u64,
        pub(crate) expected_policy_revision: u64,
        pub(crate) expected_policy_digest_hex: String,
        pub(crate) expected_capability_revision: u64,
        pub(crate) expected_integrity_revision: u64,
        pub(crate) expected_capacity_revision: u64,
        pub(crate) expected_keyring_audit_id: String,
        pub(crate) expected_grant_revision: u64,
        pub(crate) signed_checkpoint_b64: String,
        pub(crate) ed25519_verify_public_key_b64: String,
        pub(crate) object_plan: FullObjectPlan,
        pub(crate) audit_reason: String,
    }

    impl ReserveSuccessorRequest {
        fn validate(&self) -> Result<()> {
            common::valid_reason(&self.audit_reason)?;
            require(
                self.reservation.valid()
                    && self.predecessor.valid()
                    && self.target.valid()
                    && self.predecessor.generation_seq.checked_add(1)
                        == Some(self.reservation.generation_seq)
                    && self.target.superseded_generation_seq <= self.predecessor.generation_seq
                    && (self.target.superseded_generation_seq < self.predecessor.generation_seq
                        || self.predecessor.reservation_id.as_deref()
                            == Some(self.target.superseded_reservation_id.as_str()))
                    && safe_id(&self.source_pin_id)
                    && self.expected_policy_revision > 0
                    && digest(&self.expected_policy_digest_hex)
                    && safe_id(&self.expected_keyring_audit_id)
                    && self.expected_grant_revision > 0,
                "Invalid successor reservation, committed predecessor or original-window incident",
            )
        }
    }

    #[derive(Deserialize, Serialize)]
    pub(crate) struct OriginalWindow {
        pub(crate) original_generation_seq: u64,
        pub(crate) namespace_root_sha256: String,
        pub(crate) logical_membership_root_sha256: String,
        pub(crate) source_manifest_sha256_hex: String,
        pub(crate) encoder_revision: String,
        pub(crate) layout_spec_ref: String,
        pub(crate) member_count: u64,
        original_stored_bytes: u64,
    }

    // Resolve a repeated loss through its affected repair authority back to
    // the original ordinary window. The affected proof and the head are
    // independent commitments.
    const ORIGINAL_WINDOW_SQL: &str = "SELECT original.generation_seq AS original_generation_seq,
        original.namespace_root_sha256,original.logical_membership_root_sha256,
        original.planned_stored_bytes AS original_stored_bytes,w.source_manifest_sha256_hex,
        w.encoder_revision,w.layout_spec_ref,w.member_count
      FROM v2_shadow_loss_incidents i JOIN v2_shadow_generations affected ON affected.reservation_id=i.affected_reservation_id
      JOIN v2_shadow_proofs proof ON proof.reservation_id=affected.reservation_id AND proof.proof_id=i.affected_proof_id
      LEFT JOIN v2_shadow_repair_authorities prior ON prior.reservation_id=affected.reservation_id
      JOIN v2_shadow_generations original ON original.reservation_id=CASE affected.kind
        WHEN 'ordinary' THEN affected.reservation_id ELSE prior.original_window_reservation_id END
      JOIN v2_shadow_windows w ON w.reservation_id=original.reservation_id
      WHERE i.enrollment_id=?1 AND i.incident_id=?2 AND i.kind='committed_loss'
        AND affected.enrollment_id=i.enrollment_id AND affected.reservation_id=?3 AND affected.generation_seq=?4
        AND affected.state='committed' AND proof.proof_id=?5 AND proof.checkpoint_sha256_hex=affected.reserved_checkpoint_sha256
        AND original.reservation_id=?6 AND original.enrollment_id=i.enrollment_id AND original.kind='ordinary' AND original.state='committed'
        AND original.logical_membership_root_sha256=affected.logical_membership_root_sha256
        AND original.namespace_root_sha256=affected.namespace_root_sha256
        AND NOT EXISTS(SELECT 1 FROM v2_shadow_incident_resolutions x WHERE x.incident_id=i.incident_id)
        AND NOT EXISTS(SELECT 1 FROM v2_shadow_supersession_links l JOIN v2_shadow_generations next ON next.reservation_id=l.successor_reservation_id
          WHERE l.affected_reservation_id=affected.reservation_id AND next.state='committed')";

    fn target_values(
        enrollment: &str,
        target: &SupersessionTarget,
    ) -> Result<Vec<worker::wasm_bindgen::JsValue>> {
        Ok(vec![
            value_string(enrollment),
            value_string(&target.incident_id),
            value_string(&target.superseded_reservation_id),
            value_u64(target.superseded_generation_seq)?,
            value_string(&target.affected_proof_id),
            value_string(&target.original_window_reservation_id),
        ])
    }

    #[derive(Deserialize)]
    struct SuccessorScope {
        dataset_id: String,
        archive_id: String,
        maximum_batch_members: u64,
        max_generation_objects: u64,
        max_generation_stored_bytes: u64,
        max_encoded_object_bytes: u64,
        #[serde(flatten)]
        original: OriginalWindow,
        source_pin_sha256_hex: String,
        retained_until_ms: u64,
    }

    const SUCCESSOR_SCOPE_SQL: &str = "SELECT e.dataset_id,e.archive_id,a.max_generation_objects,a.max_generation_stored_bytes,
        a.max_encoded_object_bytes,s.maximum_batch_members,o.*,pin.source_pin_sha256_hex,pin.retained_until_ms
      FROM original_window o CROSS JOIN v2_shadow_enrollments e
      JOIN segment_stream_sources s ON s.stream_id=e.stream_id AND s.dataset_id=e.source_dataset_id
      JOIN v2_shadow_current_policies c USING(enrollment_id) JOIN v2_shadow_policy_activations a USING(enrollment_id,activation_seq)
      JOIN v2_shadow_capabilities cap USING(enrollment_id,activation_seq)
      JOIN v2_shadow_integrity_holds i USING(enrollment_id) JOIN v2_shadow_baseline_seals bs USING(enrollment_id)
      JOIN v2_shadow_fresh_keyring k USING(enrollment_id) JOIN v2_shadow_fresh_sink f USING(enrollment_id,activation_seq)
      JOIN v2_archive_sink_inventory inventory ON inventory.sink_id=a.sink_id
      JOIN v2_shadow_heads head ON head.archive_id=e.archive_id
      JOIN v2_shadow_repair_source_pins pin ON pin.pin_id=?14 AND pin.incident_id=?2 AND pin.affected_reservation_id=?3
      WHERE e.enrollment_id=?1 AND c.activation_seq=?7 AND c.revision=?8 AND a.policy_content_digest_hex=?9
        AND cap.revision=?10 AND i.revision=?11 AND k.audit_id=?12 AND f.grant_revision=?13
        AND cap.wave=2 AND cap.repair_enabled=1 AND c.state='active'
        AND head.generation_seq=?15-1 AND head.reservation_id=?16 AND head.checkpoint_sha256=?17
        AND ?4 BETWEEN 1 AND head.generation_seq AND (head.generation_seq!=?4 OR head.reservation_id=?3)
        AND inventory.uses_managed_third_party_issuer=0 AND inventory.max_encoded_pack_bytes>=a.max_encoded_object_bytes
        AND json_extract(a.compiled_policy_json,'$.spec.layout_spec_ref')=o.layout_spec_ref
        AND pin.ordinal IS NULL AND pin.source_manifest_sha256_hex=o.source_manifest_sha256_hex
        AND pin.logical_membership_root_sha256=o.logical_membership_root_sha256 AND pin.namespace_root_sha256=o.namespace_root_sha256
        AND pin.retained_until_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
        AND NOT EXISTS(SELECT 1 FROM v2_shadow_open_pair_holds x WHERE x.enrollment_id=e.enrollment_id)
        AND NOT EXISTS(SELECT 1 FROM v2_shadow_generations g WHERE g.archive_id=e.archive_id AND g.state='reserved')";

    const SUCCESSOR_RESERVE_SQL: &str = "INSERT INTO v2_shadow_generations(reservation_id,enrollment_id,archive_id,generation_seq,activation_seq,
        predecessor_reservation_id,predecessor_checkpoint_sha256,kind,repair_incident_id,state,reserved_checkpoint_sha256,
        namespace_root_sha256,logical_membership_root_sha256,planned_stored_bytes,planned_r2_footprint_bytes,expected_capacity_revision,
        planned_object_count,max_ordinal_bytes,reserved_at_ms,operation_id,request_sha256_hex,actor,audit_reason)
      VALUES(?18,?1,(SELECT archive_id FROM candidate WHERE namespace_root_sha256=?20 AND logical_membership_root_sha256=?21),
        ?15,?7,?16,?17,'successor_repair',?2,'reserved',?19,?20,?21,?22,?23,?24,?25,?26,?27,?28,?29,?30,?31)";

    const SUCCESSOR_AUTHORITY_SQL: &str = "INSERT INTO v2_shadow_repair_authorities(reservation_id,incident_id,affected_reservation_id,affected_proof_id,
        original_window_reservation_id,source_pin_id,authority_sha256_hex,created_at_ms) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)";

    const SUCCESSOR_WINDOW_SQL: &str = "INSERT INTO v2_shadow_windows(reservation_id,source_manifest_sha256_hex,source_pin_sha256_hex,
        member_count,layout_spec_ref,encoder_revision,retained_until_ms,frozen_at_ms)
      SELECT a.reservation_id,w.source_manifest_sha256_hex,p.source_pin_sha256_hex,w.member_count,w.layout_spec_ref,w.encoder_revision,p.retained_until_ms,?2
      FROM v2_shadow_repair_authorities a JOIN v2_shadow_windows w ON w.reservation_id=a.original_window_reservation_id
      JOIN v2_shadow_repair_source_pins p ON p.pin_id=a.source_pin_id WHERE a.reservation_id=?1";

    fn checked_successor_plan(
        original: &DataObjectPlan,
        candidate: &[ObjectPlanEntry],
    ) -> Result<GenerationPlan> {
        require(
            DataObjectPlan::from_full_plan(candidate).as_ref().ok() == Some(original),
            "Successor must reproduce every original data extent and frame commitment",
        )?;
        GenerationPlan::from_plaintext(
            &candidate
                .iter()
                .map(carrack_backup_pack::recovery_v2::ObjectPlanEntry::plaintext_bytes)
                .collect::<Vec<_>>(),
        )
    }

    /// Atomically claim the one protected successor slot without acquiring
    /// any new intake claims or consuming the preempted ordinary lineage.
    #[allow(
        dead_code,
        reason = "P2-05/P2-06/P2-08/P2-09/P2-11 M2 consume Wave 2 supersession hooks"
    )]
    #[expect(
        clippy::too_many_lines,
        reason = "one audited D1 batch binds source, exact head, frozen plan, budget and protected capacity"
    )]
    pub(crate) async fn reserve_successor(
        env: &Env,
        db: &D1Database,
        key: &str,
        input: &ReserveSuccessorRequest,
    ) -> Result<Value> {
        let r = &input.reservation;
        let t = &input.target;
        let op = Operation::new(
            &format!("reserve:successor:{}", r.enrollment_id),
            key,
            input,
        )?;
        if let Some(replay) = op.replay(db).await? {
            return Ok(replay);
        }
        let cap = repair_capability(env, db, &r.enrollment_id)
            .await?
            .ok_or_else(|| invalid("Shadow repair is disabled"))?;
        input.validate()?;
        require(
            cap.activation_seq == input.expected_activation_seq
                && cap.revision == input.expected_capability_revision,
            "Successor capability revision changed",
        )?;
        let now = common::now(db).await?;
        let mut values = target_values(&r.enrollment_id, t)?;
        values.extend([
            value_u64(input.expected_activation_seq)?,
            value_u64(input.expected_policy_revision)?,
            value_string(&input.expected_policy_digest_hex),
            value_u64(input.expected_capability_revision)?,
            value_u64(input.expected_integrity_revision)?,
            value_string(&input.expected_keyring_audit_id),
            value_u64(input.expected_grant_revision)?,
            value_string(&input.source_pin_id),
            value_u64(r.generation_seq)?,
            value_opt_string(input.predecessor.reservation_id.as_deref()),
            value_string(&input.predecessor.checkpoint_sha256),
        ]);
        let scope =
            format!("WITH original_window AS ({ORIGINAL_WINDOW_SQL}) {SUCCESSOR_SCOPE_SQL}");
        let scope = db
            .prepare(scope)
            .bind(&values)?
            .first::<SuccessorScope>(None)
            .await?
            .ok_or_else(|| {
                invalid("Successor head, incident, original source pin or approval changed")
            })?;
        let escrow = fresh_escrow(db, &r.enrollment_id, input.expected_activation_seq).await?;
        require(
            escrow.audit_id == input.expected_keyring_audit_id
                && escrow.grant_revision == input.expected_grant_revision,
            "Successor escrow or credential grant revision changed",
        )?;
        let freeze = FreezeInput {
            reservation: r,
            predecessor: &input.predecessor,
            source_manifest_sha256_hex: &scope.original.source_manifest_sha256_hex,
            encoder_revision: &scope.original.encoder_revision,
            signed_checkpoint_b64: &input.signed_checkpoint_b64,
            verifying_key_b64: &input.ed25519_verify_public_key_b64,
            object_plan: &input.object_plan,
        };
        let frozen = verify_frozen_plan(&freeze, &scope.archive_id, &scope.dataset_id, &escrow)?;
        let original = ReservationRef {
            enrollment_id: r.enrollment_id.clone(),
            reservation_id: t.original_window_reservation_id.clone(),
            generation_seq: scope.original.original_generation_seq,
        };
        let plan = checked_successor_plan(
            &original_data_plan(db, &original).await?,
            &input.object_plan,
        )?;
        require(
            frozen.checkpoint.namespace_root == scope.original.namespace_root_sha256
                && frozen.checkpoint.logical_membership_root
                    == scope.original.logical_membership_root_sha256
                && input.object_plan.len() as u64 <= scope.max_generation_objects
                && plan.stored_bytes() <= scope.max_generation_stored_bytes
                && plan.max_ordinal_bytes() <= scope.max_encoded_object_bytes,
            "Successor differs from the frozen source roots or approved sink geometry",
        )?;
        let capacity = CapacitySnapshot::load(db, &scope.archive_id, r.generation_seq).await?;
        let original_bytes = scope.original.original_stored_bytes;
        require(
            capacity.successor(&plan, original_bytes, cap.capacity_gate())?
                == input.expected_capacity_revision,
            "Successor capacity revision changed",
        )?;
        let slot_ceiling =
            carrack_backup_contract::dataset_policy::shadow_generation_ceiling(original_bytes, 0)
                .ok_or_else(|| invalid("Invalid original successor capacity envelope"))?;
        let projection = Projection::generation(
            &plan,
            0,
            scope.maximum_batch_members,
            r.generation_seq,
            None,
            plan.ceiling_bytes().max(slot_ceiling),
        )?;
        let budget = CampaignBudget::load(db, &r.enrollment_id, Some(&r.reservation_id)).await?;
        let charge = budget.generation_statement(
            db,
            &r.reservation_id,
            &format!("reserve:successor:{}", op.id()),
            &projection,
            now,
        )?;
        values.extend([
            value_string(&r.reservation_id),
            value_string(&frozen.checkpoint_sha256_hex),
            value_string(&frozen.checkpoint.namespace_root),
            value_string(&frozen.checkpoint.logical_membership_root),
            value_u64(plan.stored_bytes())?,
            value_u64(plan.footprint_bytes())?,
            value_u64(input.expected_capacity_revision)?,
            value_u64(input.object_plan.len() as u64)?,
            value_u64(plan.max_ordinal_bytes())?,
            value_u64(now)?,
            value_string(op.id()),
            value_string(op.request_digest()),
            value_string(ACTOR),
            value_string(&input.audit_reason),
        ]);
        let sql = format!(
            "WITH original_window AS ({ORIGINAL_WINDOW_SQL}), candidate AS ({SUCCESSOR_SCOPE_SQL}) {SUCCESSOR_RESERVE_SQL}"
        );
        let reserve = db.prepare(sql).bind(&values)?;
        let authority_digest = canonical_digest(&(
            "carrack-v2-shadow-repair-authority/v1",
            r,
            &input.predecessor,
            t,
            &input.source_pin_id,
        ))?;
        let authority = db.prepare(SUCCESSOR_AUTHORITY_SQL).bind(&[
            value_string(&r.reservation_id),
            value_string(&t.incident_id),
            value_string(&t.superseded_reservation_id),
            value_string(&t.affected_proof_id),
            value_string(&t.original_window_reservation_id),
            value_string(&input.source_pin_id),
            value_string(&authority_digest),
            value_u64(now)?,
        ])?;
        let window = db
            .prepare(SUCCESSOR_WINDOW_SQL)
            .bind(&[value_string(&r.reservation_id), value_u64(now)?])?;
        let mut writes = vec![charge, reserve, authority, window];
        writes.extend(freeze_statements(db, &freeze, &frozen, now)?);
        writes.push(escrow.bind_reservation(db, &r.reservation_id)?);
        op.complete(db, writes, "shadow_successor_reserved_frozen", &r.reservation_id, &input.audit_reason, now,
            json!({"reservation":r,"predecessor":input.predecessor,"supersession":t,"activation_seq":input.expected_activation_seq,
                "state":"reserved","checkpoint_sha256_hex":frozen.checkpoint_sha256_hex,"frozen_plan_digest_hex":frozen.full_plan_digest,
                "source_pin_sha256_hex":scope.source_pin_sha256_hex,"member_count":scope.original.member_count,
                "retained_until_ms":scope.retained_until_ms,"object_count":input.object_plan.len(),"reserved_bytes":plan.footprint_bytes(),
                "attempt_set_revision":1,"estimated_cost_nano_usd":projection.charge().cost()?})).await
    }

    #[derive(Deserialize, Serialize)]
    pub(crate) struct OriginalWindowMember {
        pub(crate) member_ordinal: u64,
        pub(crate) intake_seq: u64,
        pub(crate) source_pin_sha256_hex: String,
        #[serde(flatten)]
        pub(crate) accepted_pair: AcceptedPair,
    }

    /// Repair preparation reads the committed membership in original member
    /// order. Its pin and signed plan are checked again at reservation.
    #[allow(
        dead_code,
        reason = "P2-05/P2-06/P2-08/P2-09/P2-11 M2 consume Wave 2 supersession hooks"
    )]
    pub(crate) async fn successor_source_page(
        env: &Env,
        db: &D1Database,
        enrollment: &str,
        target: &SupersessionTarget,
        after_member_ordinal: u64,
    ) -> Result<(OriginalWindow, Vec<OriginalWindowMember>)> {
        require(target.valid(), "Invalid confirmed-loss target")?;
        require(
            repair_capability(env, db, enrollment).await?.is_some(),
            "Shadow repair is disabled",
        )?;
        let window = db
            .prepare(ORIGINAL_WINDOW_SQL)
            .bind(&target_values(enrollment, target)?)?
            .first::<OriginalWindow>(None)
            .await?
            .ok_or_else(|| invalid("Original committed window is unavailable for repair"))?;
        let members = db.prepare("SELECT m.member_ordinal,m.intake_seq,m.source_pin_sha256_hex,
            i.stream_id,i.receipt_key,i.receipt_sha256_hex,i.batch_task_id,i.materialization_attempt,i.materialization_receipt_sha256_hex
          FROM v2_shadow_window_members m JOIN v2_shadow_intake i USING(intake_seq)
          WHERE m.reservation_id=?1 AND m.member_ordinal>?2 ORDER BY m.member_ordinal LIMIT 256")
            .bind(&[value_string(&target.original_window_reservation_id),value_u64(after_member_ordinal)?])?
            .all().await?.results::<OriginalWindowMember>()?;
        Ok((window, members))
    }

    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct RetainedCiphertext {
        pub(crate) attempt_id: String,
        pub(crate) bucket: String,
        pub(crate) physical_key: String,
        pub(crate) incarnation_id: String,
        pub(crate) r2_etag: String,
        pub(crate) encoded_bytes: u64,
        pub(crate) sha256_hex: String,
    }

    #[derive(Deserialize, Serialize)]
    #[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
    pub(crate) enum ReplacementSource {
        SinkOnly { ciphertext: RetainedCiphertext },
        Reconstruction { source_pin_id: String },
    }

    #[derive(Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct ReplaceAttemptSet {
        pub(crate) current: AttemptSlotRef,
        pub(crate) expected_capability_revision: u64,
        pub(crate) incident_id: String,
        pub(crate) plan_binding_digest_hex: String,
        pub(crate) source: ReplacementSource,
        pub(crate) audit_reason: String,
    }

    // The INSERT trigger advances the slot exactly once and pins the
    // ciphertext for sink-only work. Conditional archive selection causes a
    // constraint failure on stale input, rolling back the whole batch.
    const REPLACE_ATTEMPT_SET_SQL: &str = "WITH exact_slot AS (
      SELECT g.archive_id FROM v2_shadow_generations g JOIN v2_shadow_current_attempt_slots s USING(reservation_id)
      JOIN v2_shadow_attempt_sets a USING(reservation_id,ordinal,revision)
      JOIN v2_shadow_capabilities cap USING(enrollment_id,activation_seq)
      WHERE g.enrollment_id=?1 AND g.reservation_id=?2 AND g.generation_seq=?3 AND g.state='reserved'
        AND s.ordinal=?4 AND s.revision=?5 AND a.plan_binding_digest_hex=?9
        AND cap.wave=2 AND cap.repair_enabled=1 AND cap.revision=?6
        AND ((json_extract(?10,'$.kind')='reconstruction' AND EXISTS(
          SELECT 1 FROM v2_shadow_repair_source_pins pin WHERE pin.pin_id=json_extract(?10,'$.source_pin_id')
            AND pin.retained_until_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)))
          OR EXISTS(
          SELECT 1 FROM v2_shadow_r2_evidence e WHERE e.attempt_id=json_extract(?10,'$.ciphertext.attempt_id')
            AND e.bucket=json_extract(?10,'$.ciphertext.bucket') AND e.physical_key=json_extract(?10,'$.ciphertext.physical_key')
            AND e.incarnation_id=json_extract(?10,'$.ciphertext.incarnation_id') AND e.r2_etag=json_extract(?10,'$.ciphertext.r2_etag')
            AND e.encoded_bytes=json_extract(?10,'$.ciphertext.encoded_bytes') AND e.sha256_hex=json_extract(?10,'$.ciphertext.sha256_hex')))
      )
      INSERT INTO v2_shadow_attempt_sets(archive_id,reservation_id,generation_seq,ordinal,revision,plan_binding_digest_hex,
        kind,incident_id,source_pin_id,retained_cipher_attempt_id,created_at_ms)
      VALUES((SELECT archive_id FROM exact_slot),?2,?3,?4,?5+1,?9,json_extract(?10,'$.kind'),?7,
        json_extract(?10,'$.source_pin_id'),json_extract(?10,'$.ciphertext.attempt_id'),?8)";

    const RELEASE_OLD_ALLOCATIONS_SQL: &str = "INSERT INTO v2_shadow_replacement_releases(reservation_id,ordinal,revision,evidence_sha256_hex,released_at_ms)
      SELECT a.reservation_id,a.ordinal,a.revision,?4,?5 FROM v2_shadow_replacement_capacity a
      WHERE a.reservation_id=?1 AND a.ordinal=?2 AND a.revision<?3
        AND NOT EXISTS(SELECT 1 FROM v2_shadow_replacement_releases r WHERE r.reservation_id=a.reservation_id AND r.ordinal=a.ordinal AND r.revision=a.revision)";

    const RELEASE_OLD_CIPHERTEXT_REFS_SQL: &str =
        "UPDATE v2_shadow_copy_references SET released_at_ms=?4
      WHERE holder_reservation_id=?1 AND kind='retained_ciphertext' AND released_at_ms IS NULL
        AND attempt_id IN (SELECT a.retained_cipher_attempt_id FROM v2_shadow_attempt_sets a
          WHERE a.reservation_id=?1 AND a.ordinal=?2 AND a.revision<?3)
        AND attempt_id IS NOT (SELECT a.retained_cipher_attempt_id FROM v2_shadow_attempt_sets a
          WHERE a.reservation_id=?1 AND a.ordinal=?2 AND a.revision=?3)";

    /// A reconstruction slot can be created while old copies are still
    /// charged. Advancing the slot fences old acceptance and makes those
    /// copies eligible for exact superseded-revision retirement.
    #[allow(
        dead_code,
        reason = "P2-05/P2-06/P2-08/P2-09/P2-11 M2 consume Wave 2 supersession hooks"
    )]
    pub(crate) async fn replace_attempt_set(
        env: &Env,
        db: &D1Database,
        key: &str,
        input: &ReplaceAttemptSet,
    ) -> Result<Value> {
        let slot = &input.current;
        let r = &slot.reservation;
        let op = Operation::new(
            &format!("attempt-set:replace:{}", r.reservation_id),
            key,
            input,
        )?;
        if let Some(replay) = op.replay(db).await? {
            return Ok(replay);
        }
        let cap = repair_capability(env, db, &r.enrollment_id)
            .await?
            .ok_or_else(|| invalid("Shadow repair is disabled"))?;
        common::valid_reason(&input.audit_reason)?;
        let next = slot.next_revision()?;
        require(
            cap.revision == input.expected_capability_revision
                && safe_id(&input.incident_id)
                && digest(&input.plan_binding_digest_hex),
            "Invalid replacement incident, plan or capability revision",
        )?;
        let now = common::now(db).await?;
        let write = db.prepare(REPLACE_ATTEMPT_SET_SQL).bind(&[
            value_string(&r.enrollment_id),
            value_string(&r.reservation_id),
            value_u64(r.generation_seq)?,
            value_string(&slot.ordinal),
            value_u64(slot.revision)?,
            value_u64(cap.revision)?,
            value_string(&input.incident_id),
            value_u64(now)?,
            value_string(&input.plan_binding_digest_hex),
            value_string(&serde_json::to_string(&input.source)?),
        ])?;
        let slot_values = [
            value_string(&r.reservation_id),
            value_string(&slot.ordinal),
            value_u64(next)?,
        ];
        let refs = db.prepare(RELEASE_OLD_CIPHERTEXT_REFS_SQL).bind(&[
            slot_values[0].clone(),
            slot_values[1].clone(),
            slot_values[2].clone(),
            value_u64(now)?,
        ])?;
        let releases = db.prepare(RELEASE_OLD_ALLOCATIONS_SQL).bind(&[
            slot_values[0].clone(),
            slot_values[1].clone(),
            slot_values[2].clone(),
            value_string(op.request_digest()),
            value_u64(now)?,
        ])?;
        op.complete(db, vec![write, refs, releases], "shadow_attempt_set_replaced", &r.reservation_id, &input.audit_reason, now,
            json!({"reservation":r,"ordinal":slot.ordinal,"attempt_set_revision":next,"incident_id":input.incident_id,
                "required_capacity":match input.source {
                    ReplacementSource::SinkOnly { .. } => "retained_ciphertext",
                    ReplacementSource::Reconstruction { .. } => "pending_exact_drain",
                },"new_r2_bytes":0})).await
    }

    #[derive(Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct AllocateReplacement {
        pub(crate) slot: AttemptSlotRef,
        pub(crate) expected_capability_revision: u64,
        pub(crate) expected_capacity_revision: u64,
        pub(crate) audit_reason: String,
    }

    #[derive(Deserialize)]
    struct ReplacementGeometry {
        archive_id: String,
        kind: String,
        planned_stored_bytes: u64,
        max_ordinal_bytes: u64,
        plaintext_bytes: u64,
        ciphertext_bytes: u64,
    }

    const REPLACEMENT_GEOMETRY_SQL: &str = "SELECT g.archive_id,g.kind,g.planned_stored_bytes,g.max_ordinal_bytes,p.plaintext_bytes,p.ciphertext_bytes
      FROM v2_shadow_live_attempt_slots s JOIN v2_shadow_attempt_sets a USING(reservation_id,ordinal,revision)
      JOIN v2_shadow_generations g USING(reservation_id) JOIN v2_shadow_object_plan p USING(reservation_id,ordinal)
      JOIN v2_shadow_capabilities cap USING(enrollment_id,activation_seq)
      JOIN v2_shadow_open_precommit_losses loss ON loss.reservation_id=g.reservation_id AND loss.ordinal=s.ordinal AND loss.incident_id=a.incident_id
      JOIN v2_shadow_repair_source_pins pin ON pin.pin_id=a.source_pin_id
      WHERE g.enrollment_id=?1 AND g.reservation_id=?2 AND g.generation_seq=?3
        AND s.ordinal=?4 AND s.revision=?5 AND a.kind='reconstruction'
        AND cap.wave=2 AND cap.repair_enabled=1 AND cap.revision=?6
        AND pin.retained_until_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
        AND NOT EXISTS(SELECT 1 FROM v2_shadow_occupancy o
          WHERE o.reservation_id=s.reservation_id AND o.ordinal=s.ordinal AND o.attempt_set_revision<s.revision AND o.released_at_ms IS NULL)";

    const ALLOCATE_REPLACEMENT_SQL: &str =
        "INSERT INTO v2_shadow_replacement_capacity(reservation_id,ordinal,revision,
        planned_bytes,expected_capacity_revision,allocated_at_ms)
      SELECT ?2,?4,?5,plaintext_bytes+ciphertext_bytes,?7,?8 FROM eligible";

    #[allow(
        dead_code,
        reason = "P2-05/P2-06/P2-08/P2-09/P2-11 M2 consume Wave 2 supersession hooks"
    )]
    pub(crate) enum ReplacementAllocation {
        Allocated(Value),
        CapacityExhausted,
    }

    /// Allocate only after D1 records exact absence for every superseded
    /// physical copy of this ordinal. The capacity ledger then reserves the
    /// entire new stage/seal pair before either kind of work can start.
    /// Returns `CapacityExhausted` only when exact superseded absence is
    /// already recorded and checked shared/protected/same-sequence capacity
    /// still cannot fit (never on unknown headroom, disabled repair gate, or
    /// stale capacity revision).
    #[allow(
        dead_code,
        reason = "P2-05/P2-06/P2-08/P2-09/P2-11 M2 consume Wave 2 supersession hooks"
    )]
    pub(crate) async fn try_allocate_replacement(
        env: &Env,
        db: &D1Database,
        key: &str,
        input: &AllocateReplacement,
    ) -> Result<ReplacementAllocation> {
        let slot = &input.slot;
        let r = &slot.reservation;
        let op = Operation::new(
            &format!("attempt-set:allocate:{}", r.reservation_id),
            key,
            input,
        )?;
        if let Some(replay) = op.replay(db).await? {
            return Ok(ReplacementAllocation::Allocated(replay));
        }
        let cap = repair_capability(env, db, &r.enrollment_id)
            .await?
            .ok_or_else(|| invalid("Shadow repair is disabled"))?;
        common::valid_reason(&input.audit_reason)?;
        require(
            slot.valid() && slot.revision > 1 && cap.revision == input.expected_capability_revision,
            "Invalid reconstruction slot or capability revision",
        )?;
        let mut values = vec![
            value_string(&r.enrollment_id),
            value_string(&r.reservation_id),
            value_u64(r.generation_seq)?,
            value_string(&slot.ordinal),
            value_u64(slot.revision)?,
            value_u64(cap.revision)?,
        ];
        let p = db
            .prepare(REPLACEMENT_GEOMETRY_SQL)
            .bind(&values)?
            .first::<ReplacementGeometry>(None)
            .await?
            .ok_or_else(|| {
                invalid(
                    "Reconstruction slot is stale or superseded copies still need exact absence",
                )
            })?;
        let capacity = CapacitySnapshot::load(db, &p.archive_id, r.generation_seq).await?;
        require(
            capacity.revision == input.expected_capacity_revision,
            "Stale reconstruction capacity revision",
        )?;
        let lane = if p.kind == "successor_repair" {
            CapacityLane::Successor
        } else {
            CapacityLane::Ordinary
        };
        if capacity
            .try_replacement(
                &r.reservation_id,
                lane,
                p.planned_stored_bytes,
                p.max_ordinal_bytes,
                p.plaintext_bytes,
                cap.capacity_gate(),
            )?
            .is_none()
        {
            return Ok(ReplacementAllocation::CapacityExhausted);
        }
        let now = common::now(db).await?;
        values.extend([value_u64(capacity.revision)?, value_u64(now)?]);
        let sql =
            format!("WITH eligible AS ({REPLACEMENT_GEOMETRY_SQL}) {ALLOCATE_REPLACEMENT_SQL}");
        let write = db.prepare(sql).bind(&values)?;
        let value = op
            .complete_checked(
                db,
                &mut vec![write],
                "shadow_replacement_capacity_allocated",
                &r.reservation_id,
                &input.audit_reason,
                now,
                json!({"reservation":r,"ordinal":slot.ordinal,"attempt_set_revision":slot.revision,
                    "reserved_bytes":p.plaintext_bytes+p.ciphertext_bytes}),
                Some(1),
            )
            .await?;
        Ok(ReplacementAllocation::Allocated(value))
    }

    #[allow(
        dead_code,
        reason = "P2-05/P2-06/P2-08/P2-09/P2-11 M2 consume Wave 2 supersession hooks"
    )]
    pub(crate) async fn allocate_replacement(
        env: &Env,
        db: &D1Database,
        key: &str,
        input: &AllocateReplacement,
    ) -> Result<Value> {
        match try_allocate_replacement(env, db, key, input).await? {
            ReplacementAllocation::Allocated(value) => Ok(value),
            ReplacementAllocation::CapacityExhausted => Err(invalid(
                "Shared, protected or same-sequence shadow capacity exceeded",
            )),
        }
    }

    #[derive(Clone, Debug, Deserialize, Serialize)]
    pub(crate) struct PendingMember {
        pub(crate) intake_seq: u64,
        pub(crate) expected_claim_revision: u64,
        pub(crate) accepted_pair: AcceptedPair,
    }

    #[derive(Deserialize)]
    struct PendingRow {
        intake_seq: u64,
        expected_claim_revision: u64,
        stream_id: String,
        receipt_key: String,
        receipt_sha256_hex: String,
        batch_task_id: String,
        materialization_attempt: u64,
        materialization_receipt_sha256_hex: String,
    }

    /// Read the committed head (including the explicit empty head). A
    /// reserved/abandoned row is never a substitute for this authority.
    pub(crate) async fn head(db: &D1Database, enrollment: &str) -> Result<HeadRef> {
        db.prepare(
            "SELECT h.generation_seq,h.reservation_id,h.checkpoint_sha256 FROM v2_shadow_heads h
          JOIN v2_shadow_enrollments e USING(archive_id) WHERE e.enrollment_id=?1",
        )
        .bind(&[value_string(enrollment)])?
        .first::<HeadRef>(None)
        .await?
        .ok_or_else(|| invalid("Missing committed shadow head"))
    }

    /// Page exact still-pending intake for provider preparation. The
    /// reservation mutation re-checks each returned claim revision/pair.
    pub(crate) async fn pending_members(
        db: &D1Database,
        enrollment: &str,
        after: u64,
        limit: u64,
    ) -> Result<Vec<PendingMember>> {
        require(
            (1..=256).contains(&limit),
            "Invalid pending window page bound",
        )?;
        let rows=db.prepare("SELECT i.intake_seq,c.revision AS expected_claim_revision,i.stream_id,i.receipt_key,i.receipt_sha256_hex,
            i.batch_task_id,i.materialization_attempt,i.materialization_receipt_sha256_hex FROM v2_shadow_intake i
            JOIN v2_shadow_current_claims c USING(intake_seq) WHERE i.enrollment_id=?1 AND i.intake_seq>?2 AND c.state='pending'
            ORDER BY i.intake_seq LIMIT ?3")
            .bind(&[value_string(enrollment),value_u64(after)?,value_u64(limit)?])?.all().await?.results::<PendingRow>()?;
        Ok(rows
            .into_iter()
            .map(|r| PendingMember {
                intake_seq: r.intake_seq,
                expected_claim_revision: r.expected_claim_revision,
                accepted_pair: AcceptedPair {
                    stream_id: r.stream_id,
                    receipt_key: r.receipt_key,
                    receipt_sha256_hex: r.receipt_sha256_hex,
                    batch_task_id: r.batch_task_id,
                    materialization_attempt: r.materialization_attempt,
                    materialization_receipt_sha256_hex: r.materialization_receipt_sha256_hex,
                },
            })
            .collect())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn successor_preserves_original_data_ranges_frames_and_bytes() {
            use carrack_backup_pack::recovery_v2::{
                DataObjectPlanEntry, MemberRange, RecoveryObjectPlanEntry,
            };
            let mut plan = vec![
                ObjectPlanEntry::Data(DataObjectPlanEntry {
                    ordinal: "D0".into(),
                    plaintext_bytes: 1000,
                    plaintext_sha256_hex: "a".repeat(64),
                    wire_version: 4,
                    frame_manifest_digest_hex: "b".repeat(64),
                    member_range: MemberRange {
                        first_member_ordinal: 0,
                        member_count: 3,
                        frozen_manifest_sha256_hex: "c".repeat(64),
                    },
                }),
                ObjectPlanEntry::Recovery(RecoveryObjectPlanEntry {
                    ordinal: "R0".into(),
                    plaintext_bytes: 512,
                    plaintext_sha256_hex: "d".repeat(64),
                    wire_version: 4,
                    frame_manifest_digest_hex: "e".repeat(64),
                    frozen_manifest_sha256_hex: "f".repeat(64),
                }),
            ];
            let original = DataObjectPlan::from_full_plan(&plan).unwrap();
            assert!(checked_successor_plan(&original, &plan).is_ok());
            let ObjectPlanEntry::Recovery(recovery) = &mut plan[1] else {
                panic!("expected recovery entry")
            };
            recovery.plaintext_sha256_hex = "1".repeat(64);
            assert!(checked_successor_plan(&original, &plan).is_ok());
            for mutate in [
                |data: &mut DataObjectPlanEntry| data.member_range.member_count += 1,
                |data: &mut DataObjectPlanEntry| data.plaintext_bytes += 1,
                |data: &mut DataObjectPlanEntry| data.frame_manifest_digest_hex = "2".repeat(64),
            ] {
                let mut changed = plan.clone();
                let ObjectPlanEntry::Data(data) = &mut changed[0] else {
                    panic!("expected data entry")
                };
                mutate(data);
                assert!(checked_successor_plan(&original, &changed).is_err());
            }
        }

        #[test]
        fn frozen_pin_binds_exact_pair_and_does_not_include_claim_revision() {
            let mut w = FrozenWindow {
                source_manifest_sha256_hex: "a".repeat(64),
                source_pin_sha256_hex: String::new(),
                layout_spec_ref: "layout".into(),
                encoder_revision: "zstd/1.5.7/level-3/window-log-23/member-codes-v1".into(),
                retained_until_ms: 1000,
                members: vec![WindowMember {
                    intake_seq: 1,
                    expected_claim_revision: 0,
                    accepted_pair: AcceptedPair {
                        stream_id: "stream".into(),
                        receipt_key: "receipt".into(),
                        receipt_sha256_hex: "b".repeat(64),
                        batch_task_id: "task".into(),
                        materialization_attempt: 1,
                        materialization_receipt_sha256_hex: "c".repeat(64),
                    },
                    source_pin_sha256_hex: "d".repeat(64),
                }],
            };
            w.source_pin_sha256_hex = w.pin_digest().unwrap();
            assert!(w.valid(1).unwrap());
            w.members[0].expected_claim_revision = 2;
            assert!(w.valid(1).unwrap());
            w.members[0].accepted_pair.materialization_attempt = 2;
            assert!(!w.valid(1).unwrap());
            assert!(!w.valid(1000).unwrap());
        }
    }
}
