//! Post-commit metadata publication and independent head anchoring.
//! These internal interfaces are consumed by the finite P2-08 orchestrator,
//! P2-07 scrub lane, and P2-11 integration; no public route is enabled here.

#![allow(
    dead_code,
    reason = "P2-07/P2-08/P2-11 wire finite shadow marker and anchor work"
)]

use base64::{Engine as _, engine::general_purpose::STANDARD};
use carrack_backup_pack::{
    carrenc1_encoded_bytes,
    recovery_v2::{
        ZERO_SHA256, canonical_json_bytes, decode_canonical_base64, parse_canonical_json,
        sha256_bytes,
        shadow::{
            ActivationBinding, COMMIT_MARKER_SCHEMA, CommitMarker, CommittedAuthority, CustodyPin,
            HEAD_ANCHOR_SCHEMA, HeadAnchor, HeadRef, MAX_CHAIN_GENERATIONS, MarkerCommitment,
            ObjectLocator, RecoveryHistory, RepairedChainBinding, RetainedMarker,
            SignedCommitMarker, SignedCustodyReceipt, SignedHeadAnchor, SignedHistoricalRepairLink,
            VerifiedWindow, WindowIdentity, fresh, resolve_windows, retained_metadata_digest,
            validate_custody_pins,
        },
    },
};
use carrack_cf_data_plane::{
    attempt_grant::{
        AttemptGrantPayload, SignedAttemptGrant, SinkScrubMode,
        shadow::{Content, Plan, Work},
    },
    sink_scrub_receipt::{SignedShadowVerificationReceipt, SinkScrubOutcome},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use worker::{
    Env, Result,
    d1::{D1Database, D1PreparedStatement},
};

use crate::{
    cf_v2_phase1_common::{
        invalid,
        shadow::{
            self as common, Operation, ReservationRef, canonical, canonical_digest, require,
            safe_id,
        },
    },
    cf_v2_phase1_generation::shadow as generations,
    dataset_policy_support::{value_string, value_u64},
};

const SIGN_TTL_MS: u64 = 60_000;

const ANCHOR_INTENT_CAS_SQL: &str = "INSERT INTO v2_shadow_dispatch_outbox(enrollment_id,operation_id,kind,request_sha256_hex,reservation_id,ordinal,attempt_set_revision,intent_json,created_at_ms,deadline_ms)
      SELECT ?1,?2,'anchor',?3,?4,NULL,NULL,?5,?6,?7
      WHERE EXISTS(SELECT 1 FROM v2_shadow_heads h JOIN v2_shadow_enrollments e USING(archive_id)
        WHERE e.enrollment_id=?1 AND h.reservation_id=?4 AND h.generation_seq=?8 AND h.checkpoint_sha256=?9)
      AND ?10=1+COALESCE((SELECT max(anchor_revision) FROM v2_shadow_head_anchors WHERE enrollment_id=?1),0)
      AND (?10=1 OR EXISTS(SELECT 1 FROM v2_shadow_anchored_heads h WHERE h.enrollment_id=?1 AND h.anchor_revision=?10-1 AND h.anchor_sha256_hex=?11))
      AND NOT EXISTS(SELECT 1 FROM v2_shadow_dispatch_outbox o WHERE o.enrollment_id=?1 AND o.kind='anchor'
          AND json_extract(o.intent_json,'$.schema')='carrack-v2-shadow-head-anchor/v1'
          AND json_extract(o.intent_json,'$.anchor_revision')=?10 AND o.deadline_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))";

fn pack_error(_: carrack_backup_pack::PackError) -> worker::Error {
    invalid("Invalid signed shadow marker or anchor graph")
}

struct CommittedMarkerAuthority {
    authority: CommittedAuthority,
    repair: Option<SignedHistoricalRepairLink>,
}

async fn committed(db: &D1Database, r: &ReservationRef) -> Result<CommittedMarkerAuthority> {
    let (a, repair) = if let Some(a) = generations::committed_authority(db, r).await? {
        (a, None)
    } else {
        let successor = generations::committed_successor_authority(db, r)
            .await?
            .ok_or_else(|| invalid("Exact committed shadow authority required"))?;
        (successor.generation, Some(successor.signed_link))
    };
    // Shared pack DTO has the exact P2-03 canonical field order. This
    // checks the wire at the boundary, including the frozen proof digest.
    let bytes = canonical(&a)?;
    let authority: CommittedAuthority = parse_canonical_json(&bytes).map_err(pack_error)?;
    authority
        .verify(&authority.scope(), &authority.verifying_key_b64)
        .map_err(pack_error)?;
    Ok(CommittedMarkerAuthority { authority, repair })
}

/// P2-08 persists its exact unsigned digest in the finite marker-sign side
/// spec (`kind=marker`, no object ordinal). A signer never gets raw keys
/// from D1. It reconstructs the same payload from committed authority.
pub(crate) async fn marker_sign_intent(
    db: &D1Database,
    reservation: &ReservationRef,
    marker_key_id: &str,
) -> Result<CommitMarker> {
    let CommittedMarkerAuthority { authority, repair } = committed(db, reservation).await?;
    let scope = authority.scope();
    let marker = CommitMarker {
        schema: COMMIT_MARKER_SCHEMA.into(),
        scope_sha256_hex: scope.digest().map_err(pack_error)?,
        marker_key_id: marker_key_id.into(),
        authority,
        repair,
    };
    marker
        .verify(&scope, &marker.authority.verifying_key_b64)
        .map_err(pack_error)?;
    Ok(marker)
}

/// Exact accepted finite signing work result, not an arbitrary signature
/// uploaded by an operator. Task authorizes the canonical unsigned digest;
/// accepted result binds the canonical whole signed envelope digest.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SignResultBinding {
    pub(crate) task_id: String,
    pub(crate) attempt: u64,
}

const SIGN_RESULT_SQL: &str = "SELECT 1 AS allowed FROM v2_shadow_task_specs s
 JOIN v2_shadow_work_results r USING(task_id)
 JOIN v2_shadow_task_lease_bindings l ON l.task_id=r.task_id AND l.attempt=r.attempt
 WHERE s.task_id=?1 AND r.attempt=?2 AND s.enrollment_id=?3 AND s.reservation_id=?4
 AND s.kind=?5 AND s.ordinal IS NULL AND s.plan_binding_digest_hex=?6
 AND l.side_spec_sha256_hex=s.side_spec_sha256_hex AND r.disposition='accepted'
 AND r.result_digest_hex=?7";

async fn signed_task_accepted(
    db: &D1Database,
    task: &SignResultBinding,
    r: &ReservationRef,
    kind: &str,
    intent_sha: &str,
    signed_sha: &str,
) -> Result<()> {
    require(
        safe_id(&task.task_id) && task.attempt > 0,
        "Invalid finite signing work identity",
    )?;
    require(
        db.prepare(SIGN_RESULT_SQL)
            .bind(&[
                value_string(&task.task_id),
                value_u64(task.attempt)?,
                value_string(&r.enrollment_id),
                value_string(&r.reservation_id),
                value_string(kind),
                value_string(intent_sha),
                value_string(signed_sha),
            ])?
            .first::<u64>(Some("allowed"))
            .await?
            .is_some(),
        "Exact accepted finite signing task required",
    )
}

#[derive(Clone, Debug, Deserialize)]
struct MarkerPlanRow {
    marker_sha256_hex: String,
    plaintext_bytes: u64,
    ciphertext_bytes: u64,
    key_id: String,
    signer_key_id: String,
    signature_b64: String,
}

async fn marker_plan(db: &D1Database, reservation: &str) -> Result<Option<MarkerPlanRow>> {
    db.prepare("SELECT marker_sha256_hex,plaintext_bytes,ciphertext_bytes,key_id,signer_key_id,signature_b64
       FROM v2_shadow_marker_plans WHERE reservation_id=?1")
        .bind(&[value_string(reservation)])?.first(None).await
}

/// Freeze one exact immutable signed marker after the accepted commit CAS
/// and finite archive signing task. D1 marker intent and escrow guards
/// repeat the exact authority checks. Never publish a prepared checkpoint.
pub(crate) async fn freeze_marker_plan(
    db: &D1Database,
    key: &str,
    reservation: &ReservationRef,
    signed: &SignedCommitMarker,
    task: &SignResultBinding,
    audit_reason: &str,
) -> Result<Value> {
    let op = Operation::new(
        &format!("marker:plan:{}", reservation.reservation_id),
        key,
        &(reservation, signed, task, audit_reason),
    )?;
    if let Some(replay) = op.replay(db).await? {
        return Ok(replay);
    }
    let expected = marker_sign_intent(db, reservation, &signed.marker.marker_key_id).await?;
    require(
        expected == signed.marker,
        "Signed marker differs from committed intent",
    )?;
    signed
        .verify(
            &expected.authority.scope(),
            &expected.authority.verifying_key_b64,
        )
        .map_err(pack_error)?;
    let bytes = signed.canonical_bytes().map_err(pack_error)?;
    let digest = canonical_digest(signed)?;
    let plaintext_bytes = bytes.len() as u64;
    let ciphertext_bytes = carrenc1_encoded_bytes(plaintext_bytes).map_err(pack_error)?;
    signed_task_accepted(
        db,
        task,
        reservation,
        "marker",
        &canonical_digest(&expected)?,
        &digest,
    )
    .await?;
    let now = common::now(db).await?;
    let write=db.prepare("INSERT INTO v2_shadow_marker_plans(reservation_id,schema_id,marker_sha256_hex,plaintext_bytes,ciphertext_bytes,key_id,signer_key_id,signature_b64,frozen_at_ms)
        VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)")
        .bind(&[value_string(&reservation.reservation_id),value_string(COMMIT_MARKER_SCHEMA),value_string(&digest),
            value_u64(plaintext_bytes)?,value_u64(ciphertext_bytes)?,value_string(&expected.marker_key_id),
            value_string(&expected.authority.signer_key_id),value_string(&signed.signature_b64),value_u64(now)?])?;
    op.complete_checked(db, &mut vec![write], "shadow_marker_plan_frozen", &reservation.reservation_id, audit_reason, now,
        json!({"marker_sha256_hex":digest,"plaintext_bytes":plaintext_bytes,"ciphertext_bytes":ciphertext_bytes}),Some(1)).await
}

/// Reconstruct the *exact* signed metadata bytes and typed P2-05 plan for
/// stage/seal/copy. Immutable signature plus committed graph means no
/// mutable filename lookup, no new signature or key on retries.
pub(crate) async fn frozen_marker(
    db: &D1Database,
    reservation: &ReservationRef,
) -> Result<(SignedCommitMarker, Plan)> {
    let p = marker_plan(db, &reservation.reservation_id)
        .await?
        .ok_or_else(|| invalid("Shadow marker signing is pending"))?;
    let marker = marker_sign_intent(db, reservation, &p.key_id).await?;
    let signed = SignedCommitMarker {
        marker,
        signature_b64: p.signature_b64,
    };
    signed
        .verify(
            &signed.marker.authority.scope(),
            &signed.marker.authority.verifying_key_b64,
        )
        .map_err(pack_error)?;
    require(
        canonical_digest(&signed)? == p.marker_sha256_hex
            && signed.canonical_bytes().map_err(pack_error)?.len() as u64 == p.plaintext_bytes
            && carrenc1_encoded_bytes(p.plaintext_bytes).map_err(pack_error)? == p.ciphertext_bytes
            && signed.marker.authority.signer_key_id == p.signer_key_id,
        "Frozen marker bytes drifted",
    )?;
    let plan = Plan {
        ordinal: "marker".into(),
        plaintext_bytes: p.plaintext_bytes,
        ciphertext_bytes: p.ciphertext_bytes,
        plaintext_sha256_hex: p.marker_sha256_hex.clone(),
        plan_binding_digest_hex: p.marker_sha256_hex,
        content: Content::Marker {
            schema: COMMIT_MARKER_SCHEMA.into(),
            commit_attestation_sha256_hex: signed
                .marker
                .authority
                .commit_attestation_sha256_hex
                .clone(),
        },
    };
    Ok((signed, plan))
}

const INITIAL_MARKER_VERIFICATION_SQL: &str = "INSERT INTO v2_shadow_marker_verifications(verification_id,reservation_id,provider_file_id,head_revision_id,encoded_bytes,cipher_sha256_hex,grant_revision,verified_at_ms,receipt_sha256_hex)
    SELECT ?1,e.reservation_id,e.provider_file_id,e.head_revision_id,e.encoded_bytes,e.cipher_sha256_hex,e.grant_revision,e.verified_at_ms,e.receipt_sha256_hex
    FROM v2_shadow_marker_evidence e JOIN v2_shadow_generations g USING(reservation_id)
    WHERE e.reservation_id=?2 AND g.enrollment_id=?3 AND g.generation_seq=?4 AND g.kind IN ('ordinary','successor_repair')
      AND e.verified_at_ms<=?5 AND e.verified_at_ms+60000>=?5
      AND NOT EXISTS(SELECT 1 FROM v2_shadow_marker_verifications v WHERE v.reservation_id=e.reservation_id AND v.receipt_sha256_hex=e.receipt_sha256_hex)";

/// P2-05 accepts the typed independently verified marker copy and D1
/// inserts its scrub schedule. Record the same exact initial verification
/// while fresh; if its response is delayed, require a new exact scrub.
pub(crate) async fn record_initial_verification(
    db: &D1Database,
    key: &str,
    reservation: &ReservationRef,
    audit_reason: &str,
) -> Result<Value> {
    let op = Operation::new(
        &format!("marker:verify:{}", reservation.reservation_id),
        key,
        &(reservation, audit_reason),
    )?;
    if let Some(replay) = op.replay(db).await? {
        return Ok(replay);
    }
    let now = common::now(db).await?;
    let id = format!("marker-verification-{}", op.id());
    let write = db.prepare(INITIAL_MARKER_VERIFICATION_SQL).bind(&[
        value_string(&id),
        value_string(&reservation.reservation_id),
        value_string(&reservation.enrollment_id),
        value_u64(reservation.generation_seq)?,
        value_u64(now)?,
    ])?;
    op.complete_checked(
        db,
        &mut vec![write],
        "shadow_marker_verified",
        &reservation.reservation_id,
        audit_reason,
        now,
        json!({"verification_id":id}),
        Some(1),
    )
    .await
}

/// P2-07 hook: validate a typed, live, full marker scrub BEFORE the schedule
/// advances. Append this statement AFTER the accepted scrub result in the
/// same D1 batch. Missing/mismatch/unknown/expired receipts never refresh
/// anchor authority. Grant revision below is the credential revision,
/// distinct from the schedule/execution revision.
pub(crate) async fn marker_reverification_statement(
    db: &D1Database,
    env: &Env,
    signed: &SignedAttemptGrant,
    receipt: &SignedShadowVerificationReceipt,
    now: u64,
) -> Result<D1PreparedStatement> {
    let AttemptGrantPayload::Shadow { grant } = &signed.payload else {
        return Err(invalid("Exact marker read capability required"));
    };
    let Work::Scrub {
        mode: SinkScrubMode::Full,
        ..
    } = grant.work
    else {
        return Err(invalid("Full marker verification required"));
    };
    require(
        grant.is_marker() && receipt.outcome == SinkScrubOutcome::Ok,
        "Only successful exact marker scrub can refresh anchor",
    )?;
    crate::cf_data_plane_ops_routes::shadow::validate_read_receipt(db, env, signed, receipt, now)
        .await?;
    let digest = canonical_digest(receipt)?;
    db.prepare("INSERT INTO v2_shadow_marker_verifications
        SELECT x.scrub_id,e.reservation_id,e.provider_file_id,e.head_revision_id,e.encoded_bytes,e.cipher_sha256_hex,x.grant_revision,?4,r.receipt_sha256_hex
        FROM v2_shadow_scrub_executions x JOIN v2_shadow_scrub_results r USING(scrub_id)
        JOIN v2_shadow_marker_evidence e USING(reservation_id)
        WHERE x.scrub_id=?1 AND x.reservation_id=?2 AND x.ordinal='marker' AND x.mode='full'
          AND r.outcome='verified' AND r.receipt_sha256_hex=?3 AND x.copy_attempt_id=e.copy_attempt_id
          AND x.provider_file_id=e.provider_file_id AND x.head_revision_id=e.head_revision_id
          AND x.issued_at_ms<=?4 AND x.expires_at_ms>?4")
        .bind(&[value_string(&receipt.verification_id),value_string(&grant.scope.reservation_id),value_string(&digest),
            value_u64(receipt.verified_at_ms)?])
}

/// Exact immutable policy activation projection; never copy current layout
/// or destination fields onto an older committed generation.
#[derive(Deserialize)]
struct ActivationRow {
    activation_seq: u64,
    policy_content_digest_hex: String,
    approved_destinations_digest_hex: String,
    layout_spec_ref: String,
    sink_id: String,
    account_id: String,
    endpoint_generation: String,
    drive_id: String,
    root_folder_id: String,
    object_prefix: String,
}

impl From<ActivationRow> for ActivationBinding {
    fn from(row: ActivationRow) -> Self {
        Self {
            activation_seq: row.activation_seq,
            policy_content_digest_hex: row.policy_content_digest_hex,
            approved_destinations_digest_hex: row.approved_destinations_digest_hex,
            layout_spec_ref: row.layout_spec_ref,
            sink: carrack_backup_pack::recovery_v2::RestoreSinkPin {
                sink_id: row.sink_id,
                account_id: row.account_id,
                endpoint_generation: row.endpoint_generation,
                drive_id: row.drive_id,
                root_folder_id: row.root_folder_id,
                object_prefix: row.object_prefix,
            },
        }
    }
}

const ACTIVATION_HISTORY_SQL:&str="SELECT activation_seq,policy_content_digest_hex,approved_destinations_digest_hex,
  CASE WHEN json_type(compiled_policy_json,'$.spec.layout_spec_ref')='text'
       THEN json_extract(compiled_policy_json,'$.spec.layout_spec_ref') END AS layout_spec_ref,
  sink_id,account_id,endpoint_generation,drive_id,root_folder_id,object_prefix
  FROM v2_shadow_policy_activations WHERE enrollment_id=?1 AND activation_seq>?2 AND activation_seq<=?3
  ORDER BY activation_seq LIMIT 256";

/// Control projection through the exact committed head activation. The
/// finite signer/custody tasks independently pin these approved rows;
/// later re-activations cannot change an older snapshot's digest.
pub(crate) async fn recovery_history(
    db: &D1Database,
    authority: &CommittedAuthority,
) -> Result<RecoveryHistory> {
    let scope = authority.scope();
    require(
        (1..=MAX_CHAIN_GENERATIONS as u64).contains(&scope.activation_seq),
        "Shadow activation history exceeds finite bound",
    )?;
    let mut activations = Vec::new();
    while (activations.len() as u64) < scope.activation_seq {
        let page = db
            .prepare(ACTIVATION_HISTORY_SQL)
            .bind(&[
                value_string(&scope.enrollment_id),
                value_u64(activations.len() as u64)?,
                value_u64(scope.activation_seq)?,
            ])?
            .all()
            .await?
            .results::<ActivationRow>()?;
        require(
            !page.is_empty(),
            "Missing immutable shadow activation history",
        )?;
        for row in page {
            require(
                row.activation_seq == activations.len() as u64 + 1,
                "Shadow activation history gap",
            )?;
            activations.push(row.into());
        }
    }
    history_for_authority(authority, activations)
}

fn history_for_authority(
    authority: &CommittedAuthority,
    activations: Vec<ActivationBinding>,
) -> Result<RecoveryHistory> {
    let scope = authority.scope();
    let history = RecoveryHistory {
        enrollment: scope.enrollment(),
        activations,
    };
    history.validate().map_err(pack_error)?;
    require(
        history
            .scope_for(scope.activation_seq)
            .map_err(pack_error)?
            == scope,
        "Head authority differs from immutable policy activation",
    )?;
    Ok(history)
}

#[derive(Clone, Debug, Deserialize)]
struct ChainRow {
    generation_seq: u64,
    reservation_id: String,
    predecessor_reservation_id: Option<String>,
    predecessor_checkpoint_sha256: String,
    reserved_checkpoint_sha256: String,
    activation_seq: u64,
    kind: String,
    proof_id: String,
    logical_membership_root_sha256: String,
    namespace_root_sha256: String,
    signed_link_b64: Option<String>,
    signed_link_sha256_hex: Option<String>,
    marker_sha256_hex: String,
    key_id: String,
    copy_attempt_id: String,
    provider_file_id: String,
    head_revision_id: String,
    parent_id: String,
    object_name: String,
    encoded_bytes: u64,
    cipher_sha256_hex: String,
}

impl ChainRow {
    fn export_link(
        &self,
        signed: SignedCommitMarker,
        history: &RecoveryHistory,
        key: &str,
    ) -> Result<RetainedMarker> {
        let a = &signed.marker.authority;
        require(
            a.head() == self.head()
                && a.activation_seq == self.activation_seq
                && a.proof_id == self.proof_id
                && a.source_manifest_sha256_hex == self.logical_membership_root_sha256
                && a.namespace_root_sha256 == self.namespace_root_sha256
                && self.repair_link(history, key)? == signed.marker.repair,
            "Retained marker differs from immutable commit and repair evidence",
        )?;
        let link = RetainedMarker {
            signed,
            commitment: self.commitment(history)?,
        };
        VerifiedWindow::verify(
            link.clone(),
            &history.scope_for(self.activation_seq).map_err(pack_error)?,
            key,
        )
        .map_err(pack_error)?;
        Ok(link)
    }

    fn repair_link(
        &self,
        history: &RecoveryHistory,
        key: &str,
    ) -> Result<Option<SignedHistoricalRepairLink>> {
        match (
            &*self.kind,
            &self.signed_link_b64,
            &self.signed_link_sha256_hex,
        ) {
            ("ordinary", None, None) => Ok(None),
            ("successor_repair", Some(b64), Some(digest)) => {
                let bytes = decode_canonical_base64(b64).map_err(pack_error)?;
                require(
                    sha256_bytes(&bytes) == *digest,
                    "Stored shadow repair link digest differs",
                )?;
                let link: SignedHistoricalRepairLink =
                    parse_canonical_json(&bytes).map_err(pack_error)?;
                link.verify_successor(
                    &history.scope_for(self.activation_seq).map_err(pack_error)?,
                    key,
                    &self.head(),
                )
                .map_err(pack_error)?;
                Ok(Some(link))
            }
            _ => Err(invalid(
                "Shadow commit kind differs from immutable repair evidence",
            )),
        }
    }

    fn identity(&self) -> WindowIdentity<'_> {
        WindowIdentity {
            reservation_id: &self.reservation_id,
            checkpoint_sha256_hex: &self.reserved_checkpoint_sha256,
            proof_id: &self.proof_id,
            membership_root_sha256_hex: &self.logical_membership_root_sha256,
            namespace_root_sha256_hex: &self.namespace_root_sha256,
        }
    }

    fn commitment(&self, history: &RecoveryHistory) -> Result<MarkerCommitment> {
        let scope = history.scope_for(self.activation_seq).map_err(pack_error)?;
        let locator = ObjectLocator {
            drive_id: scope.sink.drive_id.clone(),
            parent_id: self.parent_id.clone(),
            provider_file_id: self.provider_file_id.clone(),
            head_revision_id: self.head_revision_id.clone(),
            object_name: self.object_name.clone(),
            encoded_bytes: self.encoded_bytes,
            cipher_sha256_hex: self.cipher_sha256_hex.clone(),
        };
        locator.validate(&scope).map_err(pack_error)?;
        let head = self.head();
        require(
            self.object_name
                == MarkerCommitment::expected_name(&scope, &head, &self.copy_attempt_id),
            "Shadow marker chain scope mismatch",
        )?;
        Ok(MarkerCommitment {
            attempt_id: self.copy_attempt_id.clone(),
            marker_sha256_hex: self.marker_sha256_hex.clone(),
            locator,
        })
    }
    fn verify_successor(
        &self,
        history: &RecoveryHistory,
        previous: &HeadRef,
        previous_activation: u64,
    ) -> Result<MarkerCommitment> {
        require(
            self.generation_seq == previous.generation_seq + 1
                && self.activation_seq >= previous_activation
                && self.predecessor_reservation_id == previous.reservation_id
                && self.predecessor_checkpoint_sha256 == previous.checkpoint_sha256,
            "Shadow marker chain gap/fork or activation rollback",
        )?;
        self.commitment(history)
    }

    fn head(&self) -> HeadRef {
        HeadRef {
            generation_seq: self.generation_seq,
            reservation_id: Some(self.reservation_id.clone()),
            checkpoint_sha256: self.reserved_checkpoint_sha256.clone(),
        }
    }
}

struct ChainCatalog {
    rows: Vec<ChainRow>,
    commitments: Vec<MarkerCommitment>,
    repaired_chain: Option<RepairedChainBinding>,
}

impl ChainCatalog {
    fn new(rows: Vec<ChainRow>, history: &RecoveryHistory, key: &str) -> Result<Self> {
        let links = rows
            .iter()
            .map(|row| row.repair_link(history, key))
            .collect::<Result<Vec<_>>>()?;
        let repaired_chain = resolve_windows(
            rows.iter()
                .zip(&links)
                .map(|(row, link)| (row.identity(), link.as_ref())),
        )
        .map_err(pack_error)?
        .repaired_chain;
        let commitments = rows
            .iter()
            .map(|row| row.commitment(history))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            rows,
            commitments,
            repaired_chain,
        })
    }

    fn matches_anchor(&self, anchor: &HeadAnchor) -> Result<()> {
        let last = self
            .rows
            .last()
            .ok_or_else(|| invalid("Missing committed head marker"))?;
        require(
            self.commitments.last() == Some(&anchor.marker)
                && anchor.marker_key_id == last.key_id
                && anchor.repaired_chain == self.repaired_chain
                && anchor.retained_metadata_sha256_hex
                    == retained_metadata_digest(&self.commitments).map_err(pack_error)?,
            "Shadow anchor differs from immutable marker and repair chain evidence",
        )
    }
}

const COMMITTED_CHAIN_SQL: &str = "SELECT g.generation_seq,g.reservation_id,g.predecessor_reservation_id,g.predecessor_checkpoint_sha256,g.reserved_checkpoint_sha256,g.activation_seq,g.kind,
    proof.proof_id,g.logical_membership_root_sha256,g.namespace_root_sha256,l.signed_link_b64,l.signed_link_sha256_hex,
    p.marker_sha256_hex,p.key_id,e.copy_attempt_id,e.provider_file_id,e.head_revision_id,e.parent_id,e.object_name,e.encoded_bytes,e.cipher_sha256_hex
    FROM v2_shadow_generations g JOIN v2_shadow_marker_plans p USING(reservation_id)
    JOIN v2_shadow_marker_evidence e USING(reservation_id)
    JOIN v2_shadow_proofs proof ON proof.reservation_id=g.reservation_id AND proof.checkpoint_sha256_hex=g.reserved_checkpoint_sha256 AND proof.namespace_root_sha256_hex=g.namespace_root_sha256
    LEFT JOIN v2_shadow_supersession_links l ON l.successor_reservation_id=g.reservation_id AND l.successor_proof_id=proof.proof_id AND l.incident_id=g.repair_incident_id
    JOIN v2_shadow_policy_activations a ON a.enrollment_id=g.enrollment_id AND a.activation_seq=g.activation_seq
     AND e.sink_id=a.sink_id AND e.account_id=a.account_id AND e.endpoint_generation=a.endpoint_generation AND e.parent_id=a.root_folder_id
    WHERE g.enrollment_id=?1 AND g.archive_id=?2 AND g.state='committed' AND g.generation_seq>?3 AND g.generation_seq<=?4
    ORDER BY g.generation_seq LIMIT 256";

/// Exact commitments of the entire retained chain, in bounded immutable
/// D1 pages. Custodians independently verify the signed bytes against these
/// commitments before acknowledging export. No dataset bodies enter Control.
async fn committed_chain(
    db: &D1Database,
    history: &RecoveryHistory,
    head: &HeadRef,
    key: &str,
) -> Result<ChainCatalog> {
    require(
        (1..=MAX_CHAIN_GENERATIONS as u64).contains(&head.generation_seq),
        "Shadow chain exceeds finite evidence bound",
    )?;
    let mut rows = Vec::new();
    let mut previous = HeadRef::genesis();
    let mut previous_activation = 0;
    while previous.generation_seq < head.generation_seq {
        let page = db
            .prepare(COMMITTED_CHAIN_SQL)
            .bind(&[
                value_string(&history.enrollment.enrollment_id),
                value_string(&history.enrollment.archive_id),
                value_u64(previous.generation_seq)?,
                value_u64(head.generation_seq)?,
            ])?
            .all()
            .await?
            .results::<ChainRow>()?;
        require(
            !page.is_empty(),
            "Missing verified shadow marker chain link",
        )?;
        for row in page {
            row.verify_successor(history, &previous, previous_activation)?;
            previous_activation = row.activation_seq;
            previous = row.head();
            rows.push(row);
        }
    }
    require(
        previous == *head,
        "Shadow marker chain does not bind requested head",
    )?;
    ChainCatalog::new(rows, history, key)
}

/// Recheck the complete immutable projection used in a pending signed
/// intent (and in pages of custody export). Do not trust an independently
/// signed anchor to choose a locator or retained root different from D1.
async fn verify_anchor_catalog(
    db: &D1Database,
    a: &HeadAnchor,
    authority: &CommittedAuthority,
    history: &RecoveryHistory,
) -> Result<ChainCatalog> {
    require(
        authority.head() == a.head
            && a.activation_seq == authority.activation_seq
            && a.policy_content_digest_hex == authority.policy_content_digest_hex
            && a.activation_history_sha256_hex
                == history
                    .digest_through(a.activation_seq)
                    .map_err(pack_error)?
            && a.commit_attestation_sha256_hex == authority.commit_attestation_sha256_hex
            && a.key_id_set_digest_hex == authority.key_id_set_digest_hex
            && a.signer_key_id == authority.signer_key_id,
        "Shadow anchor differs from exact committed authority",
    )?;
    let catalog = committed_chain(db, history, &a.head, &authority.verifying_key_b64).await?;
    catalog.matches_anchor(a)?;
    let last = catalog
        .rows
        .last()
        .ok_or_else(|| invalid("Missing committed head marker"))?;
    let verified=db.prepare("SELECT 1 AS allowed FROM v2_shadow_marker_verifications
        WHERE verification_id=?1 AND reservation_id=?2 AND provider_file_id=?3 AND head_revision_id=?4
          AND encoded_bytes=?5 AND cipher_sha256_hex=?6 AND verified_at_ms=?7")
        .bind(&[
            value_string(&a.marker_verification_id),value_string(&last.reservation_id),
            value_string(&a.marker.locator.provider_file_id),value_string(&a.marker.locator.head_revision_id),
            value_u64(a.marker.locator.encoded_bytes)?,value_string(&a.marker.locator.cipher_sha256_hex),
            value_u64(a.marker_verified_at_ms)?,
        ])?.first::<u64>(Some("allowed")).await?.is_some();
    require(
        verified,
        "Shadow anchor marker verification differs from exact accepted revision/time",
    )?;
    Ok(catalog)
}

#[derive(Clone, Debug, Deserialize)]
struct AnchorRow {
    reservation_id: String,
    generation_seq: u64,
    anchor_revision: u64,
    anchor_sha256_hex: String,
    signed_anchor_b64: String,
    retained_metadata_sha256_hex: String,
}

impl AnchorRow {
    fn reservation(&self, enrollment: &str) -> ReservationRef {
        ReservationRef {
            enrollment_id: enrollment.into(),
            reservation_id: self.reservation_id.clone(),
            generation_seq: self.generation_seq,
        }
    }

    fn signed(&self, history: &RecoveryHistory, key: &str) -> Result<SignedHeadAnchor> {
        let signed: SignedHeadAnchor = parse_canonical_json(
            &decode_canonical_base64(&self.signed_anchor_b64).map_err(pack_error)?,
        )
        .map_err(pack_error)?;
        signed.verify(history, key).map_err(pack_error)?;
        require(
            signed.anchor.anchor_revision == self.anchor_revision
                && signed.anchor.head.generation_seq == self.generation_seq
                && signed.anchor.head.reservation_id.as_ref() == Some(&self.reservation_id)
                && signed.digest().map_err(pack_error)? == self.anchor_sha256_hex
                && signed.anchor.retained_metadata_sha256_hex == self.retained_metadata_sha256_hex,
            "D1 signed anchor carrier drift",
        )?;
        Ok(signed)
    }
}

async fn latest_anchor(db: &D1Database, enrollment: &str) -> Result<Option<AnchorRow>> {
    db.prepare("SELECT a.reservation_id,a.generation_seq,a.anchor_revision,a.anchor_sha256_hex,a.signed_anchor_b64,a.retained_metadata_sha256_hex
        FROM v2_shadow_head_anchors a
        WHERE a.enrollment_id=?1 ORDER BY a.anchor_revision DESC LIMIT 1")
      .bind(&[value_string(enrollment)])?.first(None).await
}

#[derive(Deserialize)]
struct EnrollmentHead {
    generation_seq: u64,
    reservation_id: Option<String>,
    checkpoint_sha256: String,
    custody_domain_a: String,
    custody_domain_b: String,
    custody_signer_a: String,
    custody_signer_b: String,
}

impl EnrollmentHead {
    fn custody(&self) -> [CustodyPin; 2] {
        [
            CustodyPin {
                domain: self.custody_domain_a.clone(),
                signer: self.custody_signer_a.clone(),
            },
            CustodyPin {
                domain: self.custody_domain_b.clone(),
                signer: self.custody_signer_b.clone(),
            },
        ]
    }
    fn head(&self) -> HeadRef {
        HeadRef {
            generation_seq: self.generation_seq,
            reservation_id: self.reservation_id.clone(),
            checkpoint_sha256: self.checkpoint_sha256.clone(),
        }
    }
}

const ENROLLMENT_HEAD_SQL: &str = "SELECT h.generation_seq,h.reservation_id,h.checkpoint_sha256,e.custody_domain_a,e.custody_domain_b,e.custody_signer_a,e.custody_signer_b
        FROM v2_shadow_enrollments e JOIN v2_shadow_heads h USING(archive_id)
        JOIN v2_shadow_capabilities c USING(enrollment_id) WHERE e.enrollment_id=?1";

async fn enrollment_head(db: &D1Database, enrollment: &str) -> Result<EnrollmentHead> {
    db.prepare(ENROLLMENT_HEAD_SQL)
        .bind(&[value_string(enrollment)])?
        .first(None)
        .await?
        .ok_or_else(|| invalid("Exact shadow enrollment required"))
}

#[derive(Clone, Debug, Deserialize)]
struct MarkerVerification {
    verification_id: String,
    verified_at_ms: u64,
}

const LATEST_MARKER_VERIFICATION_SQL: &str = "SELECT verification_id,verified_at_ms FROM v2_shadow_marker_verifications WHERE reservation_id=?1
    ORDER BY verified_at_ms DESC,verification_id DESC LIMIT 1";

async fn latest_verification(
    db: &D1Database,
    reservation: &str,
) -> Result<Option<MarkerVerification>> {
    db.prepare(LATEST_MARKER_VERIFICATION_SQL)
        .bind(&[value_string(reservation)])?
        .first(None)
        .await
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AnchorSignIntent {
    pub(crate) operation_id: String,
    pub(crate) intent_sha256_hex: String,
    pub(crate) deadline_ms: u64,
    pub(crate) anchor: HeadAnchor,
}

impl AnchorSignIntent {
    fn new(anchor: HeadAnchor) -> Result<Self> {
        let digest = canonical_digest(&anchor)?;
        let deadline_ms = anchor
            .issued_at_ms
            .checked_add(SIGN_TTL_MS)
            .ok_or_else(|| invalid("Anchor sign deadline overflow"))?;
        Ok(Self {
            operation_id: format!("anchor-sign-{digest}"),
            intent_sha256_hex: digest,
            deadline_ms,
            anchor,
        })
    }

    fn after_cas(self, changes: u64) -> Result<AnchorWork> {
        require(
            changes > 0,
            "Shadow anchor intent CAS lost; reconcile exact intent",
        )?;
        Ok(AnchorWork::Sign(Box::new(self)))
    }
}

#[derive(Debug)]
pub(crate) enum AnchorWork {
    NoCommittedHead,
    MarkerPending(ReservationRef),
    VerifyMarker(ReservationRef),
    Sign(Box<AnchorSignIntent>),
    /// Reconcile this exact persisted immutable signed intent in just the
    /// remaining domain(s), even if its original verification is stale.
    Export {
        anchor: Box<SignedHeadAnchor>,
        missing: Vec<CustodyPin>,
    },
    Fresh(Box<SignedHeadAnchor>),
}

#[derive(Deserialize)]
struct OutboxRow {
    operation_id: String,
    request_sha256_hex: String,
    intent_json: String,
    deadline_ms: u64,
}

impl OutboxRow {
    fn intent(self) -> Result<AnchorSignIntent> {
        let anchor: HeadAnchor =
            parse_canonical_json(self.intent_json.as_bytes()).map_err(pack_error)?;
        require(
            canonical_digest(&anchor)? == self.request_sha256_hex,
            "Anchor sign intent digest drift",
        )?;
        Ok(AnchorSignIntent {
            operation_id: self.operation_id,
            intent_sha256_hex: self.request_sha256_hex,
            deadline_ms: self.deadline_ms,
            anchor,
        })
    }
}

async fn pending_sign(
    db: &D1Database,
    enrollment: &str,
    revision: u64,
    now: u64,
) -> Result<Option<AnchorSignIntent>> {
    db.prepare("SELECT operation_id,request_sha256_hex,intent_json,deadline_ms FROM v2_shadow_dispatch_outbox
        WHERE enrollment_id=?1 AND kind='anchor' AND json_extract(intent_json,'$.schema')=?2
          AND json_extract(intent_json,'$.anchor_revision')=?3 AND deadline_ms>?4 ORDER BY created_at_ms DESC LIMIT 1")
       .bind(&[value_string(enrollment),value_string(HEAD_ANCHOR_SCHEMA),value_u64(revision)?,value_u64(now)?])?
       .first::<OutboxRow>(None).await?.map(OutboxRow::intent).transpose()
}

#[derive(Deserialize)]
struct AcceptedCustody {
    custody_domain: String,
    custody_signer: String,
    anchor_sha256_hex: String,
    retained_metadata_sha256_hex: String,
    receipt_sha256_hex: String,
    stored_at_ms: u64,
}

async fn receipts(
    db: &D1Database,
    enrollment: &str,
    revision: u64,
) -> Result<Vec<AcceptedCustody>> {
    db.prepare("SELECT custody_domain,custody_signer,anchor_sha256_hex,retained_metadata_sha256_hex,receipt_sha256_hex,stored_at_ms
      FROM v2_shadow_anchor_receipts WHERE enrollment_id=?1 AND anchor_revision=?2 ORDER BY custody_domain LIMIT 3")
      .bind(&[value_string(enrollment),value_u64(revision)?])?.all().await?.results()
}

fn missing_domains(
    anchor: &SignedHeadAnchor,
    pins: &[CustodyPin; 2],
    accepted: &[AcceptedCustody],
) -> Result<Vec<CustodyPin>> {
    let digest = anchor.digest().map_err(pack_error)?;
    require(
        accepted.len() <= 2
            && accepted.iter().all(|r| {
                pins.iter()
                    .any(|p| p.domain == r.custody_domain && p.signer == r.custody_signer)
                    && r.anchor_sha256_hex == digest
                    && r.retained_metadata_sha256_hex == anchor.anchor.retained_metadata_sha256_hex
                    && r.stored_at_ms >= anchor.anchor.issued_at_ms
            }),
        "Accepted anchor custody evidence drift",
    )?;
    Ok(pins
        .iter()
        .filter(|p| !accepted.iter().any(|r| r.custody_domain == p.domain))
        .cloned()
        .collect())
}

fn continuation_fresh(
    anchor: &SignedHeadAnchor,
    head: &HeadRef,
    accepted: &[AcceptedCustody],
    now: u64,
) -> bool {
    anchor.anchor.head == *head
        && accepted.len() == 2
        && fresh(anchor.anchor.marker_verified_at_ms, now)
        && accepted.iter().all(|r| fresh(r.stored_at_ms, now))
}

fn next_revision(previous: Option<&SignedHeadAnchor>) -> Result<u64> {
    previous
        .map_or(Some(1), |old| old.anchor.anchor_revision.checked_add(1))
        .ok_or_else(|| invalid("Anchor revision overflow"))
}

/// Assemble the exact intent from the historical catalog, shared by the
/// finite work selector and the native cross-activation regression.
fn proposed_anchor(
    authority: &CommittedAuthority,
    history: &RecoveryHistory,
    previous: Option<&SignedHeadAnchor>,
    catalog: &ChainCatalog,
    v: MarkerVerification,
    now: u64,
) -> Result<HeadAnchor> {
    let scope = authority.scope();
    let anchor = HeadAnchor {
        schema: HEAD_ANCHOR_SCHEMA.into(),
        enrollment_id: scope.enrollment_id.clone(),
        archive_id: scope.archive_id.clone(),
        scope_sha256_hex: history.enrollment.digest().map_err(pack_error)?,
        activation_history_sha256_hex: history
            .digest_through(scope.activation_seq)
            .map_err(pack_error)?,
        activation_seq: scope.activation_seq,
        policy_content_digest_hex: scope.policy_content_digest_hex.clone(),
        anchor_revision: next_revision(previous)?,
        previous_anchor_sha256_hex: previous
            .map_or_else(|| Ok(ZERO_SHA256.into()), SignedHeadAnchor::digest)
            .map_err(pack_error)?,
        head: authority.head(),
        commit_attestation_sha256_hex: authority.commit_attestation_sha256_hex.clone(),
        marker: catalog
            .commitments
            .last()
            .ok_or_else(|| invalid("Missing verified current marker"))?
            .clone(),
        marker_verification_id: v.verification_id,
        marker_key_id: catalog
            .rows
            .last()
            .ok_or_else(|| invalid("Missing committed head marker"))?
            .key_id
            .clone(),
        key_id_set_digest_hex: authority.key_id_set_digest_hex.clone(),
        signer_key_id: authority.signer_key_id.clone(),
        marker_verified_at_ms: v.verified_at_ms,
        issued_at_ms: now,
        retained_metadata_sha256_hex: retained_metadata_digest(&catalog.commitments)
            .map_err(pack_error)?,
        repaired_chain: catalog.repaired_chain.clone(),
    };
    anchor
        .validate(history, &authority.verifying_key_b64)
        .map_err(pack_error)?;
    anchor.verify_append(previous).map_err(pack_error)?;
    Ok(anchor)
}

/// P2-08's bounded reconcile/selection interface. Ordinary continuation
/// remains held by `v2_shadow_fresh_heads` until both receipts and current
/// verification are fresh. Freshness never licenses a head rollback.
/// Only unsigned, never-exported expired signing intents may be retried
/// with a fresh issue clock; a signed anchor revision is immutable.
#[expect(
    clippy::too_many_lines,
    reason = "ordered exact head, marker, dual export and durable signing CAS"
)]
pub(crate) async fn next_anchor_work(db: &D1Database, enrollment: &str) -> Result<AnchorWork> {
    let live = enrollment_head(db, enrollment).await?;
    let head = live.head();
    let Some(reservation_id) = live.reservation_id.clone() else {
        return Ok(AnchorWork::NoCommittedHead);
    };
    let r = ReservationRef {
        enrollment_id: enrollment.into(),
        reservation_id,
        generation_seq: live.generation_seq,
    };
    let CommittedMarkerAuthority { authority, repair } = committed(db, &r).await?;
    let history = recovery_history(db, &authority).await?;
    let key = &authority.verifying_key_b64;
    let pins = live.custody();
    validate_custody_pins(&pins, key).map_err(pack_error)?;
    require(authority.head() == head, "Committed shadow head changed")?;
    let now = common::now(db).await?;
    let latest = latest_anchor(db, enrollment).await?;
    let previous = latest
        .as_ref()
        .map(|p| p.signed(&history, key))
        .transpose()?;
    if let Some(old) = &previous {
        let accepted = receipts(db, enrollment, old.anchor.anchor_revision).await?;
        let missing = missing_domains(old, &pins, &accepted)?;
        if !missing.is_empty() {
            require(
                old.anchor.head == head || old.anchor.head.generation_seq < head.generation_seq,
                "Live head rolled back or conflicts with pending anchor",
            )?;
            return Ok(AnchorWork::Export {
                anchor: Box::new(old.clone()),
                missing,
            });
        }
        require(
            old.anchor.head == head
                || authority.predecessor == old.anchor.head
                || (repair.is_some() && old.anchor.head.generation_seq < head.generation_seq),
            "Shadow head rolled back or skipped anchored history",
        )?;
        if continuation_fresh(old, &head, &accepted, now) {
            return Ok(AnchorWork::Fresh(Box::new(old.clone())));
        }
    }
    let Some(_) = marker_plan(db, &r.reservation_id).await? else {
        return Ok(AnchorWork::MarkerPending(r));
    };
    if db
        .prepare("SELECT 1 AS allowed FROM v2_shadow_marker_evidence WHERE reservation_id=?1")
        .bind(&[value_string(&r.reservation_id)])?
        .first::<u64>(Some("allowed"))
        .await?
        .is_none()
    {
        return Ok(AnchorWork::MarkerPending(r));
    }
    let Some(v) = latest_verification(db, &r.reservation_id).await? else {
        return Ok(AnchorWork::VerifyMarker(r));
    };
    if !fresh(v.verified_at_ms, now)
        || previous.as_ref().is_some_and(|old| {
            old.anchor.head == head && v.verified_at_ms <= old.anchor.marker_verified_at_ms
        })
    {
        return Ok(AnchorWork::VerifyMarker(r));
    }
    let catalog = committed_chain(db, &history, &head, key).await?;
    if let Some(old) = &previous {
        let count = usize::try_from(old.anchor.head.generation_seq)
            .map_err(|_| invalid("Shadow anchor count overflow"))?;
        require(
            catalog.commitments.get(..count).is_some_and(|prefix| {
                retained_metadata_digest(prefix).ok().as_ref()
                    == Some(&old.anchor.retained_metadata_sha256_hex)
            }),
            "Current anchor intent rewrites retained metadata",
        )?;
    }
    let revision = next_revision(previous.as_ref())?;
    if let Some(intent) = pending_sign(db, enrollment, revision, now).await? {
        intent.anchor.validate(&history, key).map_err(pack_error)?;
        intent
            .anchor
            .verify_append(previous.as_ref())
            .map_err(pack_error)?;
        require(intent.anchor.head == head, "Pending anchor head changed")?;
        catalog.matches_anchor(&intent.anchor)?;
        return Ok(AnchorWork::Sign(Box::new(intent)));
    }
    let intent = AnchorSignIntent::new(proposed_anchor(
        &authority,
        &history,
        previous.as_ref(),
        &catalog,
        v,
        now,
    )?)?;
    // Persist the exact intent BEFORE dispatch. A concurrent reconciler
    // either sees/reuses it or loses this CAS. No new revision while a prior
    // signed export is incomplete; a stale unsigned intent was never exported.
    let stmt = db.prepare(ANCHOR_INTENT_CAS_SQL).bind(&[
        value_string(enrollment),
        value_string(&intent.operation_id),
        value_string(&intent.intent_sha256_hex),
        value_string(&r.reservation_id),
        value_string(&serde_json::to_string(&intent.anchor)?),
        value_u64(now)?,
        value_u64(intent.deadline_ms)?,
        value_u64(r.generation_seq)?,
        value_string(&intent.anchor.head.checkpoint_sha256),
        value_u64(revision)?,
        value_string(&intent.anchor.previous_anchor_sha256_hex),
    ])?;
    let changes = crate::d1_compat::batch_changes(db, vec![stmt]).await?;
    intent.after_cas(changes.first().copied().unwrap_or_default())
}

const INSERT_SIGNED_ANCHOR_SQL: &str = "INSERT INTO v2_shadow_head_anchors(enrollment_id,anchor_revision,previous_anchor_sha256_hex,anchor_sha256_hex,schema_id,reservation_id,generation_seq,
    checkpoint_sha256_hex,commit_attestation_sha256_hex,marker_verification_id,activation_seq,policy_content_digest_hex,signer_key_id,signed_anchor_b64,retained_metadata_sha256_hex,issued_at_ms)
    SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16
    WHERE EXISTS(SELECT 1 FROM v2_shadow_dispatch_outbox o WHERE o.enrollment_id=?1 AND operation_id=?17
        AND request_sha256_hex=?18 AND deadline_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))";

/// Accept exact signed intent only after tracked finite work acceptance.
/// The immutable signed anchor becomes the sole export intent. The D1
/// insert guard contends with the current head/previous dual export.
pub(crate) async fn accept_signed_anchor(
    db: &D1Database,
    key: &str,
    intent: &AnchorSignIntent,
    signed: &SignedHeadAnchor,
    task: &SignResultBinding,
    audit_reason: &str,
) -> Result<Value> {
    let a = &signed.anchor;
    let op = Operation::new(
        &format!("anchor:sign:{}:{}", a.enrollment_id, a.anchor_revision),
        key,
        &(intent, signed, task, audit_reason),
    )?;
    if let Some(replay) = op.replay(db).await? {
        return Ok(replay);
    }
    let now = common::now(db).await?;
    let reservation_id = a
        .head
        .reservation_id
        .as_ref()
        .ok_or_else(|| invalid("Missing anchor reservation"))?;
    let r = ReservationRef {
        enrollment_id: a.enrollment_id.clone(),
        reservation_id: reservation_id.clone(),
        generation_seq: a.head.generation_seq,
    };
    let authority = committed(db, &r).await?.authority;
    let history = recovery_history(db, &authority).await?;
    signed
        .verify(&history, &authority.verifying_key_b64)
        .map_err(pack_error)?;
    let persisted = pending_sign(db, &a.enrollment_id, a.anchor_revision, now)
        .await?
        .ok_or_else(|| invalid("Anchor sign intent expired or absent"))?;
    require(
        persisted.operation_id == intent.operation_id
            && persisted.anchor == *a
            && intent.anchor == *a
            && persisted.intent_sha256_hex == intent.intent_sha256_hex
            && persisted.deadline_ms == intent.deadline_ms
            && now >= a.issued_at_ms
            && now < intent.deadline_ms,
        "Signed anchor differs from live persisted intent",
    )?;
    verify_anchor_catalog(db, a, &authority, &history).await?;
    let sha = signed.digest().map_err(pack_error)?;
    signed_task_accepted(db, task, &r, "anchor", &intent.intent_sha256_hex, &sha).await?;
    let row = db.prepare(INSERT_SIGNED_ANCHOR_SQL).bind(&[
        value_string(&a.enrollment_id),
        value_u64(a.anchor_revision)?,
        value_string(&a.previous_anchor_sha256_hex),
        value_string(&sha),
        value_string(HEAD_ANCHOR_SCHEMA),
        value_string(reservation_id),
        value_u64(a.head.generation_seq)?,
        value_string(&a.head.checkpoint_sha256),
        value_string(&a.commit_attestation_sha256_hex),
        value_string(&a.marker_verification_id),
        value_u64(a.activation_seq)?,
        value_string(&a.policy_content_digest_hex),
        value_string(&a.signer_key_id),
        value_string(&STANDARD.encode(canonical_json_bytes(signed).map_err(pack_error)?)),
        value_string(&a.retained_metadata_sha256_hex),
        value_u64(a.issued_at_ms)?,
        value_string(&intent.operation_id),
        value_string(&intent.intent_sha256_hex),
    ])?;
    op.complete_checked(db,&mut vec![row],"shadow_anchor_signed",&r.reservation_id,audit_reason,now,
        json!({"anchor_revision":a.anchor_revision,"anchor_sha256_hex":sha,"dual_export_pending":true}),Some(1)).await
}

/// Accept one durable independently signed export receipt. Lost responses
/// replay the same accepted receipt. If the receipt was never accepted and
/// its storage-time window elapsed, the custodian reconfirms the *same*
/// immutable stored anchor and retained metadata, never a new revision.
pub(crate) async fn accept_custody_receipt(
    db: &D1Database,
    key: &str,
    receipt: &SignedCustodyReceipt,
    audit_reason: &str,
) -> Result<Value> {
    let r = &receipt.receipt;
    let op = Operation::new(
        &format!(
            "anchor:export:{}:{}:{}",
            r.enrollment_id, r.anchor_revision, r.custody_domain
        ),
        key,
        &(receipt, audit_reason),
    )?;
    if let Some(replay) = op.replay(db).await? {
        return Ok(replay);
    }
    let now = common::now(db).await?;
    let live = enrollment_head(db, &r.enrollment_id).await?;
    let row = latest_anchor(db, &r.enrollment_id)
        .await?
        .ok_or_else(|| invalid("No immutable signed anchor intent"))?;
    let authority = committed(db, &row.reservation(&r.enrollment_id))
        .await?
        .authority;
    let pins = live.custody();
    validate_custody_pins(&pins, &authority.verifying_key_b64).map_err(pack_error)?;
    let pin = pins
        .iter()
        .find(|p| p.domain == r.custody_domain)
        .ok_or_else(|| invalid("Unknown offline custody domain"))?;
    let history = recovery_history(db, &authority).await?;
    let signed = row.signed(&history, &authority.verifying_key_b64)?;
    require(
        signed.anchor.head == live.head()
            || signed.anchor.head.generation_seq < live.generation_seq,
        "Live head rolled back or conflicts with the signed anchor",
    )?;
    verify_anchor_catalog(db, &signed.anchor, &authority, &history).await?;
    receipt.verify(&signed, pin).map_err(pack_error)?;
    let sha = canonical_digest(receipt)?;
    let accepted = receipts(db, &r.enrollment_id, r.anchor_revision).await?;
    if let Some(previous) = accepted
        .iter()
        .find(|p| p.custody_domain == r.custody_domain)
    {
        require(
            previous.receipt_sha256_hex == sha,
            "Conflicting immutable custody receipt replay",
        )?;
        return Ok(json!({"anchor_revision":r.anchor_revision,"receipt_sha256_hex":sha}));
    }
    require(
        r.stored_at_ms <= now && now - r.stored_at_ms <= 60_000,
        "Custody receipt needs exact durable reconfirmation",
    )?;
    let stmt=db.prepare("INSERT INTO v2_shadow_anchor_receipts(enrollment_id,anchor_revision,custody_domain,custody_signer,anchor_sha256_hex,retained_metadata_sha256_hex,receipt_sha256_hex,stored_at_ms)
        VALUES(?1,?2,?3,?4,?5,?6,?7,?8)")
        .bind(&[value_string(&r.enrollment_id),value_u64(r.anchor_revision)?,value_string(&r.custody_domain),value_string(&r.custody_signer),
          value_string(&r.anchor_sha256_hex),value_string(&r.retained_metadata_sha256_hex),value_string(&sha),value_u64(r.stored_at_ms)?])?;
    op.complete_checked(
        db,
        &mut vec![stmt],
        "shadow_anchor_custody_accepted",
        &r.enrollment_id,
        audit_reason,
        now,
        json!({"anchor_revision":r.anchor_revision,"receipt_sha256_hex":sha}),
        Some(1),
    )
    .await
}

/// Paged exact signed metadata export for the finite custody/drill tasks.
/// The signed retained metadata root covers the complete ordered page set;
/// the independent reader rejects any omitted, reordered or changed link.
#[derive(Debug, Serialize)]
pub(crate) struct AnchorExportPage {
    pub(crate) anchor: SignedHeadAnchor,
    pub(crate) after_generation_seq: u64,
    pub(crate) next_after_generation_seq: Option<u64>,
    pub(crate) markers: Vec<RetainedMarker>,
}

async fn load_anchor_catalog(
    db: &D1Database,
    enrollment: &str,
    revision: u64,
    anchor_sha: &str,
) -> Result<(SignedHeadAnchor, RecoveryHistory, String, ChainCatalog)> {
    let row=db.prepare("SELECT reservation_id,generation_seq,anchor_revision,signed_anchor_b64,anchor_sha256_hex,retained_metadata_sha256_hex FROM v2_shadow_head_anchors
         WHERE enrollment_id=?1 AND anchor_revision=?2 AND anchor_sha256_hex=?3")
        .bind(&[value_string(enrollment),value_u64(revision)?,value_string(anchor_sha)])?
        .first::<AnchorRow>(None).await?.ok_or_else(||invalid("Exact signed anchor snapshot required"))?;
    let authority = committed(db, &row.reservation(enrollment)).await?.authority;
    let history = recovery_history(db, &authority).await?;
    let key = &authority.verifying_key_b64;
    let anchor = row.signed(&history, key)?;
    let catalog = verify_anchor_catalog(db, &anchor.anchor, &authority, &history).await?;
    Ok((anchor, history, authority.verifying_key_b64, catalog))
}

async fn export_marker(
    db: &D1Database,
    row: &ChainRow,
    history: &RecoveryHistory,
    key: &str,
) -> Result<RetainedMarker> {
    let r = ReservationRef {
        enrollment_id: history.enrollment.enrollment_id.clone(),
        reservation_id: row.reservation_id.clone(),
        generation_seq: row.generation_seq,
    };
    let (signed, _) = frozen_marker(db, &r).await?;
    row.export_link(signed, history, key)
}

pub(crate) async fn anchor_export_page(
    db: &D1Database,
    enrollment: &str,
    revision: u64,
    anchor_sha: &str,
    after: u64,
) -> Result<AnchorExportPage> {
    let (anchor, history, key, catalog) =
        load_anchor_catalog(db, enrollment, revision, anchor_sha).await?;
    require(
        after < anchor.anchor.head.generation_seq,
        "Invalid anchor export pin or page cursor",
    )?;
    // Full marker envelopes are reconstructed from immutable committed
    // authority and frozen signatures, not put in the D1 outbox. One
    // fetch returns at most eight committed windows.
    let start = usize::try_from(after).map_err(|_| invalid("Anchor export cursor overflow"))?;
    let end = (start + 8).min(catalog.rows.len());
    let mut markers = Vec::new();
    for row in &catalog.rows[start..end] {
        markers.push(export_marker(db, row, &history, &key).await?);
    }
    Ok(AnchorExportPage {
        anchor,
        after_generation_seq: after,
        next_after_generation_seq: (end < catalog.rows.len()).then_some(end as u64),
        markers,
    })
}

/// Retrieve one exact canonical marker and its historical link from a
/// dual-exported snapshot, for checked create-only republication. The
/// existing D1 marker locator, attempt evidence and anchor stay immutable.
pub(crate) async fn historical_marker_for_republication(
    db: &D1Database,
    enrollment: &str,
    revision: u64,
    anchor_sha: &str,
    generation_seq: u64,
) -> Result<RetainedMarker> {
    require(
        db.prepare("SELECT 1 AS allowed FROM v2_shadow_anchored_heads WHERE enrollment_id=?1 AND anchor_revision=?2 AND anchor_sha256_hex=?3")
            .bind(&[value_string(enrollment), value_u64(revision)?, value_string(anchor_sha)])?
            .first::<u64>(Some("allowed")).await?.is_some(),
        "Historical marker requires an exact dual-exported anchor",
    )?;
    let (_, history, key, catalog) =
        load_anchor_catalog(db, enrollment, revision, anchor_sha).await?;
    let row = generation_seq
        .checked_sub(1)
        .and_then(|i| usize::try_from(i).ok())
        .and_then(|i| catalog.rows.get(i))
        .ok_or_else(|| invalid("Missing anchored historical generation"))?;
    export_marker(db, row, &history, &key).await
}

/// P2-07/P2-08 may query this without dispatching work. The D1 view is the
/// atomic continuation fence; no old fully-exported head may satisfy it
/// when a newer revision is pending or the committed head advanced.
const FRESH_HEAD_ANCHOR_SQL: &str = "SELECT h.anchor_sha256_hex FROM v2_shadow_fresh_heads h
    JOIN v2_shadow_capabilities c USING(enrollment_id) WHERE h.enrollment_id=?1";

pub(crate) async fn fresh_head_anchor(db: &D1Database, enrollment: &str) -> Result<Option<String>> {
    db.prepare(FRESH_HEAD_ANCHOR_SQL)
        .bind(&[value_string(enrollment)])?
        .first(Some("anchor_sha256_hex"))
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sink_byte_movers::shadow_fixture::Fixture;
    use carrack_backup_pack::recovery_v2::shadow::ANCHOR_FRESHNESS_MS;

    fn accepted(receipt: &SignedCustodyReceipt) -> AcceptedCustody {
        let r = &receipt.receipt;
        AcceptedCustody {
            custody_domain: r.custody_domain.clone(),
            custody_signer: r.custody_signer.clone(),
            anchor_sha256_hex: r.anchor_sha256_hex.clone(),
            retained_metadata_sha256_hex: r.retained_metadata_sha256_hex.clone(),
            receipt_sha256_hex: canonical_digest(receipt).unwrap(),
            stored_at_ms: r.stored_at_ms,
        }
    }

    #[test]
    fn partial_anchor_export_is_held_until_both_exact_domains_confirm_same_intent() {
        let f = Fixture::new();
        let (links, _) = f.history(2);
        let (anchor, receipts) = f.anchored(&links);
        let a = accepted(&receipts[0]);
        let b = accepted(&receipts[1]);
        let now = anchor.anchor.issued_at_ms + 10;
        assert_eq!(
            missing_domains(&anchor, &f.custody_pins, &[]).unwrap(),
            f.custody_pins
        );
        assert_eq!(
            missing_domains(&anchor, &f.custody_pins, std::slice::from_ref(&a)).unwrap(),
            f.custody_pins[1..]
        );
        assert!(!continuation_fresh(&anchor, &anchor.anchor.head, &[a], now));
        let both = [accepted(&receipts[0]), b];
        assert!(
            missing_domains(&anchor, &f.custody_pins, &both)
                .unwrap()
                .is_empty()
        );
        assert!(continuation_fresh(&anchor, &anchor.anchor.head, &both, now));
        assert!(!continuation_fresh(
            &anchor,
            &anchor.anchor.head,
            &both,
            anchor.anchor.marker_verified_at_ms + ANCHOR_FRESHNESS_MS
        ));
        let earlier = links[0].signed.marker.authority.head();
        assert!(!continuation_fresh(&anchor, &earlier, &both, now));
        let mut changed = both;
        changed[1].retained_metadata_sha256_hex = "f".repeat(64);
        assert!(missing_domains(&anchor, &f.custody_pins, &changed).is_err());
    }

    #[test]
    fn shadow_authority_and_drill_wires_match_p2_03_exact_canonical_contracts() {
        use crate::cf_v2_phase1_drill::shadow as control;
        use carrack_backup_pack::recovery_v2::shadow::drill as wire;
        let f = Fixture::new();
        let (links, _) = f.history(2);
        for link in &links {
            let a = &link.signed.marker.authority;
            let bytes = canonical(a).unwrap();
            let control: crate::cf_v2_phase1_generation::shadow::CommittedAuthority =
                serde_json::from_slice(&bytes).unwrap();
            assert_eq!(canonical(&control).unwrap(), bytes);
        }
        let chain = f.chain(&links);
        let targets = vec![wire::DrillTarget {
            reservation_id: "reservation-2".into(),
            proof_id: "proof-2".into(),
        }];
        let control_targets: Vec<control::DrillTarget> =
            serde_json::from_slice(&canonical(&targets).unwrap()).unwrap();
        assert_eq!(
            wire::target_set_digest(&targets).unwrap(),
            control::target_set_digest(&control_targets).unwrap()
        );
        let generations = chain
            .metadata()
            .windows()
            .iter()
            .map(|w| {
                let a = &w.retained().signed.marker.authority;
                wire::GenerationEvidence {
                    reservation_id: a.reservation.reservation_id.clone(),
                    generation_seq: a.reservation.generation_seq,
                    proof_id: a.proof_id.clone(),
                    checkpoint_sha256_hex: a.reserved_checkpoint_sha256.clone(),
                    authority_digest_hex: w.authority_digest_hex().into(),
                    replica_root_sha256_hex: a.replica_root_sha256_hex.clone(),
                    namespace_root_sha256_hex: a.namespace_root_sha256.clone(),
                    disposition: if a.reservation.generation_seq == 1 {
                        wire::Disposition::ExcludedConfirmedLoss
                    } else {
                        wire::Disposition::Qualified
                    },
                    incident_id: (a.reservation.generation_seq == 1).then(|| "incident-k".into()),
                    evidence_sha256_hex: "e".repeat(64),
                }
            })
            .collect::<Vec<_>>();
        let control_rows: Vec<control::GenerationEvidence> =
            serde_json::from_slice(&canonical(&generations).unwrap()).unwrap();
        let root = wire::evidence_root(&generations).unwrap();
        assert_eq!(root, control::evidence_root(&control_rows).unwrap());
        let anchor = chain.anchor();
        let now = anchor.anchor.issued_at_ms + 100;
        let s = wire::DrillStatement {
            schema: wire::DRILL_SCHEMA.into(),
            receipt_id: "drill-result".into(),
            enrollment_id: f.scope.enrollment_id.clone(),
            batch_id: "batch".into(),
            anchor_revision: anchor.anchor.anchor_revision,
            anchor_sha256_hex: anchor.digest().unwrap(),
            target_set_sha256_hex: wire::target_set_digest(&targets).unwrap(),
            chain_metadata_sha256_hex: chain.metadata().digest().into(),
            mode: wire::DrillMode::ApiCleanRestore,
            custody_domain: f.custody_pins[0].domain.clone(),
            custody_signer: f.custody_pins[0].signer.clone(),
            chain_generation_count: 2,
            generation_evidence_root_sha256_hex: root,
            verified_at_ms: now,
            expires_at_ms: now + wire::DRILL_VALIDITY_MS,
        };
        let receipt = wire::DrillRequest::sign(
            s,
            generations,
            "Synthetic P2-03 compatibility".into(),
            &f.custody_pins[0],
            &f.custodians[0],
        )
        .unwrap();
        let control: control::DrillRequest =
            serde_json::from_slice(&canonical(&receipt).unwrap()).unwrap();
        assert_eq!(canonical(&receipt).unwrap(), canonical(&control).unwrap());
        carrack_backup_pack::recovery_v2::verify_checkpoint_signature(
            &canonical(&control.statement).unwrap(),
            &control.signature_b64,
            &control.statement.custody_signer,
        )
        .unwrap();
    }
    #[test]
    fn anchor_intent_cas_holds_partial_exports_and_conflicting_replays() {
        // Exercise the exact production SQL against a synthetic projection
        // of the immutable 0128/0130 tables and dual-domain view.
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE v2_shadow_enrollments(enrollment_id TEXT,archive_id TEXT,custody_domain_a TEXT,custody_domain_b TEXT);
          CREATE TABLE v2_shadow_heads(archive_id TEXT,reservation_id TEXT,generation_seq INTEGER,checkpoint_sha256 TEXT);
          CREATE TABLE v2_shadow_head_anchors(enrollment_id TEXT,anchor_revision INTEGER,anchor_sha256_hex TEXT);
          CREATE TABLE v2_shadow_anchor_receipts(enrollment_id TEXT,anchor_revision INTEGER,custody_domain TEXT);
          CREATE VIEW v2_shadow_anchored_heads AS SELECT a.* FROM v2_shadow_head_anchors a JOIN v2_shadow_enrollments e USING(enrollment_id)
            JOIN v2_shadow_anchor_receipts x ON x.enrollment_id=a.enrollment_id AND x.anchor_revision=a.anchor_revision AND x.custody_domain=e.custody_domain_a
            JOIN v2_shadow_anchor_receipts y ON y.enrollment_id=a.enrollment_id AND y.anchor_revision=a.anchor_revision AND y.custody_domain=e.custody_domain_b;
          CREATE TABLE v2_shadow_dispatch_outbox(enrollment_id TEXT,operation_id TEXT,kind TEXT,request_sha256_hex TEXT,reservation_id TEXT,
            ordinal TEXT,attempt_set_revision INTEGER,intent_json TEXT,created_at_ms INTEGER,deadline_ms INTEGER,PRIMARY KEY(enrollment_id,operation_id));
          INSERT INTO v2_shadow_enrollments VALUES('e','archive','offline-a','offline-b');
          INSERT INTO v2_shadow_heads VALUES('archive','r1',1,'cp1');").unwrap();
        let now: i64 = db
            .query_row(
                "SELECT CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let persist = |op: &str, rev: i64, prev: &str, reservation: &str, cp: &str| {
            let body =
                serde_json::to_string(&json!({"schema":HEAD_ANCHOR_SCHEMA,"anchor_revision":rev}))
                    .unwrap();
            db.execute(
                ANCHOR_INTENT_CAS_SQL,
                rusqlite::params![
                    "e",
                    op,
                    "request",
                    reservation,
                    body,
                    now,
                    now + 60_000,
                    1_i64,
                    cp,
                    rev,
                    prev
                ],
            )
            .unwrap()
        };
        assert_eq!(persist("sign-first", 1, ZERO_SHA256, "r1", "cp1"), 1);
        assert_eq!(persist("conflicting-first", 1, ZERO_SHA256, "r1", "cp1"), 0);
        db.execute_batch(
            "INSERT INTO v2_shadow_head_anchors VALUES('e',1,'digest1');
          INSERT INTO v2_shadow_anchor_receipts VALUES('e',1,'offline-a');",
        )
        .unwrap();
        assert_eq!(persist("must-reconcile", 2, "digest1", "r1", "cp1"), 0);
        db.execute_batch("INSERT INTO v2_shadow_anchor_receipts VALUES('e',1,'offline-b');")
            .unwrap();
        assert_eq!(persist("wrong-prev", 2, "different-digest", "r1", "cp1"), 0);
        assert_eq!(
            persist("wrong-head", 2, "digest1", "r1", "other-checkpoint"),
            0
        );
        assert_eq!(persist("refresh", 2, "digest1", "r1", "cp1"), 1);
        assert_eq!(persist("duplicate-refresh", 2, "digest1", "r1", "cp1"), 0);
    }
    fn activation_catalog(f: &Fixture) -> rusqlite::Connection {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE v2_shadow_policy_activations(enrollment_id TEXT,activation_seq INTEGER,policy_content_digest_hex TEXT,approved_destinations_digest_hex TEXT,
          compiled_policy_json TEXT,sink_id TEXT,account_id TEXT,endpoint_generation TEXT,drive_id TEXT,root_folder_id TEXT,object_prefix TEXT)").unwrap();
        for a in f.pins().activations {
            db.execute("INSERT INTO v2_shadow_policy_activations VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)", rusqlite::params![
                f.scope.enrollment_id, i64::try_from(a.activation_seq).unwrap(), a.policy_content_digest_hex, a.approved_destinations_digest_hex,
                json!({"spec":{"layout_spec_ref":a.layout_spec_ref}}).to_string(), a.sink.sink_id, a.sink.account_id, a.sink.endpoint_generation, a.sink.drive_id, a.sink.root_folder_id, a.sink.object_prefix
            ]).unwrap();
        }
        db
    }

    fn activation_rows(
        db: &rusqlite::Connection,
        f: &Fixture,
    ) -> rusqlite::Result<Vec<ActivationBinding>> {
        db.prepare(ACTIVATION_HISTORY_SQL)?
            .query_map(
                rusqlite::params![
                    f.scope.enrollment_id,
                    0_i64,
                    i64::try_from(f.scope.activation_seq).unwrap()
                ],
                |row| {
                    Ok(ActivationRow {
                        activation_seq: u64::try_from(row.get::<_, i64>("activation_seq")?)
                            .unwrap(),
                        policy_content_digest_hex: row.get("policy_content_digest_hex")?,
                        approved_destinations_digest_hex: row
                            .get("approved_destinations_digest_hex")?,
                        layout_spec_ref: row.get("layout_spec_ref")?,
                        sink_id: row.get("sink_id")?,
                        account_id: row.get("account_id")?,
                        endpoint_generation: row.get("endpoint_generation")?,
                        drive_id: row.get("drive_id")?,
                        root_folder_id: row.get("root_folder_id")?,
                        object_prefix: row.get("object_prefix")?,
                    }
                    .into())
                },
            )?
            .collect()
    }

    #[test]
    fn control_activation_projection_rejects_missing_invalid_and_mismatched_layout() {
        let f = Fixture::new();
        let (links, _) = f.history(1);
        let authority = &links[0].signed.marker.authority;
        let db = activation_catalog(&f);
        for policy in [
            json!({"spec":{}}),
            json!({"spec":{"layout_spec_ref":123}}),
            json!({"spec":{"layout_spec_ref":{"invalid":"object"}}}),
        ] {
            db.execute(
                "UPDATE v2_shadow_policy_activations SET compiled_policy_json=?1",
                [policy.to_string()],
            )
            .unwrap();
            assert!(activation_rows(&db, &f).is_err());
        }
        for layout in ["", " ", "layout-v2", "bad\nlayout", "\u{00e9}"] {
            db.execute(
                "UPDATE v2_shadow_policy_activations SET compiled_policy_json=?1",
                [json!({"spec":{"layout_spec_ref":layout}}).to_string()],
            )
            .unwrap();
            assert!(history_for_authority(authority, activation_rows(&db, &f).unwrap()).is_err());
        }
    }

    fn chain_rows(links: &[RetainedMarker]) -> Vec<ChainRow> {
        links
            .iter()
            .map(|link| {
                let a = &link.signed.marker.authority;
                let m = &link.commitment;
                let repair = link.signed.marker.repair.as_ref();
                ChainRow {
                    generation_seq: a.reservation.generation_seq,
                    reservation_id: a.reservation.reservation_id.clone(),
                    predecessor_reservation_id: a.predecessor.reservation_id.clone(),
                    predecessor_checkpoint_sha256: a.predecessor.checkpoint_sha256.clone(),
                    reserved_checkpoint_sha256: a.reserved_checkpoint_sha256.clone(),
                    activation_seq: a.activation_seq,
                    kind: if repair.is_some() {
                        "successor_repair"
                    } else {
                        "ordinary"
                    }
                    .into(),
                    proof_id: a.proof_id.clone(),
                    logical_membership_root_sha256: a.source_manifest_sha256_hex.clone(),
                    namespace_root_sha256: a.namespace_root_sha256.clone(),
                    signed_link_b64: repair.map(|link| STANDARD.encode(canonical(link).unwrap())),
                    signed_link_sha256_hex: repair.map(|link| canonical_digest(link).unwrap()),
                    marker_sha256_hex: m.marker_sha256_hex.clone(),
                    key_id: link.signed.marker.marker_key_id.clone(),
                    copy_attempt_id: m.attempt_id.clone(),
                    provider_file_id: m.locator.provider_file_id.clone(),
                    head_revision_id: m.locator.head_revision_id.clone(),
                    parent_id: m.locator.parent_id.clone(),
                    object_name: m.locator.object_name.clone(),
                    encoded_bytes: m.locator.encoded_bytes,
                    cipher_sha256_hex: m.locator.cipher_sha256_hex.clone(),
                }
            })
            .collect()
    }

    #[test]
    fn control_catalog_and_previous_anchor_use_historical_activation_pins() {
        let mut f = Fixture::new();
        let (mut links, _) = f.history(1);
        let (first, first_receipts) = f.anchored(&links);
        let predecessor = links[0].signed.marker.authority.head();
        f.reactivate_with_layout(true, "layout-v2");
        f.encoder_revision = crate::sink_byte_movers::shadow_fixture::ENCODER_V2.into();
        let checkpoint = f.checkpoint(2, &predecessor);
        links.push(
            f.retain(
                f.authority(predecessor.clone(), &checkpoint, &f.manifest(2)),
                "new-policy",
            )
            .0,
        );
        let authority = &links[1].signed.marker.authority;
        let db = activation_catalog(&f);
        let activations = activation_rows(&db, &f).unwrap();
        let history = history_for_authority(authority, activations).unwrap();
        assert_eq!(history, f.pins());
        let key = f.signer.verifying_key_b64();
        let old = AnchorRow {
            reservation_id: "reservation-1".into(),
            generation_seq: 1,
            anchor_revision: first.anchor.anchor_revision,
            anchor_sha256_hex: first.digest().unwrap(),
            retained_metadata_sha256_hex: first.anchor.retained_metadata_sha256_hex.clone(),
            signed_anchor_b64: STANDARD.encode(canonical(&first).unwrap()),
        };
        assert_eq!(old.signed(&history, &key).unwrap(), first);
        let rows = chain_rows(&links);
        let first_commitment = rows[0]
            .verify_successor(&history, &HeadRef::genesis(), 0)
            .unwrap();
        let second_commitment = rows[1].verify_successor(&history, &predecessor, 1).unwrap();
        assert_eq!(first_commitment, links[0].commitment);
        assert_eq!(second_commitment, links[1].commitment);
        assert!(rows[1].verify_successor(&history, &predecessor, 3).is_err());
        let commitments = [first_commitment, second_commitment];
        let catalog = ChainCatalog::new(rows.clone(), &history, &key).unwrap();
        let verified_at = authority.committed_at_ms + 10;
        let intent = proposed_anchor(
            authority,
            &history,
            Some(&first),
            &catalog,
            MarkerVerification {
                verification_id: "marker-verification-2".into(),
                verified_at_ms: verified_at,
            },
            verified_at + 1,
        )
        .unwrap();
        let second = SignedHeadAnchor::sign(intent, &history, &f.signer).unwrap();
        // Export uses each generation's own activation scope. In particular
        // the older checkpoint keeps its original encoder, layout and sink.
        let exported = rows
            .iter()
            .zip(&links)
            .map(|(row, link)| {
                row.export_link(link.signed.clone(), &history, &key)
                    .unwrap()
            })
            .collect::<Vec<_>>();
        assert_eq!(exported, links);
        second
            .anchor
            .verify_metadata(&f.verify_metadata(&exported))
            .unwrap();
        assert_eq!(
            retained_metadata_digest(&commitments).unwrap(),
            second.anchor.retained_metadata_sha256_hex
        );
        assert!(!continuation_fresh(
            &first,
            &second.anchor.head,
            &first_receipts.iter().map(accepted).collect::<Vec<_>>(),
            second.anchor.issued_at_ms + 1
        ));
        let (_, receipts) = f.anchored(&links);
        let acks = receipts.iter().map(accepted).collect::<Vec<_>>();
        assert!(continuation_fresh(
            &second,
            &second.anchor.head,
            &acks,
            second.anchor.issued_at_ms + 2
        ));
        let mut changed = history.clone();
        changed.activations[0].policy_content_digest_hex = "a".repeat(64);
        assert!(old.signed(&changed, &key).is_err());
        changed = history;
        changed.activations[0].layout_spec_ref = "layout-v2".into();
        assert!(old.signed(&changed, &key).is_err());
        assert!(
            rows[0]
                .export_link(links[0].signed.clone(), &changed, &key)
                .is_err()
        );
    }

    #[test]
    fn repaired_catalog_exports_exact_history_and_binds_dual_custody() {
        let f = Fixture::new();
        let (links, _) = f.repaired_history(&[(0, "loss-on-k")]);
        let rows = chain_rows(&links);
        let (old, receipts) = f.anchored(&links[..2]);
        let previous =
            receipts.map(
                |receipt| carrack_backup_pack::recovery_v2::shadow::CustodyAppend {
                    anchor: old.clone(),
                    receipt,
                },
            );
        let head = &links[2].signed.marker.authority;
        let history = f.pins();
        let key = &head.verifying_key_b64;
        let catalog = ChainCatalog::new(rows.clone(), &history, key).unwrap();
        let verified_at = head.committed_at_ms + 10;
        let intent = proposed_anchor(
            head,
            &history,
            Some(&old),
            &catalog,
            MarkerVerification {
                verification_id: "successor-check".into(),
                verified_at_ms: verified_at,
            },
            verified_at + 1,
        )
        .unwrap();
        catalog.matches_anchor(&intent).unwrap();
        assert!(intent.repaired_chain.is_some());
        let signed = SignedHeadAnchor::sign(intent, &history, &f.signer).unwrap();
        let exported = catalog
            .rows
            .iter()
            .zip(&links)
            .map(|(row, link)| row.export_link(link.signed.clone(), &history, key).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(exported, links);
        let stored_at = signed.anchor.issued_at_ms + 1;
        let [a, b] = f.receipts(&signed, &exported, Some(&previous), stored_at);
        assert_eq!(
            missing_domains(&signed, &f.custody_pins, &[accepted(&a)])
                .unwrap()
                .len(),
            1
        );
        assert!(continuation_fresh(
            &signed,
            &head.head(),
            &[accepted(&a), accepted(&b)],
            stored_at
        ));

        let mut missing = rows.clone();
        missing[2].signed_link_b64 = None;
        assert!(ChainCatalog::new(missing, &history, key).is_err());
        let mut drift = rows.clone();
        drift[2].namespace_root_sha256 = ZERO_SHA256.into();
        assert!(ChainCatalog::new(drift, &history, key).is_err());
        let mut stripped = signed.anchor;
        stripped.repaired_chain = None;
        assert!(catalog.matches_anchor(&stripped).is_err());
        let stripped_marker = f.retain(head.clone(), "copy-1").0;
        assert!(
            rows[2]
                .export_link(stripped_marker.signed, &history, key)
                .is_err()
        );
    }

    fn seed_marker_scope(db: &rusqlite::Connection, f: &Fixture, now: i64) {
        use rusqlite::params;
        let scope = &f.scope;
        let sink = &scope.sink;
        db.execute_batch("INSERT INTO sources VALUES('marker-fixture','Marker fixture','hyperliquid','active',1,1);
            INSERT INTO executors(executor_id,name,kind,provider,source_region,failure_domain,generation,status,capabilities_digest_hex,last_observed_at_ms,created_at_ms,updated_at_ms)
                VALUES('marker-hawk','Fixture Hawk','hawk','hawk','hawk','host',1,'ready',printf('%064d',1),1,1,1);").unwrap();
        db.execute("INSERT INTO datasets(dataset_id,source_id,name,source_region,sync_policy_json,policy_generation,status,created_at_ms,updated_at_ms)
            VALUES(?1,'marker-fixture','Source','hawk','{}',1,'active',1,1), (?2,'marker-fixture','Shadow','hawk','{}',1,'active',1,1)",
            params![scope.source_dataset_id, scope.archive_id]).unwrap();
        db.execute("INSERT INTO segment_stream_sources(stream_id,dataset_id,source_region,controller_executor_id,controller_executor_generation,
                bucket_name,r2_binding,credential_profile,receipt_prefix,manifest_prefix,maximum_batch_members,state,created_at_ms,updated_at_ms)
            VALUES(?1,?2,'hawk','marker-hawk',1,'fixture-bucket','SEGMENT_STREAM_R2_FIXTURE','catalog','fixture/receipts/','fixture/manifests/',256,'active',1,1)",
            params![scope.stream_id, scope.source_dataset_id]).unwrap();
        db.execute("INSERT INTO v2_shadow_enrollments VALUES(?1,?2,?2,?3,?4,?5,?6,?7,'unreplayable_realtime',16,?8,?9,?10,?11,1,'fixture','Successor marker fixture',0)",
            params![scope.enrollment_id, scope.archive_id, scope.physical_root_slug, scope.source_dataset_id,
                scope.stream_id, scope.source_archive_id, scope.source_root_slug,
                f.custody_pins[0].domain, f.custody_pins[1].domain, f.custody_pins[0].signer, f.custody_pins[1].signer]).unwrap();
        let tags = json!({
            "cf_provider_kind":"google_drive", "cf_drive_id":sink.drive_id,
            "cf_root_folder_id":sink.root_folder_id, "cf_object_prefix":sink.object_prefix,
            "cf_upload_grant_id":"grant-marker", "cf_policy_allows_lookup_verify":"true",
            "cf_lookup_verify_datasets":scope.archive_id,
        });
        db.execute("INSERT INTO v2_archive_sink_inventory(sink_id,observed_by_executor_id,observed_by_executor_generation,account_id,physical_destination_key,
                endpoint_generation,capability_revision,authority_class,transport_class,failure_domain,is_non_deletable_or_local,uses_managed_third_party_issuer,
                carrenc1_supported,max_encoded_pack_bytes,status,tags_json,observed_at_ms,observation_ttl_ms,activated_by,activated_at_ms,updated_at_ms)
            VALUES(?1,'marker-hawk',1,?2,'fixture-destination',?3,printf('%064d',1),'authoritative_backup','cloud_api','google-fixture',0,0,1,
                1073741824,'active',?4,?5,60000,'fixture',?5,?5)",
            params![sink.sink_id,sink.account_id,sink.endpoint_generation,tags.to_string(),now]).unwrap();
        db.execute("INSERT INTO credential_health(grant_id,sink_id,observed_by_executor_id,observed_by_executor_generation,grant_revision,account_id,endpoint_generation,
                auth_state,last_probe_ok_at_ms,observer_seen_at_ms,probe_max_age_ms,grant_count_on_client,volume_uuid_matched,last_observation_request_id,updated_at_ms)
            VALUES('grant-marker',?1,'marker-hawk',1,1,?2,?3,'healthy',?4,?4,60000,1,0,printf('%064d',1),?4)",
            params![sink.sink_id,sink.account_id,sink.endpoint_generation,now]).unwrap();
        db.execute("INSERT INTO v2_shadow_policy_approvals VALUES('marker-approval',?1,0,0,?2,printf('%064d',1),?3,16,printf('%064d',1),'fixture','Successor marker fixture',?4,?4+60000,0)",
            params![scope.enrollment_id,scope.policy_content_digest_hex,scope.approved_destinations_digest_hex,now]).unwrap();
        db.execute("INSERT INTO v2_shadow_policy_activations VALUES(?1,1,0,0,'marker-approval','marker-activation',printf('%064d',1),?2,printf('%064d',1),?3,
                ?4,?5,?6,'fixture-destination',?7,printf('%064d',1),?8,?9,?10,'grant-marker',24,2147483648,1073741824,?11,'fixture','Successor marker fixture')",
            params![scope.enrollment_id,scope.policy_content_digest_hex,scope.approved_destinations_digest_hex,
                json!({"spec":{"layout_spec_ref":scope.layout_spec_ref}}).to_string(),sink.sink_id,sink.account_id,sink.endpoint_generation,
                sink.drive_id,sink.root_folder_id,sink.object_prefix,now]).unwrap();
        db.execute("INSERT INTO v2_shadow_capabilities VALUES(?1,1,1,2,0,0,0,0,'fixture','Successor marker fixture',?2)",
            params![scope.enrollment_id,now]).unwrap();
        db.execute("INSERT INTO v2_shadow_integrity_holds VALUES(?1,1,1,1,?2,'Confirmed loss and frozen drill fixture')",
            params![scope.enrollment_id,now]).unwrap();
    }

    fn seed_committed_generation(
        db: &rusqlite::Connection,
        authority: &CommittedAuthority,
        repair: Option<&SignedHistoricalRepairLink>,
    ) {
        use rusqlite::params;
        let reservation = &authority.reservation;
        let sink = &authority.sink;
        let generation_seq = i64::try_from(reservation.generation_seq).unwrap();
        let committed_at = i64::try_from(authority.committed_at_ms).unwrap();
        let kind = if repair.is_some() {
            "successor_repair"
        } else {
            "ordinary"
        };
        let incident = repair.map(|link| link.link.incident_id.as_str());
        db.execute("INSERT INTO v2_shadow_generations VALUES(?1,?2,?3,?4,1,?5,?6,?7,?8,'committed',?9,?10,?11,
                8192,4210960,0,2,8192,?12-1,?12,'committed',NULL,'Successor marker fixture',?1,printf('%064d',1),'fixture','Successor marker fixture')",
            params![reservation.reservation_id,reservation.enrollment_id,authority.archive_id,generation_seq,authority.predecessor.reservation_id,
                authority.predecessor.checkpoint_sha256,kind,incident,authority.reserved_checkpoint_sha256,authority.namespace_root_sha256,
                authority.source_manifest_sha256_hex,committed_at]).unwrap();
        db.execute(
            "INSERT INTO v2_shadow_windows VALUES(?1,?2,?3,1,?4,?5,?6+86400000,?6)",
            params![
                reservation.reservation_id,
                authority.source_manifest_sha256_hex,
                authority.source_pin_sha256_hex,
                authority.layout_spec_ref,
                authority.encoder_revision,
                committed_at
            ],
        )
        .unwrap();
        db.execute("INSERT INTO v2_shadow_generation_signing_keys VALUES(?1,?2,?3,?4,?5,printf('%064d',1),?6,?7)",
            params![reservation.reservation_id,authority.signer_key_id,authority.verifying_key_b64,authority.signed_checkpoint_b64,authority.reserved_checkpoint_sha256,
                authority.frozen_plan_digest_hex,committed_at]).unwrap();
        db.execute(
            "INSERT INTO v2_shadow_proofs VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,'carrenc1',?10)",
            params![
                authority.proof_id,
                reservation.reservation_id,
                authority.reserved_checkpoint_sha256,
                authority.namespace_root_sha256,
                authority.replica_root_sha256_hex,
                canonical_digest(authority).unwrap(),
                sink.sink_id,
                sink.account_id,
                sink.endpoint_generation,
                committed_at
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO v2_shadow_commit_attestations VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                reservation.reservation_id,
                authority.proof_id,
                authority.signer_key_id,
                authority.replica_manifest_b64,
                authority.commit_attestation_b64,
                authority.commit_attestation_sha256_hex,
                authority.signature_b64,
                committed_at
            ],
        )
        .unwrap();
    }

    fn seed_published_marker(db: &rusqlite::Connection, retained: &RetainedMarker, now: i64) {
        use rusqlite::params;
        let marker = &retained.signed.marker;
        let authority = &marker.authority;
        let reservation = &authority.reservation;
        let sink = &authority.sink;
        let commitment = &retained.commitment;
        let locator = &commitment.locator;
        let attempt_id = &commitment.attempt_id;
        let generation_seq = i64::try_from(reservation.generation_seq).unwrap();
        let committed_at = i64::try_from(authority.committed_at_ms).unwrap();
        let encoded_bytes = i64::try_from(locator.encoded_bytes).unwrap();
        let repair = marker.repair.as_ref();
        seed_committed_generation(db, authority, repair);
        db.execute(
            "INSERT INTO v2_shadow_marker_intents VALUES(?1,?2,?3)",
            params![
                reservation.reservation_id,
                authority.commit_attestation_sha256_hex,
                committed_at
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO v2_shadow_marker_plans VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
            params![
                reservation.reservation_id,
                COMMIT_MARKER_SCHEMA,
                commitment.marker_sha256_hex,
                i64::try_from(retained.signed.canonical_bytes().unwrap().len()).unwrap(),
                encoded_bytes,
                marker.marker_key_id,
                authority.signer_key_id,
                retained.signed.signature_b64,
                now
            ],
        )
        .unwrap();
        db.execute("INSERT INTO v2_shadow_attempts(attempt_id,archive_id,reservation_id,generation_seq,ordinal,attempt_set_revision,kind,plan_binding_digest_hex,
                bucket,physical_key,incarnation_id,reserved_bytes,expected_capacity_revision,state,created_at_ms,deadline_ms,late_write_ends_at_ms,terminal_at_ms)
            VALUES(?1,?2,?3,?4,'marker',1,'marker_copy',?5,?6,?7,?1,0,0,'verified',?8-1,?8+60000,?8+60000,?8)",
            params![attempt_id,authority.archive_id,reservation.reservation_id,generation_seq,commitment.marker_sha256_hex,sink.sink_id,locator.object_name,now]).unwrap();
        db.execute("INSERT INTO v2_shadow_marker_evidence VALUES(?1,?2,?3,?4,?5,1,?6,?7,?8,?9,?10,?11,?12,?13)",
            params![reservation.reservation_id,attempt_id,sink.sink_id,sink.account_id,sink.endpoint_generation,
                locator.provider_file_id,locator.head_revision_id,locator.parent_id,locator.object_name,encoded_bytes,locator.cipher_sha256_hex,sha256_bytes(attempt_id.as_bytes()),now]).unwrap();
        if let Some(repair) = repair {
            let link = &repair.link;
            db.execute("INSERT INTO v2_shadow_loss_incidents VALUES(?1,?2,?3,?4,NULL,'committed_loss',1,printf('%064d',1),?5,'fixture','Successor marker fixture')",
                params![link.incident_id,reservation.enrollment_id,link.affected_reservation_id,link.affected_proof_id,committed_at-1]).unwrap();
            db.execute("INSERT INTO v2_shadow_repair_source_pins VALUES('repair-pin',?1,?2,NULL,?3,?4,NULL,?3,?5,printf('%064d',1),?6-1,?6+86400000)",
                params![link.incident_id,link.affected_reservation_id,authority.source_manifest_sha256_hex,authority.source_pin_sha256_hex,authority.namespace_root_sha256,committed_at]).unwrap();
            db.execute("INSERT INTO v2_shadow_repair_authorities VALUES(?1,?2,?3,?4,?3,'repair-pin',printf('%064d',1),?5)",
                params![reservation.reservation_id,link.incident_id,link.affected_reservation_id,link.affected_proof_id,committed_at]).unwrap();
            db.execute(
                "INSERT INTO v2_shadow_supersession_links VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                params![
                    reservation.reservation_id,
                    link.incident_id,
                    link.affected_reservation_id,
                    link.affected_proof_id,
                    authority.proof_id,
                    canonical_digest(repair).unwrap(),
                    STANDARD.encode(canonical(repair).unwrap()),
                    committed_at
                ],
            )
            .unwrap();
        }
    }

    fn migrated_published_chain(
        f: &Fixture,
        links: &[RetainedMarker],
    ) -> (rusqlite::Connection, i64) {
        use rusqlite::{config::DbConfig, params};
        let db = rusqlite::Connection::open_in_memory().unwrap();
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("migrations");
        let mut migrations = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "sql"))
            .collect::<Vec<_>>();
        migrations.sort();
        for path in migrations {
            db.execute_batch(&std::fs::read_to_string(path).unwrap())
                .unwrap();
        }
        let now = db
            .query_row(
                "SELECT CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        // Seed the synthetic post-publication snapshot. Real foreign keys
        // and CHECK constraints apply, and all triggers are on for verification.
        db.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false)
            .unwrap();
        db.execute_batch("PRAGMA foreign_keys=ON; BEGIN; PRAGMA defer_foreign_keys=ON;")
            .unwrap();
        seed_marker_scope(&db, f, now);
        for retained in links {
            seed_published_marker(&db, retained, now);
        }
        let a = &links.last().unwrap().signed.marker.authority;
        db.execute(
            "INSERT INTO v2_shadow_heads VALUES(?1,?2,?3,?4)",
            params![
                a.archive_id,
                i64::try_from(a.reservation.generation_seq).unwrap(),
                a.reservation.reservation_id,
                a.reserved_checkpoint_sha256
            ],
        )
        .unwrap();
        db.execute_batch("COMMIT;").unwrap();
        db.set_db_config(DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, true)
            .unwrap();
        (db, now)
    }

    #[test]
    fn initial_successor_verification_unblocks_repaired_anchor_signing() {
        use rusqlite::params;
        let f = Fixture::new();
        let (links, _) = f.repaired_history(&[(0, "loss-on-k")]);
        let links: Vec<_> = links
            .into_iter()
            .enumerate()
            .map(|(index, link)| {
                let marker = link.signed.marker;
                f.retain_with_repair(
                    marker.authority,
                    &format!("marker-attempt-{index}"),
                    marker.repair,
                )
                .0
            })
            .collect();
        let (db, now) = migrated_published_chain(&f, &links);
        let a = &links[2].signed.marker.authority;
        let r = &a.reservation;
        let generation_seq = i64::try_from(r.generation_seq).unwrap();
        let clock_ms = u64::try_from(now).unwrap();
        assert_eq!(
            db.query_row(ENROLLMENT_HEAD_SQL, [&r.enrollment_id], |row| {
                row.get::<_, String>("reservation_id")
            })
            .unwrap(),
            r.reservation_id
        );
        let verification_id = "marker-successor-verified";
        let verify = |sql: &str| {
            db.execute(
                sql,
                params![
                    verification_id,
                    r.reservation_id,
                    r.enrollment_id,
                    generation_seq,
                    now
                ],
            )
            .unwrap()
        };
        // Inject an unknown kind into the SELECT without weakening the
        // migrated generation CHECK or any trigger on the real tables.
        let unknown = format!("WITH v2_shadow_generations AS (
            SELECT reservation_id,enrollment_id,generation_seq,'unknown' AS kind FROM main.v2_shadow_generations)
            {INITIAL_MARKER_VERIFICATION_SQL}");
        assert_eq!(verify(&unknown), 0);
        assert_eq!(verify(INITIAL_MARKER_VERIFICATION_SQL), 1);
        assert_eq!(verify(INITIAL_MARKER_VERIFICATION_SQL), 0);
        let verification = db
            .query_row(LATEST_MARKER_VERIFICATION_SQL, [&r.reservation_id], |row| {
                Ok(MarkerVerification {
                    verification_id: row.get(0)?,
                    verified_at_ms: u64::try_from(row.get::<_, i64>(1)?).unwrap(),
                })
            })
            .unwrap();
        assert_eq!(verification.verification_id, verification_id);
        assert_eq!(verification.verified_at_ms, clock_ms);

        let history = history_for_authority(a, activation_rows(&db, &f).unwrap()).unwrap();
        let catalog =
            ChainCatalog::new(chain_rows(&links), &history, &a.verifying_key_b64).unwrap();
        let intent = AnchorSignIntent::new(
            proposed_anchor(a, &history, None, &catalog, verification, clock_ms).unwrap(),
        )
        .unwrap();
        let changes = db
            .execute(
                ANCHOR_INTENT_CAS_SQL,
                params![
                    r.enrollment_id,
                    intent.operation_id,
                    intent.intent_sha256_hex,
                    r.reservation_id,
                    serde_json::to_string(&intent.anchor).unwrap(),
                    now,
                    i64::try_from(intent.deadline_ms).unwrap(),
                    generation_seq,
                    intent.anchor.head.checkpoint_sha256,
                    i64::try_from(intent.anchor.anchor_revision).unwrap(),
                    intent.anchor.previous_anchor_sha256_hex
                ],
            )
            .unwrap();
        let AnchorWork::Sign(intent) = intent.after_cas(u64::try_from(changes).unwrap()).unwrap()
        else {
            panic!("verified successor must reach anchor signing");
        };
        assert_eq!(intent.anchor.head, a.head());
        assert!(intent.anchor.repaired_chain.is_some());
        intent
            .anchor
            .verify_metadata(&f.verify_metadata(&links))
            .unwrap();

        let signed = SignedHeadAnchor::sign(intent.anchor.clone(), &history, &f.signer).unwrap();
        assert_signed_anchor_insert(&db, &intent, &signed);
    }

    fn assert_signed_anchor_insert(
        db: &rusqlite::Connection,
        intent: &AnchorSignIntent,
        signed: &SignedHeadAnchor,
    ) {
        use rusqlite::params;
        let head = &signed.anchor;
        let insert = |verification_id: &str| {
            db.execute(
                INSERT_SIGNED_ANCHOR_SQL,
                params![
                    head.enrollment_id,
                    i64::try_from(head.anchor_revision).unwrap(),
                    head.previous_anchor_sha256_hex,
                    signed.digest().unwrap(),
                    HEAD_ANCHOR_SCHEMA,
                    head.head.reservation_id.as_ref().unwrap(),
                    i64::try_from(head.head.generation_seq).unwrap(),
                    head.head.checkpoint_sha256,
                    head.commit_attestation_sha256_hex,
                    verification_id,
                    i64::try_from(head.activation_seq).unwrap(),
                    head.policy_content_digest_hex,
                    head.signer_key_id,
                    STANDARD.encode(canonical(signed).unwrap()),
                    head.retained_metadata_sha256_hex,
                    i64::try_from(head.issued_at_ms).unwrap(),
                    intent.operation_id,
                    intent.intent_sha256_hex
                ],
            )
        };
        assert!(
            insert("wrong-verification")
                .unwrap_err()
                .to_string()
                .contains("shadow head anchor requires exact current verified marker")
        );
        assert_eq!(insert(&head.marker_verification_id).unwrap(), 1);
    }

    #[test]
    fn anchor_reads_remain_open_during_wave_two_admission_and_repair_stops() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE v2_shadow_enrollments(enrollment_id,archive_id,custody_domain_a,custody_domain_b,custody_signer_a,custody_signer_b);
            CREATE TABLE v2_shadow_heads(archive_id,reservation_id,generation_seq,checkpoint_sha256);
            CREATE TABLE v2_shadow_capabilities(enrollment_id,wave,admission_enabled,repair_enabled);
            CREATE TABLE v2_shadow_fresh_heads(enrollment_id,anchor_sha256_hex);
            INSERT INTO v2_shadow_enrollments VALUES('e','archive','a','b','signer-a','signer-b');
            INSERT INTO v2_shadow_heads VALUES('archive','successor',3,'checkpoint');
            INSERT INTO v2_shadow_capabilities VALUES('e',2,0,0);
            INSERT INTO v2_shadow_fresh_heads VALUES('e','exact-anchor');").unwrap();
        assert_eq!(
            db.query_row(ENROLLMENT_HEAD_SQL, ["e"], |r| r
                .get::<_, String>("reservation_id"))
                .unwrap(),
            "successor"
        );
        assert_eq!(
            db.query_row(FRESH_HEAD_ANCHOR_SQL, ["e"], |r| r.get::<_, String>(0))
                .unwrap(),
            "exact-anchor"
        );
    }
}
