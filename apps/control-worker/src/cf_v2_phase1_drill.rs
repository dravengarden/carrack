//! Immutable, independently scoped canary recovery drill evidence.
//! The operator attests actual offline custody and isolation. Control binds
//! that attestation to the exact committed D1 graph and unique online fetch
//! consent; it does not infer independence from a caller-selected mode label.
use carrack_backup_pack::recovery_v2::{
    RestoreAuthority, VerifiedRestoreAuthority, canonical_sha256,
};
use serde::{Deserialize, Serialize};
use worker::{
    Result,
    d1::{D1Database, D1PreparedStatement},
};

use crate::cf_v2_phase1_common::{CANARY_ID, DAY_MS, digest};
use crate::dataset_policy_support::{sha256_hex, value_opt_string, value_string, value_u64};

pub(crate) const DRILL_VALIDITY_MS: u64 = 90 * DAY_MS;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DrillEvidence {
    schema: String,
    run_id: String,
    authority_sha256_hex: String,
    custody_failure_domain: String,
    authority_escrow_sha256_hex: String,
    keyring_escrow_sha256_hex: String,
    keyring_export_sha256_hex: String,
    offline_evidence_sha256_hex: String,
    offline_started_at_ms: u64,
    offline_completed_at_ms: u64,
    input_only_filesystem: bool,
    private_network: bool,
    restored_membership_root_sha256_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fetch: Option<FetchEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fetch_evidence_sha256_hex: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct FetchEvidence {
    schema: String,
    consent_id: String,
    authority_sha256_hex: String,
    completed_at_ms: u64,
    revisions: Vec<FetchedRevision>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct FetchedRevision {
    ordinal: String,
    provider_file_id: String,
    head_revision_id: String,
    cipher_sha256_hex: String,
    encoded_bytes: u64,
}

fn valid_consent(value: &str) -> bool {
    value
        .strip_prefix("gdrive-restore-online-")
        .is_some_and(|id| id.len() >= 16 && carrack_cf_data_plane::auth::valid_safe_id(id, 96))
}

impl DrillEvidence {
    pub(crate) const fn requested_expiry(&self) -> u64 {
        self.offline_completed_at_ms
            .saturating_add(DRILL_VALIDITY_MS)
    }

    fn matches(
        &self,
        kind: &str,
        grant: Option<&str>,
        authority: &VerifiedRestoreAuthority,
        export: &str,
        now: u64,
    ) -> bool {
        let g = &authority.authority.generation;
        if self.schema != "carrack-v2-drill-evidence/v1"
            || !carrack_cf_data_plane::auth::valid_safe_id(&self.run_id, 128)
            || self.run_id.len() < 16
            || self.authority_sha256_hex != authority.authority_sha256
            || self.keyring_export_sha256_hex != export
            || self.restored_membership_root_sha256_hex != g.logical_membership_root_sha256
            || [
                &self.authority_escrow_sha256_hex,
                &self.keyring_escrow_sha256_hex,
                &self.offline_evidence_sha256_hex,
            ]
            .into_iter()
            .any(|v| !digest(v))
            || !self.input_only_filesystem
            || !self.private_network
            || self.offline_started_at_ms < g.committed_at_ms
            || self.offline_completed_at_ms < self.offline_started_at_ms
            || self.offline_completed_at_ms > now.saturating_add(15_000)
            || self.offline_completed_at_ms.saturating_add(DAY_MS) < now
        {
            return false;
        }
        match (
            kind,
            self.custody_failure_domain.as_str(),
            self.fetch.as_ref(),
            self.fetch_evidence_sha256_hex.as_deref(),
            grant,
        ) {
            ("local_dir_restore", "macbook-air", None, None, None) => true,
            ("api_clean_restore", "falcon", Some(fetch), Some(fetch_digest), Some(grant)) => {
                fetch.schema == "carrack-v2-fetch-evidence/v1"
                    && valid_consent(grant)
                    && fetch.consent_id == grant
                    && fetch.authority_sha256_hex == self.authority_sha256_hex
                    && fetch.completed_at_ms >= g.committed_at_ms
                    && fetch.completed_at_ms <= self.offline_started_at_ms
                    && serde_json::to_value(fetch)
                        .ok()
                        .and_then(|v| canonical_sha256(&v).ok())
                        .is_some_and(|d| d == fetch_digest)
                    && fetch.revisions.len() == authority.replica_manifest.entries.len()
                    && fetch
                        .revisions
                        .iter()
                        .zip(&authority.replica_manifest.entries)
                        .all(|(a, b)| {
                            a.ordinal == b.ordinal
                                && a.provider_file_id == b.provider_file_id
                                && a.head_revision_id == b.head_revision_id
                                && a.cipher_sha256_hex == b.cipher_sha256_hex
                                && a.encoded_bytes == b.encoded_bytes
                        })
            }
            _ => false,
        }
    }
}

pub(crate) struct ValidatedDrill {
    pub proof_id: String,
}

pub(crate) async fn validate(
    db: &D1Database,
    evidence: &DrillEvidence,
    kind: &str,
    grant: Option<&str>,
    now: u64,
) -> Result<Option<ValidatedDrill>> {
    let Some(bytes) = crate::cf_v2_phase1_generation::committed_authority(db, CANARY_ID, 1).await?
    else {
        return Ok(None);
    };
    let Ok(authority) = RestoreAuthority::parse_and_verify(&bytes, &evidence.authority_sha256_hex)
    else {
        return Ok(None);
    };
    let Some(export)=db.prepare("SELECT export_sha256_hex FROM v2_generation_escrow_bindings WHERE dataset_id=?1 AND generation_seq=1")
        .bind(&[value_string(CANARY_ID)])?.first::<String>(Some("export_sha256_hex")).await? else {return Ok(None);};
    if !evidence.matches(kind, grant, &authority, &export, now) {
        return Ok(None);
    }
    Ok(Some(ValidatedDrill {
        proof_id: authority.authority.proof.proof_id,
    }))
}

impl ValidatedDrill {
    pub(crate) fn insert(
        &self,
        db: &D1Database,
        receipt_id: &str,
        kind: &str,
        evidence: &DrillEvidence,
        now: u64,
    ) -> Result<D1PreparedStatement> {
        let json = serde_json::to_string(evidence)?;
        db.prepare("INSERT INTO v2_canary_drill_evidence(receipt_id,dataset_id,generation_seq,proof_id,mode,run_id,
            online_consent_id,offline_evidence_sha256_hex,authority_sha256_hex,keyring_export_sha256_hex,custody_failure_domain,evidence_json,evidence_sha256_hex,recorded_at_ms)
            VALUES(?1,'canary-v2-google-001',1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)")
            .bind(&[value_string(receipt_id),value_string(&self.proof_id),value_string(kind),value_string(&evidence.run_id),
                value_opt_string(evidence.fetch.as_ref().map(|f|f.consent_id.as_str())),value_string(&evidence.offline_evidence_sha256_hex),
                value_string(&evidence.authority_sha256_hex),value_string(&evidence.keyring_export_sha256_hex),value_string(&evidence.custody_failure_domain),
                value_string(&json),value_string(&sha256_hex(&json)),value_u64(now)?])
    }
}

/// Target-scoped shadow qualification. M1 accepts the exact pinned
/// anchored snapshot, not a discovery/latest-head claim. No shadow result
/// enters the legacy restore-receipt/proof graph.
#[allow(
    dead_code,
    reason = "P2-06/P2-07 consume the signed target contract; P2-11 wires acceptance"
)]
pub(crate) mod shadow {
    use super::DRILL_VALIDITY_MS;
    use crate::cf_v2_dual_run_enrollment::repair_capability;
    use crate::cf_v2_phase1_common::{
        digest, invalid,
        shadow::{
            self as common, Operation, ReservationRef, canonical, canonical_digest, require,
            safe_id,
        },
    };
    use crate::dataset_policy_support::{value_string, value_u64};
    use carrack_backup_pack::recovery_v2::verify_checkpoint_signature;
    use serde::{Deserialize, Serialize};
    use serde_json::{Value, json};
    use worker::{Env, Request, Response, Result, d1::D1Database};

    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct DrillTarget {
        pub(crate) reservation_id: String,
        pub(crate) proof_id: String,
    }

    /// P2-07 freezes this exact ordered commitment when sealing a batch.
    /// Input is sorted by reservation identity; no duplicates or extra
    /// targets, even when a loss exclusion will subsequently be reported.
    pub(crate) fn target_set_digest(targets: &[DrillTarget]) -> Result<String> {
        require(
            (1..=2).contains(&targets.len())
                && targets
                    .windows(2)
                    .all(|p| p[0].reservation_id < p[1].reservation_id)
                && targets
                    .iter()
                    .all(|t| safe_id(&t.reservation_id) && safe_id(&t.proof_id)),
            "Noncanonical drill target set",
        )?;
        canonical_digest(&("carrack-v2-shadow-drill-targets/v1", targets))
    }

    #[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[serde(rename_all = "snake_case")]
    pub(crate) enum DrillMode {
        ApiCleanRestore,
        LocalDirRestore,
    }
    impl DrillMode {
        const fn as_str(self) -> &'static str {
            match self {
                Self::ApiCleanRestore => "api_clean_restore",
                Self::LocalDirRestore => "local_dir_restore",
            }
        }
    }

    #[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[serde(rename_all = "snake_case")]
    pub(crate) enum Disposition {
        Qualified,
        Failed,
        MetadataOnly,
        ExcludedConfirmedLoss,
    }

    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct GenerationEvidence {
        pub(crate) reservation_id: String,
        pub(crate) generation_seq: u64,
        pub(crate) proof_id: String,
        pub(crate) checkpoint_sha256_hex: String,
        pub(crate) authority_digest_hex: String,
        pub(crate) replica_root_sha256_hex: String,
        pub(crate) namespace_root_sha256_hex: String,
        pub(crate) disposition: Disposition,
        pub(crate) incident_id: Option<String>,
        /// Digest of the finite verifier's authenticated metadata/payload
        /// evidence, not an assertion that an unavailable payload was read.
        pub(crate) evidence_sha256_hex: String,
    }

    impl GenerationEvidence {
        fn valid(&self, seq: u64) -> bool {
            self.generation_seq == seq
                && safe_id(&self.reservation_id)
                && safe_id(&self.proof_id)
                && [
                    self.checkpoint_sha256_hex.as_str(),
                    &self.authority_digest_hex,
                    &self.replica_root_sha256_hex,
                    &self.namespace_root_sha256_hex,
                    &self.evidence_sha256_hex,
                ]
                .into_iter()
                .all(digest)
                && (self.disposition == Disposition::ExcludedConfirmedLoss)
                    == self.incident_id.is_some()
                && self.incident_id.as_deref().is_none_or(safe_id)
        }
    }

    /// Canonical header signed by a pinned independent custody signer.
    /// The finite verification lane can page the metadata chain and restore
    /// targets separately. It signs the ordered complete evidence root
    /// only after all pages have been independently verified.
    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct DrillStatement {
        pub(crate) schema: String,
        pub(crate) receipt_id: String,
        pub(crate) enrollment_id: String,
        pub(crate) batch_id: String,
        pub(crate) anchor_revision: u64,
        pub(crate) anchor_sha256_hex: String,
        pub(crate) target_set_sha256_hex: String,
        pub(crate) chain_metadata_sha256_hex: String,
        pub(crate) mode: DrillMode,
        pub(crate) custody_domain: String,
        pub(crate) custody_signer: String,
        pub(crate) chain_generation_count: u64,
        pub(crate) generation_evidence_root_sha256_hex: String,
        pub(crate) verified_at_ms: u64,
        pub(crate) expires_at_ms: u64,
    }

    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct DrillRequest {
        pub(crate) statement: DrillStatement,
        pub(crate) signature_b64: String,
        /// In increasing committed generation order. One aggregate receipt
        /// can be sealed only after all finite verification pages finish.
        pub(crate) generations: Vec<GenerationEvidence>,
        pub(crate) audit_reason: String,
    }

    pub(crate) fn evidence_root(generations: &[GenerationEvidence]) -> Result<String> {
        require(
            !generations.is_empty()
                && generations.len() <= common::MAX_MEMBERS
                && generations
                    .iter()
                    .enumerate()
                    .all(|(i, g)| g.valid(i as u64 + 1)),
            "Drill evidence must cover a bounded complete ordered chain",
        )?;
        canonical_digest(&(
            "carrack-v2-shadow-drill-generation-evidence/v1",
            generations,
        ))
    }

    fn times_valid(s: &DrillStatement, now: u64) -> bool {
        s.verified_at_ms > 0
            && s.verified_at_ms <= now
            && now - s.verified_at_ms <= 60_000
            && s.expires_at_ms > now
            && s.expires_at_ms - s.verified_at_ms <= DRILL_VALIDITY_MS
    }

    #[derive(Deserialize)]
    struct Batch {
        enrollment_id: String,
        anchor_revision: u64,
        anchor_sha256_hex: String,
        target_set_sha256_hex: String,
        retained_metadata_sha256_hex: String,
        generation_seq: u64,
        target_count: u64,
        sealed_at_ms: u64,
        custody_domain_a: String,
        custody_domain_b: String,
        custody_signer_a: String,
        custody_signer_b: String,
    }

    fn custody_matches(batch: &Batch, s: &DrillStatement) -> bool {
        batch.custody_domain_a != batch.custody_domain_b
            && batch.custody_signer_a != batch.custody_signer_b
            && ((s.custody_domain == batch.custody_domain_a
                && s.custody_signer == batch.custody_signer_a)
                || (s.custody_domain == batch.custody_domain_b
                    && s.custody_signer == batch.custody_signer_b))
    }

    const DRILL_RECEIPT_SQL:&str="INSERT INTO v2_shadow_drill_receipts(receipt_id,batch_id,mode,custody_domain,custody_signer,anchor_sha256_hex,target_set_sha256_hex,
        signed_result_sha256_hex,chain_metadata_sha256_hex,verified_at_ms,expires_at_ms)
        SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11
        WHERE NOT EXISTS(SELECT 1 FROM v2_shadow_drill_receipts r WHERE r.batch_id=?2 AND r.mode!=?3 AND (r.custody_domain=?4 OR r.custody_signer=?5))
        AND EXISTS(SELECT 1 FROM v2_shadow_drill_batches b JOIN v2_shadow_anchored_heads a USING(enrollment_id,anchor_revision)
         JOIN v2_shadow_enrollments e USING(enrollment_id) JOIN v2_shadow_heads h ON h.archive_id=e.archive_id
         WHERE b.batch_id=?2 AND b.enrollment_id=?12 AND b.anchor_revision=?13 AND a.anchor_sha256_hex=?6
          AND h.reservation_id=a.reservation_id AND h.generation_seq=a.generation_seq AND h.checkpoint_sha256=a.checkpoint_sha256_hex)";

    pub(crate) async fn accept(db: &D1Database, key: &str, input: &DrillRequest) -> Result<Value> {
        let s = &input.statement;
        let op = Operation::new(&format!("drill:accept:{}", s.batch_id), key, input)?;
        if let Some(replay) = op.replay(db).await? {
            return Ok(replay);
        }
        common::valid_reason(&input.audit_reason)?;
        let now = common::now(db).await?;
        require(
            s.schema == "carrack-v2-shadow-drill-result/v1"
                && safe_id(&s.enrollment_id)
                && safe_id(&s.batch_id)
                && safe_id(&s.receipt_id)
                && times_valid(s, now)
                && s.chain_generation_count == input.generations.len() as u64
                && evidence_root(&input.generations)? == s.generation_evidence_root_sha256_hex,
            "Invalid finite signed shadow drill result or expiry",
        )?;
        let batch=db.prepare("SELECT b.enrollment_id,b.anchor_revision,a.anchor_sha256_hex,b.target_set_sha256_hex,a.retained_metadata_sha256_hex,
            a.generation_seq,b.target_count,z.sealed_at_ms,e.custody_domain_a,e.custody_domain_b,e.custody_signer_a,e.custody_signer_b
            FROM v2_shadow_drill_batches b JOIN v2_shadow_drill_batch_seals z USING(batch_id)
            JOIN v2_shadow_anchored_heads a USING(enrollment_id,anchor_revision) JOIN v2_shadow_enrollments e USING(enrollment_id)
            WHERE b.batch_id=?1")
            .bind(&[value_string(&s.batch_id)])?.first::<Batch>(None).await?.ok_or_else(||invalid("Missing sealed anchored drill batch"))?;
        require(
            batch.enrollment_id == s.enrollment_id
                && batch.anchor_revision == s.anchor_revision
                && batch.anchor_sha256_hex == s.anchor_sha256_hex
                && batch.target_set_sha256_hex == s.target_set_sha256_hex
                && batch.retained_metadata_sha256_hex == s.chain_metadata_sha256_hex
                && batch.generation_seq == s.chain_generation_count
                && batch.sealed_at_ms <= s.verified_at_ms
                && custody_matches(&batch, s),
            "Drill snapshot, metadata root or pinned custody mismatch",
        )?;
        verify_checkpoint_signature(&canonical(s)?, &input.signature_b64, &s.custody_signer)
            .map_err(|_| invalid("Invalid independent custody signature"))?;
        let targets=db.prepare("SELECT reservation_id,proof_id FROM v2_shadow_drill_targets WHERE batch_id=?1 ORDER BY reservation_id LIMIT 3")
            .bind(&[value_string(&s.batch_id)])?.all().await?.results::<DrillTarget>()?;
        require(
            targets.len() as u64 == batch.target_count
                && target_set_digest(&targets)? == s.target_set_sha256_hex,
            "Exact sealed drill target commitment drifted",
        )?;
        for g in &input.generations {
            let target = targets
                .iter()
                .any(|t| t.reservation_id == g.reservation_id && t.proof_id == g.proof_id);
            require(
                g.disposition == Disposition::ExcludedConfirmedLoss
                    || target
                        == matches!(g.disposition, Disposition::Qualified | Disposition::Failed),
                "Non-target payload reported or missing target disposition",
            )?;
        }
        let signed_sha = canonical_digest(&(s, &input.signature_b64))?;
        let receipt = db.prepare(DRILL_RECEIPT_SQL).bind(&[
            value_string(&s.receipt_id),
            value_string(&s.batch_id),
            value_string(s.mode.as_str()),
            value_string(&s.custody_domain),
            value_string(&s.custody_signer),
            value_string(&s.anchor_sha256_hex),
            value_string(&s.target_set_sha256_hex),
            value_string(&signed_sha),
            value_string(&s.chain_metadata_sha256_hex),
            value_u64(s.verified_at_ms)?,
            value_u64(s.expires_at_ms)?,
            value_string(&s.enrollment_id),
            value_u64(s.anchor_revision)?,
        ])?;
        let mut writes = vec![receipt];
        // The row guards bind each committed proof/root plus any exact
        // confirmed-loss incident open at the batch's captured snapshot.
        // A conflict aborts the entire result; a partial receipt never seals.
        for page in input.generations.chunks(common::MAX_PAGE) {
            writes.push(db.prepare("INSERT INTO v2_shadow_drill_generation_evidence(receipt_id,reservation_id,generation_seq,proof_id,checkpoint_sha256_hex,
              authority_digest_hex,replica_root_sha256_hex,namespace_root_sha256_hex,disposition,incident_id,evidence_sha256_hex)
              SELECT ?1,json_extract(j.value,'$.reservation_id'),json_extract(j.value,'$.generation_seq'),json_extract(j.value,'$.proof_id'),
                json_extract(j.value,'$.checkpoint_sha256_hex'),json_extract(j.value,'$.authority_digest_hex'),json_extract(j.value,'$.replica_root_sha256_hex'),
                json_extract(j.value,'$.namespace_root_sha256_hex'),json_extract(j.value,'$.disposition'),json_extract(j.value,'$.incident_id'),
                json_extract(j.value,'$.evidence_sha256_hex') FROM json_each(?2) j ORDER BY CAST(j.key AS INTEGER)")
                .bind(&[value_string(&s.receipt_id),value_string(&serde_json::to_string(page)?)])?);
        }
        writes.push(
            db.prepare("INSERT INTO v2_shadow_drill_seals(receipt_id,sealed_at_ms) VALUES(?1,?2)")
                .bind(&[value_string(&s.receipt_id), value_u64(now)?])?,
        );
        op.complete(db,writes,"shadow_drill_accepted",&s.receipt_id,&input.audit_reason,now,
            json!({"receipt_id":s.receipt_id,"batch_id":s.batch_id,"mode":s.mode,"custody_domain":s.custody_domain,
                "signed_result_sha256_hex":signed_sha,"expires_at_ms":s.expires_at_ms,"sealed":true})).await
    }

    pub(crate) async fn receipt_handler(
        request: &mut Request,
        db: &D1Database,
    ) -> Result<Response> {
        let (key, input) = match common::read::<DrillRequest>(request, 4 * 1024 * 1024).await? {
            Ok(v) => v,
            Err(r) => return Ok(r),
        };
        common::response(accept(db, &key, &input).await)
    }

    #[derive(Deserialize, Serialize)]
    pub(crate) struct SuccessorQualification {
        pub(crate) proof_id: String,
        pub(crate) signed_link_sha256_hex: String,
        pub(crate) anchor_revision: u64,
        pub(crate) anchor_sha256_hex: String,
        pub(crate) qualified_at_ms: u64,
        pub(crate) expires_at_ms: u64,
    }

    const SUCCESSOR_QUALIFICATION_SQL: &str = "SELECT q.proof_id,l.signed_link_sha256_hex,
        a.anchor_revision,a.anchor_sha256_hex,q.qualified_at_ms,q.expires_at_ms
      FROM v2_shadow_generations g JOIN v2_shadow_anchored_heads a USING(enrollment_id,reservation_id)
      JOIN v2_shadow_supersession_links l ON l.successor_reservation_id=g.reservation_id AND l.incident_id=g.repair_incident_id
      JOIN v2_shadow_drill_qualification q ON q.reservation_id=g.reservation_id AND q.proof_id=l.successor_proof_id
      WHERE g.enrollment_id=?1 AND g.reservation_id=?2 AND g.generation_seq=?3 AND g.state='committed' AND g.kind='successor_repair'
        AND l.incident_id=?4 AND a.generation_seq=g.generation_seq AND a.checkpoint_sha256_hex=g.reserved_checkpoint_sha256
        AND EXISTS(SELECT 1 FROM v2_shadow_capabilities c JOIN v2_shadow_current_policies p USING(enrollment_id,activation_seq)
          WHERE c.enrollment_id=g.enrollment_id AND c.wave=2 AND c.repair_enabled=1 AND c.revision=?5 AND p.state IN ('active','paused'))
      ORDER BY q.qualified_at_ms DESC,q.expires_at_ms DESC,a.anchor_revision DESC LIMIT 1";

    /// Exact committed successor qualification for the incident reconciler.
    /// The D1 view requires both modes, distinct domains and fresh evidence
    /// for the successor proof. An exclusion of the affected proof never counts.
    #[allow(
        dead_code,
        reason = "P2-05/P2-06/P2-08/P2-09/P2-11 M2 consume Wave 2 supersession hooks"
    )]
    pub(crate) async fn successor_qualification(
        env: &Env,
        db: &D1Database,
        r: &ReservationRef,
        incident_id: &str,
    ) -> Result<Option<SuccessorQualification>> {
        require(
            r.valid() && safe_id(incident_id),
            "Invalid successor qualification scope",
        )?;
        let Some(cap) = repair_capability(env, db, &r.enrollment_id).await? else {
            return Ok(None);
        };
        db.prepare(SUCCESSOR_QUALIFICATION_SQL)
            .bind(&[
                value_string(&r.enrollment_id),
                value_string(&r.reservation_id),
                value_u64(r.generation_seq)?,
                value_string(incident_id),
                value_u64(cap.revision)?,
            ])?
            .first(None)
            .await
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn evidence(seq: u64) -> GenerationEvidence {
            GenerationEvidence {
                reservation_id: format!("r{seq}"),
                generation_seq: seq,
                proof_id: format!("p{seq}"),
                checkpoint_sha256_hex: "a".repeat(64),
                authority_digest_hex: "b".repeat(64),
                replica_root_sha256_hex: "c".repeat(64),
                namespace_root_sha256_hex: "d".repeat(64),
                disposition: Disposition::Qualified,
                incident_id: None,
                evidence_sha256_hex: "e".repeat(64),
            }
        }

        #[test]
        fn full_chain_evidence_and_exact_exclusion_are_committed() {
            let rows = vec![evidence(1), evidence(2)];
            let root = evidence_root(&rows).unwrap();
            assert!(evidence_root(&[evidence(2)]).is_err());
            let mut changed = rows;
            changed[0].disposition = Disposition::ExcludedConfirmedLoss;
            assert!(evidence_root(&changed).is_err());
            changed[0].incident_id = Some("confirmed-loss-1".into());
            assert_ne!(root, evidence_root(&changed).unwrap());
        }

        #[test]
        fn drill_target_digest_is_ordered_and_unique() {
            let a = DrillTarget {
                reservation_id: "a".into(),
                proof_id: "proof-a".into(),
            };
            let b = DrillTarget {
                reservation_id: "b".into(),
                proof_id: "proof-b".into(),
            };
            assert!(target_set_digest(&[a.clone(), b.clone()]).is_ok());
            assert!(target_set_digest(&[b, a.clone()]).is_err());
            assert!(target_set_digest(&[a.clone(), a]).is_err());
        }
    }
}
