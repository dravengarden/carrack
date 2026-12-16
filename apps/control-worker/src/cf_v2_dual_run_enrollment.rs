//! Isolated shadow enrollment and policy activation. V1 receipts are only
//! inputs to a bounded snapshot/anti-join; no source owner or receipt is changed.
//! Route registration and operator/approval authentication belong to P2-11.

#![allow(
    dead_code,
    reason = "P2-11 wires these independent shadow routes; P2-08 drives the finite reconciler"
)]

use carrack_backup_contract::dataset_policy::{
    ShadowArchiveIdentity, ShadowDatasetPolicySpec, ShadowSourceIdentity,
};
use carrack_backup_pack::canonical_physical_root_slug;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use worker::{Env, Request, Response, Result, d1::D1Database};

use crate::cf_v2_phase1_common::{
    digest, invalid,
    shadow::{self, ACTOR, MAX_PAGE, Operation, canonical_digest, require, safe_id},
};
use crate::dataset_policy_repository::shadow::{
    self as repository, ShadowActivationRecord, ShadowActivationRequest, ShadowBaselineMember,
    ShadowPolicyApproval,
};
use crate::dataset_policy_support::{
    json_response,
    shadow::{ShadowPolicyPreview, compile_shadow_preview},
    value_opt_string, value_string, value_u64,
};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CampaignBinding {
    pub(crate) campaign_id: String,
    pub(crate) start_at_ms: u64,
    pub(crate) end_at_ms: u64,
    pub(crate) baseline_sha256_hex: String,
    pub(crate) subcap_nano_usd: u64,
    pub(crate) approval_sha256_hex: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateEnrollment {
    pub(crate) enrollment_id: String,
    pub(crate) identity: ShadowArchiveIdentity,
    pub(crate) source: ShadowSourceIdentity,
    pub(crate) max_baseline_pairs: u64,
    pub(crate) custody_domain_a: String,
    pub(crate) custody_domain_b: String,
    /// Canonical padded Ed25519 public keys, pinned individually by the
    /// enrollment approval. Never accept a signer selected by a drill.
    pub(crate) custody_signer_a: String,
    pub(crate) custody_signer_b: String,
    pub(crate) campaign: CampaignBinding,
    pub(crate) audit_reason: String,
}

fn offline_domain(domain: &str) -> bool {
    safe_id(domain)
        && domain == domain.to_ascii_lowercase()
        && !matches!(domain, "hawk" | "cloudflare")
}

impl CreateEnrollment {
    fn validate(&self) -> Result<()> {
        let id = &self.identity;
        let source = &self.source;
        require(
            safe_id(&self.enrollment_id)
                && safe_id(&id.dataset_id)
                && id.dataset_id == id.archive_id
                && canonical_physical_root_slug(&id.archive_id).ok().as_ref()
                    == Some(&id.physical_root_slug)
                && id.dataset_id != crate::cf_v2_phase1_common::CANARY_ID
                && safe_id(&source.identity.dataset_id)
                && safe_id(&source.stream_id)
                && source.replayability
                    == carrack_backup_contract::dataset_policy::Replayability::UnreplayableRealtime
                && self.max_baseline_pairs <= shadow::MAX_BASELINE_PAIRS
                && offline_domain(&self.custody_domain_a)
                && offline_domain(&self.custody_domain_b)
                && self.custody_domain_a != self.custody_domain_b
                && self.custody_signer_a != self.custody_signer_b
                && [&self.custody_signer_a, &self.custody_signer_b]
                    .into_iter()
                    .all(|s| carrack_backup_pack::recovery_v2::checkpoint_signer_key_id(s).is_ok())
                && safe_id(&self.campaign.campaign_id)
                && digest(&self.campaign.baseline_sha256_hex)
                && digest(&self.campaign.approval_sha256_hex),
            "Invalid independent shadow identity, custody, or campaign",
        )?;
        crate::cf_v2_rollout_budget::shadow::validate_campaign(
            self.campaign.start_at_ms,
            self.campaign.end_at_ms,
            &[self.campaign.subcap_nano_usd],
        )?;
        shadow::valid_reason(&self.audit_reason)
    }
}

/// Create only an independent identity already reserved through the dataset
/// registry. A campaign cannot be reset by a second enrollment. The first
/// campaign and each subcap are explicitly bound before any activation.
pub(crate) async fn create(db: &D1Database, key: &str, input: &CreateEnrollment) -> Result<Value> {
    let op = Operation::new(
        &format!("enrollment:create:{}", input.enrollment_id),
        key,
        input,
    )?;
    if let Some(replay) = op.replay(db).await? {
        return Ok(replay);
    }
    input.validate()?;
    let now = shadow::now(db).await?;
    let id = &input.identity;
    let src = &input.source.identity;
    let c = &input.campaign;
    let enrollment=db.prepare(
        "INSERT INTO v2_shadow_enrollments(enrollment_id,dataset_id,archive_id,physical_root_slug,source_dataset_id,stream_id,
           source_archive_id,source_root_slug,replayability,max_baseline_pairs,custody_domain_a,custody_domain_b,custody_signer_a,
           custody_signer_b,created_at_ms,actor,audit_reason,extra_pairs)
         VALUES(?1,?2,?2,?3,?4,?5,?6,?7,'unreplayable_realtime',min(?8,4096),?9,?10,?11,?12,?13,?14,?15,max(?8-4096,0))"
    ).bind(&[value_string(&input.enrollment_id),value_string(&id.dataset_id),value_string(&id.physical_root_slug),
        value_string(&src.dataset_id),value_string(&input.source.stream_id),value_string(&src.archive_id),
        value_string(&src.physical_root_slug),value_u64(input.max_baseline_pairs)?,value_string(&input.custody_domain_a),
        value_string(&input.custody_domain_b),value_string(&input.custody_signer_a),value_string(&input.custody_signer_b),
        value_u64(now)?,value_string(ACTOR),value_string(&input.audit_reason)])?;
    let campaign=db.prepare(
        "INSERT INTO v2_shadow_campaigns(campaign_id,start_at_ms,end_at_ms,soft_ceiling_nano_usd,admission_stop_nano_usd,baseline_sha256_hex,actor,audit_reason)
         SELECT ?1,?2,?3,1000000000,800000000,?4,?5,?6 WHERE NOT EXISTS(SELECT 1 FROM v2_shadow_campaigns)"
    ).bind(&[value_string(&c.campaign_id),value_u64(c.start_at_ms)?,value_u64(c.end_at_ms)?,
        value_string(&c.baseline_sha256_hex),value_string(ACTOR),value_string(&input.audit_reason)])?;
    // A missing or changed campaign produces a NOT NULL violation rather
    // than an acknowledged no-op. The subcap sum is guarded by 0127.
    let binding=db.prepare(
        "INSERT INTO v2_shadow_campaign_enrollments(enrollment_id,campaign_id,subcap_nano_usd,approval_sha256_hex)
         VALUES(?1,(SELECT campaign_id FROM v2_shadow_campaigns WHERE campaign_id=?2 AND start_at_ms=?3 AND end_at_ms=?4 AND baseline_sha256_hex=?5),?6,?7)"
    ).bind(&[value_string(&input.enrollment_id),value_string(&c.campaign_id),value_u64(c.start_at_ms)?,
        value_u64(c.end_at_ms)?,value_string(&c.baseline_sha256_hex),value_u64(c.subcap_nano_usd)?,value_string(&c.approval_sha256_hex)])?;
    op.complete(db,vec![enrollment,campaign,binding],"shadow_enrollment_created",&input.enrollment_id,&input.audit_reason,now,
        json!({"enrollment_id":input.enrollment_id,"identity":input.identity,"source":input.source,"campaign_id":c.campaign_id,
            "subcap_nano_usd":c.subcap_nano_usd,"activation_seq":0,"revision":0,"intake_enabled":false})).await
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PreviewRequest {
    pub(crate) enrollment_id: String,
    pub(crate) spec: ShadowDatasetPolicySpec,
}

pub(crate) async fn preview(
    db: &D1Database,
    input: &PreviewRequest,
) -> Result<ShadowPolicyPreview> {
    compile_shadow_preview(
        db,
        &input.enrollment_id,
        &input.spec,
        shadow::now(db).await?,
    )
    .await
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ApprovePolicy {
    pub(crate) enrollment_id: String,
    pub(crate) spec: ShadowDatasetPolicySpec,
    pub(crate) preview_digest_hex: String,
    pub(crate) approval_id: String,
    pub(crate) expires_at_ms: u64,
    pub(crate) audit_reason: String,
}

/// Only the separate dataset-policy approval authority may call this
/// operation. P2-11 must not route it under ordinary executor/operator auth.
pub(crate) async fn approve(db: &D1Database, key: &str, input: &ApprovePolicy) -> Result<Value> {
    let op = Operation::new(
        &format!("policy:approve:{}", input.enrollment_id),
        key,
        input,
    )?
    .policy_approval();
    if let Some(replay) = op.replay(db).await? {
        return Ok(replay);
    }
    shadow::valid_reason(&input.audit_reason)?;
    let now = shadow::now(db).await?;
    let preview = compile_shadow_preview(db, &input.enrollment_id, &input.spec, now).await?;
    let approval = ShadowPolicyApproval {
        approval_id: input.approval_id.clone(),
        preview_digest_hex: input.preview_digest_hex.clone(),
        actor: "dataset-policy-approval-token".into(),
        audit_reason: input.audit_reason.clone(),
        approved_at_ms: now,
        expires_at_ms: input.expires_at_ms,
    };
    let write = repository::approval_statement(db, &preview, &approval)?;
    op.complete(db,vec![write],"shadow_policy_approved",&input.enrollment_id,&input.audit_reason,now,
        json!({"enrollment_id":input.enrollment_id,"approval_id":input.approval_id,"preview_digest_hex":input.preview_digest_hex,
            "expected_activation_seq":preview.expected_activation_seq,"expected_policy_revision":preview.expected_policy_revision,
            "expires_at_ms":input.expires_at_ms})).await
}

// The repository's single INSERT has the bounded capture trigger. Do not
// approximate the capture using a read-before-write count or later pages.
pub(crate) async fn activate(
    env: &Env,
    db: &D1Database,
    input: &ShadowActivationRequest,
) -> Result<ShadowActivationRecord> {
    let recorded = db
        .prepare("SELECT operation_id FROM v2_shadow_policy_activations WHERE operation_id=?1")
        .bind(&[value_string(&input.operation_id)])?
        .first::<String>(Some("operation_id"))
        .await?
        .is_some();
    if !recorded {
        require(
            shadow::admission_enabled(env),
            "Shadow admission switch is disabled",
        )?;
        require(
            db.prepare(
                "SELECT enrollment_id FROM v2_shadow_campaign_enrollments WHERE enrollment_id=?1",
            )
            .bind(&[value_string(&input.enrollment_id)])?
            .first::<String>(Some("enrollment_id"))
            .await?
            .is_some(),
            "Missing immutable campaign enrollment",
        )?;
    }
    repository::activate(db, input, ACTOR, shadow::now(db).await?).await
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PolicyStateRequest {
    pub(crate) enrollment_id: String,
    pub(crate) activation_seq: u64,
    pub(crate) expected_revision: u64,
    pub(crate) state: PolicyState,
    pub(crate) audit_reason: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum PolicyState {
    Active,
    Paused,
    Closed,
}

impl PolicyState {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Paused => "paused",
            Self::Closed => "closed",
        }
    }
}

/// Pause gates intake/reservation only. The D1 live-work view still includes
/// paused reservations. Closed is terminal and cannot silently abandon work.
pub(crate) async fn set_state(
    env: &Env,
    db: &D1Database,
    key: &str,
    input: &PolicyStateRequest,
) -> Result<Value> {
    let op = Operation::new(&format!("policy:state:{}", input.enrollment_id), key, input)?;
    if let Some(replay) = op.replay(db).await? {
        return Ok(replay);
    }
    if matches!(input.state, PolicyState::Active) {
        require(
            shadow::admission_enabled(env),
            "Shadow admission switch is disabled",
        )?;
    }
    shadow::valid_reason(&input.audit_reason)?;
    let now = shadow::now(db).await?;
    let revision = input
        .expected_revision
        .checked_add(1)
        .ok_or_else(|| invalid("Policy revision overflow"))?;
    // In Wave 1 closing is allowed only after all admitted work is terminal.
    // Use a transaction-time probe, not a stale count read before the CAS.
    let guard=db.prepare(
        "INSERT INTO v2_shadow_policy_state_events(enrollment_id,revision,activation_seq,state,operation_id,request_sha256_hex,actor,audit_reason,created_at_ms)
         SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9 WHERE ?4!='closed'
           OR NOT EXISTS(SELECT 1 FROM v2_shadow_generations WHERE enrollment_id=?1 AND state='reserved')"
    ).bind(&[value_string(&input.enrollment_id),value_u64(revision)?,value_u64(input.activation_seq)?,value_string(input.state.as_str()),
        value_string(op.id()),value_string(op.request_digest()),value_string(ACTOR),value_string(&input.audit_reason),value_u64(now)?])?;
    op.complete_checked(db,&mut vec![guard],"shadow_policy_state_changed",&input.enrollment_id,&input.audit_reason,now,
        json!({"enrollment_id":input.enrollment_id,"activation_seq":input.activation_seq,"revision":revision,"state":input.state}),Some(1)).await
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CapabilityRequest {
    pub(crate) enrollment_id: String,
    pub(crate) activation_seq: u64,
    pub(crate) expected_revision: u64,
    pub(crate) admission_enabled: bool,
    pub(crate) audit_reason: String,
}

/// Wave 1 capability only. Repair, early retirement and tuning are never
/// enabled by this handler, even when their global switches are present.
pub(crate) async fn set_capability(
    env: &Env,
    db: &D1Database,
    key: &str,
    input: &CapabilityRequest,
) -> Result<Value> {
    let op = Operation::new(&format!("capability:{}", input.enrollment_id), key, input)?;
    if let Some(replay) = op.replay(db).await? {
        return Ok(replay);
    }
    if input.admission_enabled {
        require(
            shadow::admission_enabled(env),
            "Shadow admission switch is disabled",
        )?;
    }
    shadow::valid_reason(&input.audit_reason)?;
    let now = shadow::now(db).await?;
    let revision = input
        .expected_revision
        .checked_add(1)
        .ok_or_else(|| invalid("Capability revision overflow"))?;
    let sql = if input.expected_revision == 0 {
        "INSERT INTO v2_shadow_capabilities(enrollment_id,revision,activation_seq,wave,admission_enabled,repair_enabled,early_retirement_enabled,tuning_enabled,actor,audit_reason,updated_at_ms)
         VALUES(?1,?2,?3,1,?4,0,0,0,?5,?6,?7)"
    } else {
        "UPDATE v2_shadow_capabilities SET revision=?2,activation_seq=?3,admission_enabled=?4,actor=?5,audit_reason=?6,updated_at_ms=?7
          WHERE enrollment_id=?1 AND revision=?2-1 AND wave=1"
    };
    let write = db.prepare(sql).bind(&[
        value_string(&input.enrollment_id),
        value_u64(revision)?,
        value_u64(input.activation_seq)?,
        value_u64(u64::from(input.admission_enabled))?,
        value_string(ACTOR),
        value_string(&input.audit_reason),
        value_u64(now)?,
    ])?;
    op.complete_checked(db,&mut vec![write],"shadow_capability_changed",&input.enrollment_id,&input.audit_reason,now,
        json!({"enrollment_id":input.enrollment_id,"activation_seq":input.activation_seq,"revision":revision,"wave":1,"admission_enabled":input.admission_enabled}),Some(1)).await
}

#[derive(Clone, Copy, Debug, Deserialize)]
pub(crate) struct RepairCapability {
    pub(crate) activation_seq: u64,
    pub(crate) revision: u64,
    wave: u64,
    repair_enabled: u8,
}

impl RepairCapability {
    pub(crate) const fn capacity_gate(self) -> crate::cf_v2_rollout_budget::shadow::RepairGate {
        // This token was loaded through both the environment and D1 gates.
        // Mutations must still bind its activation/revision to their SQL CAS.
        crate::cf_v2_rollout_budget::shadow::RepairGate {
            wave: self.wave,
            capability_enabled: self.repair_enabled == 1,
            switch_enabled: true,
        }
    }
}

const REPAIR_CAPABILITY_SQL: &str = "SELECT c.activation_seq,c.revision,c.wave,c.repair_enabled
    FROM v2_shadow_capabilities c JOIN v2_shadow_current_policies p USING(enrollment_id,activation_seq)
    WHERE c.enrollment_id=?1 AND c.wave=2 AND c.repair_enabled=1 AND p.state IN ('active','paused')";

/// Read the repair capability independently of ordinary admission. Owners of
/// the individual repair mutations repeat its predicates in their D1 batch.
pub(crate) async fn repair_capability(
    env: &Env,
    db: &D1Database,
    enrollment_id: &str,
) -> Result<Option<RepairCapability>> {
    if !shadow::repair_enabled(env) {
        return Ok(None);
    }
    db.prepare(REPAIR_CAPABILITY_SQL)
        .bind(&[value_string(enrollment_id)])?
        .first(None)
        .await
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SealBaselineRequest {
    pub(crate) enrollment_id: String,
    pub(crate) after_ordinal: u64,
    pub(crate) audit_reason: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct BaselinePage {
    page_seq: u64,
    first_member_ordinal: u64,
    member_count: u64,
    page_sha256_hex: String,
}

fn make_page(
    enrollment: &str,
    after: u64,
    page_seq: u64,
    rows: &[ShadowBaselineMember],
) -> Result<BaselinePage> {
    require(
        !rows.is_empty()
            && rows.len() <= MAX_PAGE
            && rows
                .iter()
                .enumerate()
                .all(|(i, r)| after.checked_add(i as u64 + 1) == Some(r.member_ordinal)),
        "Noncontiguous captured baseline page",
    )?;
    let page_sha256_hex = canonical_digest(&(
        "carrack-v2-shadow-baseline-page/v1",
        enrollment,
        page_seq,
        rows,
    ))?;
    Ok(BaselinePage {
        page_seq,
        first_member_ordinal: after + 1,
        member_count: rows.len() as u64,
        page_sha256_hex,
    })
}

fn baseline_root(enrollment: &str, count: u64, pages: &[BaselinePage]) -> Result<String> {
    let mut covered = 0u64;
    for (i, p) in pages.iter().enumerate() {
        require(
            p.page_seq == i as u64 + 1
                && p.first_member_ordinal == covered + 1
                && (1..=MAX_PAGE as u64).contains(&p.member_count)
                && digest(&p.page_sha256_hex),
            "Invalid baseline page sequence",
        )?;
        covered = covered
            .checked_add(p.member_count)
            .ok_or_else(|| invalid("Baseline count overflow"))?;
        require(
            covered <= shadow::MAX_BASELINE_PAIRS,
            "Baseline capture bound exceeded",
        )?;
    }
    require(covered == count, "Incomplete baseline seal")?;
    canonical_digest(&(
        "carrack-v2-shadow-baseline-root/v1",
        enrollment,
        count,
        pages,
    ))
}

/// One bounded page per invocation. Only the final page (or the empty
/// capture) installs a seal. A stable operation key makes retries harmless.
pub(crate) async fn seal_baseline_step(
    db: &D1Database,
    key: &str,
    input: &SealBaselineRequest,
) -> Result<Value> {
    let op = Operation::new(
        &format!("baseline:seal:{}", input.enrollment_id),
        key,
        input,
    )?;
    if let Some(replay) = op.replay(db).await? {
        return Ok(replay);
    }
    shadow::valid_reason(&input.audit_reason)?;
    let now = shadow::now(db).await?;
    let Some(count) = db
        .prepare("SELECT member_count+extra_pairs AS member_count FROM v2_shadow_baseline_captures WHERE enrollment_id=?1")
        .bind(&[value_string(&input.enrollment_id)])?
        .first::<u64>(Some("member_count"))
        .await? else {
        require(input.after_ordinal == 0, "Stale baseline capture cursor")?;
        let step=db.prepare("SELECT step FROM v2_shadow_next_capture WHERE enrollment_id=?1")
            .bind(&[value_string(&input.enrollment_id)])?.first::<u64>(Some("step")).await?
            .ok_or_else(||invalid("Missing activation capture frontier"))?;
        let write=db.prepare("INSERT INTO v2_shadow_capture_steps SELECT * FROM v2_shadow_next_capture WHERE enrollment_id=?1 AND step=?2")
            .bind(&[value_string(&input.enrollment_id),value_u64(step)?])?;
        return op.complete_checked(db,&mut vec![write],"shadow_baseline_capture_page",&input.enrollment_id,&input.audit_reason,now,
            json!({"enrollment_id":input.enrollment_id,"after_ordinal":0,"capture_step":step,"member_count":null,"sealed":false,"ordered_root_sha256_hex":null}),Some(1)).await;
    };
    require(
        count <= shadow::MAX_BASELINE_PAIRS,
        "Invalid baseline capture bound",
    )?;
    require(
        db.prepare("SELECT enrollment_id FROM v2_shadow_baseline_seals WHERE enrollment_id=?1")
            .bind(&[value_string(&input.enrollment_id)])?
            .first::<String>(Some("enrollment_id"))
            .await?
            .is_none(),
        "Baseline already sealed under another operation",
    )?;
    // The page guard checks contiguous immutable appends. Only the last
    // invocation needs the whole digest list to compute the v1 root.
    let tail = db.prepare("SELECT page_seq,first_member_ordinal,member_count,page_sha256_hex FROM v2_shadow_baseline_pages WHERE enrollment_id=?1 ORDER BY page_seq DESC LIMIT 1")
        .bind(&[value_string(&input.enrollment_id)])?.first::<BaselinePage>(None).await?;
    let after = tail
        .as_ref()
        .map_or(0, |p| p.first_member_ordinal - 1 + p.member_count);
    let page_seq = tail.as_ref().map_or(1, |p| p.page_seq + 1);
    require(
        after == input.after_ordinal && after <= count,
        "Stale baseline seal cursor",
    )?;
    let mut writes = Vec::new();
    let rows = repository::captured_baseline_page(db, &input.enrollment_id, after).await?;
    let next = after + rows.len() as u64;
    require(
        next <= count && (next == count || rows.len() == MAX_PAGE),
        "Captured baseline page is incomplete",
    )?;
    let pending = if rows.is_empty() {
        None
    } else {
        let page = make_page(&input.enrollment_id, after, page_seq, &rows)?;
        writes.push(db.prepare("INSERT INTO v2_shadow_baseline_pages(enrollment_id,page_seq,first_member_ordinal,member_count,page_sha256_hex,sealed_at_ms) VALUES(?1,?2,?3,?4,?5,?6)")
            .bind(&[value_string(&input.enrollment_id),value_u64(page.page_seq)?,value_u64(page.first_member_ordinal)?,
                value_u64(page.member_count)?,value_string(&page.page_sha256_hex),value_u64(now)?])?);
        Some(page)
    };
    let root = if next == count {
        let mut pages=db.prepare("SELECT page_seq,first_member_ordinal,member_count,page_sha256_hex FROM v2_shadow_baseline_pages WHERE enrollment_id=?1 ORDER BY page_seq LIMIT ?2")
            .bind(&[value_string(&input.enrollment_id),value_u64(count.div_ceil(MAX_PAGE as u64)+1)?])?.all().await?.results::<BaselinePage>()?;
        pages.extend(pending);
        let root = baseline_root(&input.enrollment_id, count, &pages)?;
        writes.push(db.prepare("INSERT INTO v2_shadow_baseline_seals(enrollment_id,member_count,page_count,ordered_root_sha256_hex,sealed_at_ms,extra_pairs) VALUES(?1,min(?2,4096),?3,?4,?5,max(?2-4096,0))")
            .bind(&[value_string(&input.enrollment_id),value_u64(count)?,value_u64(pages.len() as u64)?,value_string(&root),value_u64(now)?])?);
        Some(root)
    } else {
        None
    };
    op.complete(db,writes,"shadow_baseline_sealed_page",&input.enrollment_id,&input.audit_reason,now,
        json!({"enrollment_id":input.enrollment_id,"after_ordinal":next,"member_count":count,"sealed":root.is_some(),"ordered_root_sha256_hex":root})).await
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct IntakeRequest {
    pub(crate) enrollment_id: String,
    pub(crate) activation_seq: u64,
    pub(crate) expected_policy_revision: u64,
    pub(crate) expected_capability_revision: u64,
    pub(crate) after_receipt_key: Option<String>,
    pub(crate) limit: u64,
    pub(crate) audit_reason: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AcceptedPair {
    pub(crate) stream_id: String,
    pub(crate) receipt_key: String,
    pub(crate) receipt_sha256_hex: String,
    pub(crate) batch_task_id: String,
    pub(crate) materialization_attempt: u64,
    pub(crate) materialization_receipt_sha256_hex: String,
}

// The holds table rejects replacement even with OR IGNORE. Serialize the
// absence check and insert in one statement. A released incident must not
// mask a later observation of the same conflict.
const OPEN_PAIR_HOLD_SQL: &str = "INSERT INTO v2_shadow_holds
 (hold_id,enrollment_id,kind,scope_digest_hex,opened_at_ms,actor,audit_reason)
 SELECT 'pair-conflict:'||?1||':'||?2||':'||(SELECT count(*) FROM v2_shadow_holds
   WHERE enrollment_id=?1 AND kind='integrity' AND scope_digest_hex=?2),
   ?1,'integrity',?2,?3,'control','Accepted receipt pairing changed during shadow intake'
 WHERE NOT EXISTS(SELECT 1 FROM v2_shadow_open_pair_holds WHERE enrollment_id=?1)";

const INTAKE_GATE_SQL:&str="SELECT e.enrollment_id FROM v2_shadow_enrollments e
 JOIN v2_shadow_current_policies c USING(enrollment_id)
 JOIN v2_shadow_capabilities cap USING(enrollment_id,activation_seq)
 JOIN v2_shadow_baseline_seals b USING(enrollment_id)
 JOIN segment_stream_sources s ON s.stream_id=e.stream_id AND s.dataset_id=e.source_dataset_id
 JOIN datasets d ON d.dataset_id=e.source_dataset_id JOIN sources src ON src.source_id=d.source_id
 WHERE e.enrollment_id=?1 AND c.activation_seq=?2 AND c.revision=?3 AND cap.revision=?4
 AND NOT EXISTS(SELECT 1 FROM v2_shadow_open_pair_holds WHERE enrollment_id=e.enrollment_id)
 AND c.state='active' AND cap.admission_enabled=1 AND s.state='active' AND d.status='active' AND src.status='active'
 AND (src.provider_kind='hyperliquid' OR (src.source_id='hyperliquid' AND src.provider_kind='s3-compatible'))";

// Limit raw keys before validating acceptance. Sparse pages must advance
// even if every batch is still awaiting materialization. Probe conflicts
// for these same identities, never the entire enrollment on every tick.
const INTAKE_PAGE_SQL:&str="WITH keys AS MATERIALIZED (
 SELECT stream_id,receipt_key FROM segment_stream_receipts
 WHERE stream_id=(SELECT stream_id FROM v2_shadow_enrollments WHERE enrollment_id=?1)
 AND receipt_key>COALESCE(?2,'') ORDER BY receipt_key LIMIT ?3
 ), accepted AS MATERIALIZED (
 SELECT p.* FROM keys k CROSS JOIN v2_shadow_accepted_pairs p
 ON p.stream_id=k.stream_id AND p.receipt_key=k.receipt_key
 )
 SELECT k.stream_id,k.receipt_key,coalesce(p.receipt_sha256_hex,'') AS receipt_sha256_hex,
 coalesce(p.batch_task_id,'') AS batch_task_id,coalesce(p.materialization_attempt,0) AS materialization_attempt,
 coalesce(p.materialization_receipt_sha256_hex,'') AS materialization_receipt_sha256_hex,
 CASE WHEN p.receipt_key IS NULL THEN 0
 WHEN (coalesce(b.receipt_sha256_hex,i.receipt_sha256_hex),coalesce(b.batch_task_id,i.batch_task_id),
       coalesce(b.materialization_attempt,i.materialization_attempt),
       coalesce(b.materialization_receipt_sha256_hex,i.materialization_receipt_sha256_hex))
    != (p.receipt_sha256_hex,p.batch_task_id,p.materialization_attempt,p.materialization_receipt_sha256_hex) THEN 2
 WHEN b.receipt_key IS NULL AND i.receipt_key IS NULL THEN 1 ELSE 0 END AS admit
 FROM keys k LEFT JOIN accepted p USING(stream_id,receipt_key)
 LEFT JOIN v2_shadow_baseline_members b ON b.enrollment_id=?1 AND b.stream_id=k.stream_id AND b.receipt_key=k.receipt_key
 LEFT JOIN v2_shadow_intake i ON i.enrollment_id=?1 AND i.stream_id=k.stream_id AND i.receipt_key=k.receipt_key
 ORDER BY k.receipt_key";

#[derive(Deserialize)]
struct ScannedPair {
    stream_id: String,
    receipt_key: String,
    receipt_sha256_hex: String,
    batch_task_id: String,
    materialization_attempt: u64,
    materialization_receipt_sha256_hex: String,
    admit: u8,
}
impl ScannedPair {
    fn accepted_pair(&self) -> AcceptedPair {
        AcceptedPair {
            stream_id: self.stream_id.clone(),
            receipt_key: self.receipt_key.clone(),
            receipt_sha256_hex: self.receipt_sha256_hex.clone(),
            batch_task_id: self.batch_task_id.clone(),
            materialization_attempt: self.materialization_attempt,
            materialization_receipt_sha256_hex: self.materialization_receipt_sha256_hex.clone(),
        }
    }
}

/// Restart at the beginning after each finite identity scan cycle. Late
/// acceptance below the previous cursor is eligible on the next cycle;
/// receipt or acceptance timestamps never participate. A selected tuple
/// changing before insertion aborts via the intake and pairing guards.
pub(crate) async fn reconcile_intake(
    env: &Env,
    db: &D1Database,
    key: &str,
    input: &IntakeRequest,
) -> Result<Value> {
    let op = Operation::new(&format!("intake:{}", input.enrollment_id), key, input)?;
    if let Some(replay) = op.replay(db).await? {
        return Ok(replay);
    }
    shadow::valid_reason(&input.audit_reason)?;
    require(
        shadow::admission_enabled(env) && (1..=MAX_PAGE as u64).contains(&input.limit),
        "Intake switch disabled or page bound invalid",
    )?;
    let gate = [
        value_string(&input.enrollment_id),
        value_u64(input.activation_seq)?,
        value_u64(input.expected_policy_revision)?,
        value_u64(input.expected_capability_revision)?,
    ];
    require(
        db.prepare(INTAKE_GATE_SQL)
            .bind(&gate)?
            .first::<String>(Some("enrollment_id"))
            .await?
            .is_some(),
        "Intake authority paused, held, unsealed or stale",
    )?;
    let rows = db
        .prepare(INTAKE_PAGE_SQL)
        .bind(&[
            value_string(&input.enrollment_id),
            value_opt_string(input.after_receipt_key.as_deref()),
            value_u64(input.limit)?,
        ])?
        .all()
        .await?
        .results::<ScannedPair>()?;
    let now = shadow::now(db).await?;
    if let Some(conflict) = rows.iter().find(|r| r.admit == 2) {
        let scope = canonical_digest(&(
            "carrack-v2-shadow-pair-conflict/v1",
            &input.enrollment_id,
            conflict.accepted_pair(),
        ))?;
        // Commit separately so failing this page cannot roll back the hold.
        let hold = db.prepare(OPEN_PAIR_HOLD_SQL).bind(&[
            value_string(&input.enrollment_id),
            value_string(&scope),
            value_u64(now)?,
        ])?;
        crate::d1_compat::run_changes(&hold).await?;
        return Err(invalid("Conflicting accepted pair"));
    }
    let cursor = if rows.len() as u64 == input.limit {
        rows.last().map(|r| r.receipt_key.as_str())
    } else {
        None
    };
    let pending = rows
        .iter()
        .filter(|r| r.admit == 1)
        .map(ScannedPair::accepted_pair)
        .collect::<Vec<_>>();
    // Recheck the exact revision and selected identities inside this same write.
    // NOT NULL on enrollment_id aborts if authority changed. No OR IGNORE
    // here: a competing insert must be reconciled, not counted as new work.
    let write=db.prepare(format!(
        "INSERT INTO v2_shadow_intake(enrollment_id,stream_id,receipt_key,receipt_sha256_hex,batch_task_id,materialization_attempt,materialization_receipt_sha256_hex,admitted_at_ms)
         SELECT ({INTAKE_GATE_SQL}),json_extract(j.value,'$.stream_id'),json_extract(j.value,'$.receipt_key'),
         json_extract(j.value,'$.receipt_sha256_hex'),json_extract(j.value,'$.batch_task_id'),
         json_extract(j.value,'$.materialization_attempt'),json_extract(j.value,'$.materialization_receipt_sha256_hex'),?6
         FROM json_each(?5) j ORDER BY json_extract(j.value,'$.receipt_key')"
    )).bind(&[gate[0].clone(),gate[1].clone(),gate[2].clone(),gate[3].clone(),value_string(&serde_json::to_string(&pending)?),value_u64(now)?])?;
    op.complete_checked(db,&mut vec![write],"shadow_intake_reconciled",&input.enrollment_id,&input.audit_reason,now,
        json!({"enrollment_id":input.enrollment_id,"scanned":rows.len(),"admitted":pending.len(),"next_after_receipt_key":cursor}),Some(pending.len() as u64)).await
}

/// Explicit metadata projection. Never expose credentials, wrapped keys,
/// or arbitrary inventory tags.
pub(crate) async fn enrollment_status(db: &D1Database, enrollment_id: &str) -> Result<Value> {
    db.prepare("SELECT e.enrollment_id,e.dataset_id,e.archive_id,e.physical_root_slug,e.source_dataset_id,e.source_archive_id,e.source_root_slug,e.stream_id,
      e.replayability,e.max_baseline_pairs+e.extra_pairs AS max_baseline_pairs,e.custody_domain_a,e.custody_domain_b,p.activation_seq,p.revision AS policy_revision,p.state,
      cap.revision AS capability_revision,cap.wave,cap.admission_enabled,cap.repair_enabled,
      a.policy_content_digest_hex,a.approved_destinations_digest_hex,a.sink_id,a.account_id,a.endpoint_generation,
      c.member_count+c.extra_pairs AS captured_pair_count,b.ordered_root_sha256_hex,b.sealed_at_ms,
      h.generation_seq AS head_generation_seq,h.reservation_id AS head_reservation_id,h.checkpoint_sha256 AS head_checkpoint_sha256,
      i.revision AS integrity_revision,i.open_incidents,i.drill_hold,
      ca.campaign_id,ca.subcap_nano_usd,
      EXISTS(SELECT 1 FROM v2_shadow_fresh_heads f WHERE f.enrollment_id=e.enrollment_id) AS fresh_head,
      EXISTS(SELECT 1 FROM v2_shadow_fresh_keyring k WHERE k.enrollment_id=e.enrollment_id) AS fresh_keyring,
      EXISTS(SELECT 1 FROM v2_shadow_fresh_sink s WHERE s.enrollment_id=e.enrollment_id AND s.activation_seq=p.activation_seq) AS fresh_sink
      FROM v2_shadow_enrollments e JOIN v2_shadow_heads h USING(archive_id) JOIN v2_shadow_integrity_holds i USING(enrollment_id)
      JOIN v2_shadow_campaign_enrollments ca USING(enrollment_id)
      LEFT JOIN v2_shadow_current_policies p USING(enrollment_id)
      LEFT JOIN v2_shadow_capabilities cap USING(enrollment_id,activation_seq)
      LEFT JOIN v2_shadow_policy_activations a USING(enrollment_id,activation_seq)
      LEFT JOIN v2_shadow_baseline_captures c USING(enrollment_id)
      LEFT JOIN v2_shadow_baseline_seals b USING(enrollment_id)
      WHERE e.enrollment_id=?1").bind(&[value_string(enrollment_id)])?.first::<Value>(None).await?
        .ok_or_else(||invalid("Unknown shadow enrollment"))
}

// Ready-to-wire HTTP adapters. Keep approval authorization separate and
// use the internal typed methods from the orchestration lane.
macro_rules! mutation_handler {
    ($name:ident,$ty:ty,$operation:ident) => {
        pub(crate) async fn $name(request: &mut Request, db: &D1Database) -> Result<Response> {
            let (key, input) = match shadow::read::<$ty>(request, 262_144).await? {
                Ok(v) => v,
                Err(r) => return Ok(r),
            };
            shadow::response($operation(db, &key, &input).await)
        }
    };
    ($name:ident,$ty:ty,$operation:ident,env) => {
        pub(crate) async fn $name(
            request: &mut Request,
            env: &Env,
            db: &D1Database,
        ) -> Result<Response> {
            let (key, input) = match shadow::read::<$ty>(request, 262_144).await? {
                Ok(v) => v,
                Err(r) => return Ok(r),
            };
            shadow::response($operation(env, db, &key, &input).await)
        }
    };
}
mutation_handler!(create_handler, CreateEnrollment, create);
mutation_handler!(approval_handler, ApprovePolicy, approve);
mutation_handler!(state_handler, PolicyStateRequest, set_state, env);
mutation_handler!(capability_handler, CapabilityRequest, set_capability, env);
mutation_handler!(seal_handler, SealBaselineRequest, seal_baseline_step);

pub(crate) async fn preview_handler(request: &mut Request, db: &D1Database) -> Result<Response> {
    let input = request.json::<PreviewRequest>().await?;
    match preview(db, &input).await {
        Ok(p) => json_response(
            &json!({"preview_digest_hex":p.digest_hex()?,"preview":p}),
            200,
        ),
        Err(e) => shadow::response(Err(e)),
    }
}

pub(crate) async fn activate_handler(
    request: &mut Request,
    env: &Env,
    db: &D1Database,
) -> Result<Response> {
    let (key, input) = match shadow::read::<ShadowActivationRequest>(request, 262_144).await? {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    if key != input.operation_id {
        return crate::http::error_response(
            "shadow_operation_mismatch",
            "Operation ID must match Idempotency-Key",
            400,
        );
    }
    shadow::response(
        activate(env, db, &input)
            .await
            .and_then(|r| Ok(serde_json::to_value(r)?)),
    )
}

pub(crate) async fn status_handler(db: &D1Database, enrollment_id: &str) -> Result<Response> {
    shadow::response(enrollment_status(db, enrollment_id).await)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn members(count: u64) -> Vec<ShadowBaselineMember> {
        (1..=count)
            .map(|n| ShadowBaselineMember {
                member_ordinal: n,
                stream_id: "source-stream".into(),
                receipt_key: format!("receipt-{n:04}"),
                receipt_sha256_hex: "a".repeat(64),
                batch_task_id: "task".into(),
                materialization_attempt: 1,
                materialization_receipt_sha256_hex: "b".repeat(64),
            })
            .collect()
    }

    #[test]
    fn canonical_seal_binds_empty_and_complete_paged_boundary() {
        let empty = baseline_root("e", 0, &[]).unwrap();
        assert_ne!(empty, baseline_root("other", 0, &[]).unwrap());
        let rows = members(257);
        let first = make_page("e", 0, 1, &rows[..256]).unwrap();
        let second = make_page("e", 256, 2, &rows[256..]).unwrap();
        assert!(make_page("e", 0, 1, &rows).is_err());
        assert!(baseline_root("e", 257, std::slice::from_ref(&first)).is_err());
        let root = baseline_root("e", 257, &[first.clone(), second.clone()]).unwrap();
        assert_ne!(empty, root);
        assert!(baseline_root("e", 257, &[second, first]).is_err());
        let mut changed = rows.clone();
        changed[0].materialization_attempt = 2;
        assert_ne!(
            make_page("e", 0, 1, &rows[..256]).unwrap(),
            make_page("e", 0, 1, &changed[..256]).unwrap()
        );
    }
}
