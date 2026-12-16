//! Additive first-generation freeze, commit and offline restore authority.
//! Shared `recovery_v2` encoders define the signed/canonical bytes. These
//! database rows are only their checked projection into D1.

use crate::cf_v2_phase1_common::{self as phase1, CANARY_ID, DAY_MS, Mutation, ObjectPlanRow};
use crate::cf_v2_rollout_budget::{self as budget, Charge};
use crate::dataset_policy_support::{
    json_response, sha256_hex, valid_audit_reason, value_opt_string, value_string, value_u64,
};
use crate::http::error_response;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use carrack_backup_pack::recovery_v2::{CommitAttestation, FullObjectPlan, PreparedCheckpoint};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use worker::d1::D1Database;
use worker::{Env, Request, Response, Result};

const MAX_OBJECTS: usize = 24;
const MAX_AUTHORITY_BYTES: usize = 1_200_000;
const MAX_PLAN_BODY_BYTES: usize = 2 * 1024 * 1024;
const ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Clone, Deserialize, Serialize)]
struct GenerationRow {
    dataset_id: String,
    generation_seq: u64,
    generation_id: String,
    predecessor_generation_seq: u64,
    generation_kind: String,
    archive_id: String,
    physical_root_slug: String,
    activation_seq: u64,
    catalog_ids_json: String,
    state: String,
    reserved_checkpoint_sha256: String,
    namespace_root_sha256: String,
    logical_membership_root_sha256: String,
    key_ids_json: String,
    key_id_set_digest_hex: String,
    reserved_at_ms: u64,
    committed_at_ms: Option<u64>,
    commit_attestation_sha256: Option<String>,
    commit_attestation_sig_b64: Option<String>,
    commit_attestation_signer_key_id: Option<String>,
}

async fn generation(db: &D1Database, dataset: &str, seq: u64) -> Result<Option<GenerationRow>> {
    db.prepare("SELECT * FROM archive_generations_v2 WHERE dataset_id=?1 AND generation_seq=?2")
        .bind(&[value_string(dataset), value_u64(seq)?])?
        .first(None)
        .await
}

#[derive(Deserialize, Serialize)]
struct FrozenSigningRow {
    ed25519_verify_public_key_b64: String,
    signer_key_id: String,
    signed_checkpoint_b64: String,
    reserved_checkpoint_sha256: String,
    physical_plan_root: String,
    frozen_plan_digest_hex: String,
    occupancy_ceiling_bytes: u64,
    frozen_at_ms: u64,
}
async fn signing(db: &D1Database, seq: u64) -> Result<Option<FrozenSigningRow>> {
    db.prepare("SELECT ed25519_verify_public_key_b64,signer_key_id,signed_checkpoint_b64,reserved_checkpoint_sha256,
        physical_plan_root,frozen_plan_digest_hex,occupancy_ceiling_bytes,frozen_at_ms
        FROM v2_generation_signing_keys WHERE dataset_id='canary-v2-google-001' AND generation_seq=?1")
        .bind(&[value_u64(seq)?])?.first(None).await
}

fn canonical_b64(raw: &str, limit: usize) -> Result<Vec<u8>> {
    if raw.len() > limit.saturating_mul(4).div_ceil(3).saturating_add(4) {
        return Err(phase1::invalid("Phase 1 canonical body exceeds bound"));
    }
    let bytes = STANDARD
        .decode(raw)
        .map_err(|_| phase1::invalid("Invalid standard base64 carrier"))?;
    if bytes.len() > limit || STANDARD.encode(&bytes) != raw {
        return Err(phase1::invalid("Noncanonical base64 carrier"));
    }
    Ok(bytes)
}

struct PlanProjection {
    row: ObjectPlanRow,
    canonical_entry: String,
    member_range_json: Option<String>,
}

struct VerifiedFreeze {
    signed_checkpoint_b64: String,
    public_key_b64: String,
    signer_id: String,
    physical_plan_root: String,
    full_plan_digest: String,
    objects: Vec<PlanProjection>,
}

// The signed bytes are always produced and verified by recovery_v2. This
// extra predicate binds the already validated checkpoint to the live D1 row.
fn checkpoint_binding(
    g: &GenerationRow,
    checkpoint: &PreparedCheckpoint,
    public_key_b64: &str,
    signed_checkpoint_bytes: &[u8],
    data_plan_bytes: &[u8],
) -> bool {
    let Ok(ids) = serde_json::from_str::<Vec<String>>(&g.key_ids_json) else {
        return false;
    };
    let key_set = carrack_backup_pack::key_id_set_digest_from_parts(
        &g.archive_id,
        public_key_b64,
        &ids.iter().map(String::as_str).collect::<Vec<_>>(),
    )
    .ok();
    g.dataset_id == CANARY_ID
        && g.archive_id == CANARY_ID
        && g.physical_root_slug == CANARY_ID
        && g.generation_seq == 1
        && g.predecessor_generation_seq == 0
        && g.generation_kind == "standard"
        && checkpoint.dataset_id == g.dataset_id
        && checkpoint.archive_id == g.archive_id
        && checkpoint.generation_seq == g.generation_seq
        && checkpoint.predecessor_checkpoint_sha256 == ZERO
        && checkpoint.logical_membership_root == g.logical_membership_root_sha256
        && checkpoint.namespace_root == g.namespace_root_sha256
        && checkpoint.physical_plan_root == sha256_hex(data_plan_bytes)
        && checkpoint.key_ids == ids
        && checkpoint.key_id_set_digest == g.key_id_set_digest_hex
        && key_set.as_ref() == Some(&g.key_id_set_digest_hex)
        && sha256_hex(signed_checkpoint_bytes) == g.reserved_checkpoint_sha256
}

#[expect(
    clippy::too_many_lines,
    reason = "one checked freeze binds the complete plan, occupancy, estimate and audited D1 transaction"
)]
async fn freeze_verified(
    db: &D1Database,
    env: &Env,
    m: &Mutation,
    g: &GenerationRow,
    plan: VerifiedFreeze,
    reason: &str,
    now: u64,
) -> Result<Response> {
    if let Some(existing) = signing(db, g.generation_seq).await? {
        if existing.frozen_plan_digest_hex != plan.full_plan_digest
            || existing.ed25519_verify_public_key_b64 != plan.public_key_b64
            || existing.signed_checkpoint_b64 != plan.signed_checkpoint_b64
        {
            return error_response(
                "v2_plan_already_frozen",
                "The generation already binds a different immutable plan",
                409,
            );
        }
        let cost=db.prepare("SELECT cost_nano_usd FROM v2_spend_ledger WHERE entry_kind='generation_estimate' AND dataset_id=?1 AND generation_seq=?2")
            .bind(&[value_string(CANARY_ID),value_u64(g.generation_seq)?])?.first::<u64>(Some("cost_nano_usd")).await?
            .ok_or_else(||phase1::invalid("Frozen estimate missing"))?;
        return json_response(
            &json!({"dataset_id":CANARY_ID,"generation_seq":g.generation_seq,"frozen_plan_digest_hex":plan.full_plan_digest,
            "object_count":plan.objects.len(),"estimated_cost_nano_usd":cost}),
            200,
        );
    }
    if g.state != "reserved"
        || g.generation_seq != 1
        || plan.objects.len() > MAX_OBJECTS
        || plan.objects.len() < 2
    {
        return error_response(
            "v2_freeze_plan_bounds",
            "Reserved first-generation plan with 2–24 objects required",
            409,
        );
    }
    let mut stored = 0u64;
    let mut ciphertext = 0u64;
    let mut sizes = Vec::with_capacity(plan.objects.len());
    let mut ds_ord = 0u64;
    let mut rs_ord = 0u64;
    let mut recovery_seen = false;
    for object in &plan.objects {
        let row = &object.row;
        let order_ok = match row.role.as_str() {
            "data" if !recovery_seen => {
                let ok = row.ordinal == format!("D{ds_ord}");
                ds_ord += 1;
                ok
            }
            "recovery" => {
                recovery_seen = true;
                let ok = row.ordinal == format!("R{rs_ord}");
                rs_ord += 1;
                ok
            }
            _ => false,
        };
        let expected_cipher = carrack_backup_pack::carrenc1_encoded_bytes(row.plaintext_bytes).ok();
        if !order_ok
            || row.wire_version != 4
            || row.plaintext_bytes == 0
            || expected_cipher != Some(row.ciphertext_bytes)
            || row.ciphertext_bytes > 1 << 30
            || row.plan_binding_digest_hex != sha256_hex(&object.canonical_entry)
        {
            return error_response(
                "v2_frozen_object_invalid",
                "Object plan order, exact geometry or entry digest is invalid",
                409,
            );
        }
        stored = stored
            .checked_add(row.plaintext_bytes)
            .ok_or_else(|| phase1::invalid("Frozen plan byte overflow"))?;
        ciphertext = ciphertext
            .checked_add(row.ciphertext_bytes)
            .ok_or_else(|| phase1::invalid("Frozen plan byte overflow"))?;
        sizes.push(row.plaintext_bytes);
    }
    let ceiling = stored
        .saturating_mul(2)
        .saturating_add(1 << 30)
        .min(8 << 30);
    if ds_ord == 0 || rs_ord == 0 || stored > 2 << 30 || stored.saturating_add(ciphertext) > ceiling
    {
        return error_response(
            "v2_plan_occupancy_exceeded",
            "Complete recovery-proven canary copies must fit the hard occupancy ceiling",
            409,
        );
    }
    let charge = Charge::generation(&sizes, ceiling)?;
    let cost = charge.cost()?;
    let admitted = match budget::admit(
        db,
        env,
        CANARY_ID,
        Some(g.generation_seq),
        &format!("freeze:{}", m.identity()),
        &charge,
        now,
    )
    .await?
    {
        Ok(Some(v)) => v,
        Ok(None) => {
            return Err(phase1::invalid(
                "Frozen generation must reserve its complete estimate",
            ));
        }
        Err(r) => return Ok(r),
    };
    let mut writes = vec![admitted];
    for object in &plan.objects {
        let o = &object.row;
        writes.push(db.prepare("INSERT INTO v2_generation_object_plan(dataset_id,generation_seq,ordinal,role,plaintext_sha256_hex,
            plaintext_bytes,ciphertext_bytes,wire_version,frozen_manifest_sha256_hex,member_range_json,member_range_digest_hex,
            frame_manifest_digest_hex,plan_binding_digest_hex,plan_entry_json)
            VALUES(?1,?2,?3,?4,?5,?6,?7,4,?8,?9,?10,?11,?12,?13)")
            .bind(&[value_string(CANARY_ID),value_u64(g.generation_seq)?,value_string(&o.ordinal),value_string(&o.role),
                value_string(&o.plaintext_sha256_hex),value_u64(o.plaintext_bytes)?,value_u64(o.ciphertext_bytes)?,value_string(&o.frozen_manifest_sha256_hex),
                value_opt_string(object.member_range_json.as_deref()),value_opt_string(o.member_range_digest_hex.as_deref()),
                value_string(&o.frame_manifest_digest_hex),value_string(&o.plan_binding_digest_hex),value_string(&object.canonical_entry)])?);
    }
    writes.push(db.prepare("INSERT INTO v2_generation_signing_keys(dataset_id,generation_seq,ed25519_verify_public_key_b64,signer_key_id,
        signed_checkpoint_b64,reserved_checkpoint_sha256,physical_plan_root,frozen_plan_digest_hex,occupancy_ceiling_bytes,frozen_at_ms)
        VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)")
        .bind(&[value_string(CANARY_ID),value_u64(g.generation_seq)?,value_string(&plan.public_key_b64),value_string(&plan.signer_id),
            value_string(&plan.signed_checkpoint_b64),value_string(&g.reserved_checkpoint_sha256),value_string(&plan.physical_plan_root),
            value_string(&plan.full_plan_digest),value_u64(ceiling)?,value_u64(now)?])?);
    m.complete(db,writes,"v2_generation_plan_frozen",CANARY_ID,reason,now,&json!({
        "dataset_id":CANARY_ID,"generation_seq":g.generation_seq,"frozen_plan_digest_hex":plan.full_plan_digest,
        "object_count":plan.objects.len(),"estimated_cost_nano_usd":cost
    })).await
}

#[derive(Clone, Deserialize, Serialize)]
struct ReplicaProjection {
    ordinal: String,
    role: String,
    plaintext_sha256_hex: String,
    plaintext_bytes: u64,
    wire_version: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    member_range_digest_hex: Option<String>,
    key_id: String,
    provider_file_id: String,
    head_revision_id: String,
    remote_object_name: String,
    encoded_bytes: u64,
    cipher_sha256_hex: String,
    frame_manifest_digest_hex: String,
    verification_mode: String,
    verified_at_ms: u64,
    #[serde(skip_serializing)]
    remote_parent_id: String,
}

// One exact sink/seal/winner join shared by the commit completeness check
// and the read-only resume status projection.
const REPLICA_ROWS_SQL: &str = "SELECT o.ordinal,o.role,o.plaintext_sha256_hex,o.plaintext_bytes,o.wire_version,o.member_range_digest_hex,
        se.key_id,e.provider_file_id,e.head_revision_id,e.remote_object_name,e.encoded_bytes,e.cipher_sha256_hex,o.frame_manifest_digest_hex,
        e.verification_mode,e.verified_at_ms,e.remote_parent_id
        FROM v2_generation_object_plan o JOIN v2_sink_publication_evidence e
          ON e.dataset_id=o.dataset_id AND e.generation_seq=o.generation_seq AND e.ordinal=o.ordinal
        JOIN v2_seal_publication_evidence se ON se.attempt_id=e.seal_attempt_id
        JOIN v2_publication_winners sw ON sw.winning_attempt_id=e.attempt_id
        JOIN v2_publication_winners cw ON cw.winning_attempt_id=se.attempt_id
        JOIN v2_write_attempts sa ON sa.attempt_id=sw.winning_attempt_id AND sa.state='published'
        JOIN v2_write_attempts ca ON ca.attempt_id=cw.winning_attempt_id AND ca.state='published'
        WHERE o.dataset_id=?1 AND o.generation_seq=?2 AND (?3 IS NULL OR o.ordinal=?3)
        AND e.sink_id='gdrive-canary' AND e.account_id='gdrive-acct-1' AND e.endpoint_generation='gdrive-canary-eg1'
        AND se.plaintext_bytes=o.plaintext_bytes AND se.plaintext_sha256_hex=o.plaintext_sha256_hex
        AND se.wire_version=o.wire_version AND se.frame_manifest_digest_hex=o.frame_manifest_digest_hex
        AND sw.cipher_sha256_hex=e.cipher_sha256_hex AND sw.encoded_bytes=e.encoded_bytes
        AND cw.cipher_sha256_hex=e.cipher_sha256_hex AND cw.encoded_bytes=e.encoded_bytes
        AND e.encoded_bytes=o.ciphertext_bytes
        ORDER BY substr(o.ordinal,1,1),CAST(substr(o.ordinal,2) AS INTEGER)";

async fn replica_rows(
    db: &D1Database,
    seq: u64,
    ordinal: Option<&str>,
) -> Result<Vec<ReplicaProjection>> {
    db.prepare(REPLICA_ROWS_SQL)
        .bind(&[
            value_string(CANARY_ID),
            value_u64(seq)?,
            value_opt_string(ordinal),
        ])?
        .all()
        .await?
        .results::<ReplicaProjection>()
}

async fn complete_replica_entries(
    db: &D1Database,
    g: &GenerationRow,
) -> Result<Option<Vec<ReplicaProjection>>> {
    let expected=db.prepare("SELECT COUNT(*) AS n FROM v2_generation_object_plan WHERE dataset_id=?1 AND generation_seq=?2")
        .bind(&[value_string(CANARY_ID),value_u64(g.generation_seq)?])?.first::<u64>(Some("n")).await?.unwrap_or(0);
    let rows = replica_rows(db, g.generation_seq, None).await?;
    let key_ids: Vec<String> = serde_json::from_str(&g.key_ids_json)?;
    let ordinals = rows
        .iter()
        .map(|r| r.ordinal.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    let files = rows
        .iter()
        .map(|r| r.provider_file_id.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    let names = rows
        .iter()
        .map(|r| r.remote_object_name.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    if expected == 0
        || ordinals.len() != rows.len()
        || files.len() != rows.len()
        || names.len() != rows.len()
        || usize::try_from(expected).ok() != Some(rows.len())
        || rows.len() > MAX_OBJECTS
        || rows.iter().any(|r| {
            !key_ids.contains(&r.key_id)
                || r.remote_parent_id != rows[0].remote_parent_id
                || r.provider_file_id.is_empty()
                || r.head_revision_id.is_empty()
                || !r.remote_object_name.starts_with(phase1::OBJECT_PREFIX)
        })
    {
        return Ok(None);
    }
    Ok(Some(rows))
}

#[derive(Deserialize, Serialize)]
struct CommitRow {
    replica_manifest_b64: String,
    replica_root_sha256: String,
    commit_attestation_b64: String,
    commit_attestation_sha256: String,
    commit_attestation_sig_b64: String,
    signer_key_id: String,
    counted_replica_set_digest: String,
    proof_id: String,
    committed_at_ms: u64,
}

impl CommitRow {
    fn disposition(&self, seq: u64) -> Value {
        json!({"dataset_id":CANARY_ID,"generation_seq":seq,"state":"committed","replica_root_sha256":self.replica_root_sha256,
            "counted_replica_set_digest":self.counted_replica_set_digest,"commit_attestation_sha256":self.commit_attestation_sha256,
            "committed_at_ms":self.committed_at_ms,"proof_id":self.proof_id})
    }
}

async fn committed(db: &D1Database, seq: u64) -> Result<Option<CommitRow>> {
    db.prepare("SELECT replica_manifest_b64,replica_root_sha256,commit_attestation_b64,commit_attestation_sha256,
        commit_attestation_sig_b64,signer_key_id,counted_replica_set_digest,proof_id,committed_at_ms
        FROM v2_generation_commit_attestations WHERE dataset_id='canary-v2-google-001' AND generation_seq=?1")
        .bind(&[value_u64(seq)?])?.first(None).await
}

async fn commit_verified(
    db: &D1Database,
    m: &Mutation,
    g: &GenerationRow,
    c: CommitRow,
    entries: &[ReplicaProjection],
    reason: &str,
    now: u64,
) -> Result<Response> {
    let Some(primary) = entries.iter().find(|e| e.ordinal == "R0") else {
        return error_response(
            "v2_commit_missing_recovery",
            "Primary recovery object R0 is required",
            409,
        );
    };
    if g.state != "reserved"
        || c.committed_at_ms < g.reserved_at_ms
        || c.committed_at_ms.abs_diff(now) > 60_000
        || entries.iter().any(|e| e.verified_at_ms > c.committed_at_ms)
    {
        return error_response(
            "v2_commit_timestamp",
            "Commit attestation must be fresh and follow reservation and all receipt times",
            409,
        );
    }
    let h = budget::health(db).await?;
    if h.keyring_clean != 1 || h.sink_healthy != 1 {
        return error_response(
            "v2_commit_health",
            "Fresh pinned sink and keyring evidence required for generation acceptance",
            409,
        );
    }
    // Deliberately use D1 live verified_at_ms rather than the original (possibly
    // hours-old) publication receipt. The existing 0116 guard remains intact.
    let proof=db.prepare("INSERT INTO replica_proofs_v2(proof_id,dataset_id,generation_seq,sink_id,account_id,physical_root_slug,
        endpoint_generation,codec,reserved_checkpoint_sha256,namespace_root_sha256,logical_membership_root_sha256,replica_root_sha256,
        key_id,key_ids_json,key_id_set_digest_hex,encoded_bytes,cipher_sha256,provider_file_id,provider_version,verified_at_ms)
        VALUES(?1,?2,?3,'gdrive-canary','gdrive-acct-1',?2,'gdrive-canary-eg1','carrenc1',?4,?5,?6,?7,
            ?8,?9,?10,?11,?12,?13,?14,CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))")
        .bind(&[value_string(&c.proof_id),value_string(CANARY_ID),value_u64(g.generation_seq)?,value_string(&g.reserved_checkpoint_sha256),
            value_string(&g.namespace_root_sha256),value_string(&g.logical_membership_root_sha256),value_string(&c.replica_root_sha256),
            value_string(&primary.key_id),value_string(&g.key_ids_json),value_string(&g.key_id_set_digest_hex),value_u64(primary.encoded_bytes)?,
            value_string(&primary.cipher_sha256_hex),value_string(&primary.provider_file_id),value_string(&primary.head_revision_id)])?;
    let attest=db.prepare("INSERT INTO v2_generation_commit_attestations(dataset_id,generation_seq,replica_manifest_b64,replica_root_sha256,
        commit_attestation_b64,commit_attestation_sha256,commit_attestation_sig_b64,signer_key_id,counted_replica_set_digest,proof_id,committed_at_ms)
        VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)")
        .bind(&[value_string(CANARY_ID),value_u64(g.generation_seq)?,value_string(&c.replica_manifest_b64),value_string(&c.replica_root_sha256),
            value_string(&c.commit_attestation_b64),value_string(&c.commit_attestation_sha256),value_string(&c.commit_attestation_sig_b64),
            value_string(&c.signer_key_id),value_string(&c.counted_replica_set_digest),value_string(&c.proof_id),value_u64(c.committed_at_ms)?])?;
    let commit=db.prepare("UPDATE archive_generations_v2 SET state='committed',committed_at_ms=?3,commit_attestation_sha256=?4,
        commit_attestation_sig_b64=?5,commit_attestation_signer_key_id=?6 WHERE dataset_id=?1 AND generation_seq=?2 AND state='reserved'")
        .bind(&[value_string(CANARY_ID),value_u64(g.generation_seq)?,value_u64(c.committed_at_ms)?,
            value_string(&c.commit_attestation_sha256),value_string(&c.commit_attestation_sig_b64),value_string(&c.signer_key_id)])?;
    let schedule=db.prepare("INSERT INTO v2_replica_scrub_schedule(dataset_id,generation_seq,ordinal,sink_id,endpoint_generation,sink_attempt_id,
        provider_file_id,head_revision_id,next_lookup_at_ms,next_full_at_ms)
        SELECT dataset_id,generation_seq,ordinal,sink_id,endpoint_generation,attempt_id,provider_file_id,head_revision_id,?3,?4
        FROM v2_sink_publication_evidence WHERE dataset_id=?1 AND generation_seq=?2")
        .bind(&[value_string(CANARY_ID),value_u64(g.generation_seq)?,value_u64(c.committed_at_ms.saturating_add(7*DAY_MS))?,
            value_u64(c.committed_at_ms.saturating_add(30*DAY_MS))?])?;
    let charge = budget::operation_statement(
        db,
        g.generation_seq,
        &format!("commit:{}", m.identity()),
        &Charge::coordination()?,
        now,
    )?;
    m.complete(
        db,
        vec![proof, attest, commit, schedule, charge],
        "v2_generation_committed",
        CANARY_ID,
        reason,
        now,
        &c.disposition(g.generation_seq),
    )
    .await
}

fn attestation_binding(
    generation: &GenerationRow,
    attestation: &CommitAttestation,
    replica_root: &str,
    counted_digest: &str,
) -> bool {
    attestation.archive_id == generation.archive_id
        && attestation.generation_seq == generation.generation_seq
        && attestation.predecessor_checkpoint_sha256 == ZERO
        && attestation.reserved_checkpoint_sha256 == generation.reserved_checkpoint_sha256
        && attestation.replica_root_sha256 == replica_root
        && attestation.counted_replica_set_digest == counted_digest
        && attestation.committed_at_ms >= generation.reserved_at_ms
}

async fn live_d1_time(db: &D1Database) -> Result<u64> {
    db.prepare("SELECT CAST(round(unixepoch('now','subsec')*1000) AS INTEGER) AS now_ms")
        .first::<u64>(Some("now_ms"))
        .await?
        .ok_or_else(|| phase1::invalid("D1 live clock unavailable"))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct FreezeRequest {
    signed_checkpoint_b64: String,
    ed25519_verify_public_key_b64: String,
    object_plan: FullObjectPlan,
    audit_reason: String,
}

pub(crate) async fn freeze_plan(
    request: &mut Request,
    env: &Env,
    db: &D1Database,
    dataset: &str,
    seq: u64,
    now: u64,
) -> Result<Response> {
    if !phase1::enabled(env, dataset) || seq != 1 {
        return error_response(
            "v2_freeze_scope",
            "Exact reserved Phase 1 generation required",
            409,
        );
    }
    let (mutation, input) =
        match Mutation::read::<FreezeRequest>(request, "v2:canary:1:freeze", MAX_PLAN_BODY_BYTES)
            .await?
        {
            Ok(v) => v,
            Err(r) => return Ok(r),
        };
    if let Some(r) = mutation.replay(db).await? {
        return Ok(r);
    }
    if !valid_audit_reason(&input.audit_reason)
        || !(2..=MAX_OBJECTS).contains(&input.object_plan.len())
    {
        return error_response(
            "v2_freeze_bounds",
            "Invalid plan count or audit reason",
            400,
        );
    }
    let Some(g) = generation(db, dataset, seq).await? else {
        return error_response(
            "v2_generation_missing",
            "Reserve the isolated generation first",
            409,
        );
    };
    let Some(plan) = wire::verify_freeze(&g, &input) else {
        return error_response(
            "v2_freeze_binding",
            "Checkpoint signature, key set, root or exact object plan binding failed",
            409,
        );
    };
    freeze_verified(db, env, &mutation, &g, plan, &input.audit_reason, now).await
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CommitRequest {
    replica_manifest_b64: String,
    commit_attestation_b64: String,
    commit_attestation_sig_b64: String,
    audit_reason: String,
}

#[expect(
    clippy::too_many_lines,
    reason = "commit binds canonical signed graph and one atomic proof transaction"
)]
pub(crate) async fn commit_generation(
    request: &mut Request,
    env: &Env,
    db: &D1Database,
    dataset: &str,
    seq: u64,
) -> Result<Response> {
    if !phase1::enabled(env, dataset) || seq != 1 {
        return error_response(
            "v2_commit_scope",
            "Exact reserved Phase 1 generation required",
            409,
        );
    }
    let (mutation, input) =
        match Mutation::read::<CommitRequest>(request, "v2:canary:1:commit", MAX_PLAN_BODY_BYTES)
            .await?
        {
            Ok(v) => v,
            Err(r) => return Ok(r),
        };
    if let Some(r) = mutation.replay(db).await? {
        return Ok(r);
    }
    if !valid_audit_reason(&input.audit_reason) {
        return error_response(
            "invalid_audit_reason",
            "Explicit commit audit reason required",
            400,
        );
    }
    if let Some(prior) = committed(db, seq).await? {
        return if prior.commit_attestation_b64 == input.commit_attestation_b64
            && prior.commit_attestation_sig_b64 == input.commit_attestation_sig_b64
            && prior.replica_manifest_b64 == input.replica_manifest_b64
        {
            json_response(&prior.disposition(seq), 200)
        } else {
            error_response(
                "v2_commit_conflict",
                "Generation already has a different immutable commit",
                409,
            )
        };
    }
    let (Some(g), Some(frozen)) = (generation(db, dataset, seq).await?, signing(db, seq).await?)
    else {
        return error_response(
            "v2_commit_missing_plan",
            "Generation and signed frozen plan required",
            409,
        );
    };
    if g.state != "reserved" {
        return error_response(
            "v2_commit_generation_state",
            "Only the exact reserved generation may commit",
            409,
        );
    }
    let Some(entries) = complete_replica_entries(db, &g).await? else {
        return error_response(
            "v2_commit_incomplete",
            "Every frozen ordinal needs one exact Google winner",
            409,
        );
    };
    let Some(canonical_replica) = wire::replica_bytes(&entries) else {
        return error_response(
            "v2_commit_replica_invalid",
            "Publication evidence does not form a complete canonical replica",
            409,
        );
    };
    let Ok(supplied_replica) = canonical_b64(&input.replica_manifest_b64, MAX_AUTHORITY_BYTES)
    else {
        return error_response(
            "v2_commit_replica_carrier",
            "Invalid bounded canonical replica carrier",
            409,
        );
    };
    if canonical_replica != supplied_replica {
        return error_response(
            "v2_commit_manifest_mismatch",
            "Replica manifest must equal canonical exact published evidence",
            409,
        );
    }
    let root = sha256_hex(&canonical_replica);
    let Some(counted) = wire::counted_digest(&root) else {
        return error_response(
            "v2_commit_counted_set",
            "Cannot form exact Google-only counted replica set",
            409,
        );
    };
    let Some(attestation) = wire::verify_commit(&frozen, &input) else {
        return error_response(
            "v2_commit_signature",
            "Invalid canonical signed commit attestation",
            409,
        );
    };
    if !attestation_binding(&g, &attestation, &root, &counted) {
        return error_response(
            "v2_commit_attestation_binding",
            "Commit attestation roots or predecessor disagree",
            409,
        );
    }
    let attestation_sha = sha256_hex(canonical_b64(
        &input.commit_attestation_b64,
        MAX_AUTHORITY_BYTES,
    )?);
    let c = CommitRow {
        replica_manifest_b64: input.replica_manifest_b64,
        replica_root_sha256: root,
        commit_attestation_b64: input.commit_attestation_b64,
        commit_attestation_sha256: attestation_sha.clone(),
        commit_attestation_sig_b64: input.commit_attestation_sig_b64,
        signer_key_id: frozen.signer_key_id,
        counted_replica_set_digest: counted,
        proof_id: format!("proof_v2_canary_{}", &attestation_sha[..40]),
        committed_at_ms: attestation.committed_at_ms,
    };
    let now = live_d1_time(db).await?;
    commit_verified(db, &mutation, &g, c, &entries, &input.audit_reason, now).await
}

#[derive(Deserialize, Serialize)]
struct PublishedSinkPin {
    remote_parent_id: String,
    remote_drive_id: String,
}

pub(crate) async fn restore_authority(
    env: &Env,
    db: &D1Database,
    dataset: &str,
    seq: u64,
) -> Result<Response> {
    if !phase1::enabled(env, dataset) || seq != 1 {
        return error_response("v2_restore_scope", "Exact Phase 1 generation required", 409);
    }
    let Some(bytes) = committed_authority(db, dataset, seq).await? else {
        return error_response(
            "v2_restore_authority_invalid",
            "Exact committed proof and immutable authority required",
            409,
        );
    };
    let mut response = Response::from_bytes(bytes)?;
    response
        .headers_mut()
        .set("content-type", "application/json")?;
    response.headers_mut().set("cache-control", "no-store")?;
    Ok(response)
}

#[derive(Deserialize, Serialize)]
struct StatusAttempt {
    attempt_id: String,
    attempt_kind: String,
    state: String,
}

#[derive(Deserialize, Serialize)]
struct StatusTask {
    task_id: String,
    state: String,
}

#[derive(Deserialize, Serialize)]
struct StatusStagingWinner {
    attempt_id: String,
    bucket: String,
    physical_key: String,
    r2_etag: String,
    encoded_bytes: u64,
    sha256_hex: String,
}

#[derive(Deserialize, Serialize)]
struct StatusSealWinner {
    attempt_id: String,
    staging_attempt_id: String,
    key_id: String,
    bucket: String,
    physical_key: String,
    r2_etag: String,
    cipher_sha256_hex: String,
    encoded_bytes: u64,
    plaintext_sha256_hex: String,
    plaintext_bytes: u64,
    frame_manifest_digest_hex: String,
}

#[derive(Deserialize)]
struct StatusOrdinal {
    ordinal: String,
}

/// Bare live R2 HEAD identity of an exact winner key, or `null` when absent.
async fn live_head(env: &Env, binding: &str, key: &str) -> Result<Value> {
    let bucket = env
        .bucket(binding)
        .map_err(|_| worker::Error::RustError(format!("{binding} binding unavailable")))?;
    Ok(match bucket.head(key).await? {
        Some(head) => {
            let etag = head.etag();
            let etag = etag.trim();
            let bare = etag
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .unwrap_or(etag);
            json!({"etag":bare,"bytes":head.size()})
        }
        None => Value::Null,
    })
}

/// Read-only operator status for an exact Phase 1 generation, so an operator
/// run can resume only from Control-accepted winners (zero D1 writes).
pub(crate) async fn generation_status(
    env: &Env,
    db: &D1Database,
    dataset: &str,
    seq: u64,
) -> Result<Response> {
    if !phase1::enabled(env, dataset) || seq != 1 {
        return error_response("v2_status_scope", "Exact Phase 1 generation required", 409);
    }
    let generation_row = generation(db, dataset, seq).await?;
    let frozen = signing(db, seq).await?;
    let generation_json = generation_row.as_ref().map(|g| {
        json!({"dataset_id":g.dataset_id,"generation_id":g.generation_id,"generation_seq":g.generation_seq,
            "activation_seq":g.activation_seq,"state":g.state,"reserved_checkpoint_sha256":g.reserved_checkpoint_sha256,
            "namespace_root_sha256":g.namespace_root_sha256,"logical_membership_root_sha256":g.logical_membership_root_sha256,
            "key_backup_receipt_id":Value::Null})
    });
    let mut generation_json = generation_json;
    if let Some(value) = generation_json.as_mut() {
        let receipt = db
            .prepare("SELECT key_backup_receipt_id FROM v2_generation_escrow_bindings WHERE dataset_id=?1 AND generation_seq=?2")
            .bind(&[value_string(dataset), value_u64(seq)?])?
            .first::<String>(Some("key_backup_receipt_id"))
            .await?;
        value["key_backup_receipt_id"] = json!(receipt);
    }
    let mut objects = Vec::new();
    let mut frozen_json = Value::Null;
    if let Some(frozen) = &frozen {
        let ordinals = db.prepare("SELECT ordinal FROM v2_generation_object_plan WHERE dataset_id=?1 AND generation_seq=?2
            ORDER BY substr(ordinal,1,1),CAST(substr(ordinal,2) AS INTEGER)")
            .bind(&[value_string(dataset), value_u64(seq)?])?.all().await?.results::<StatusOrdinal>()?;
        let cost=db.prepare("SELECT cost_nano_usd FROM v2_spend_ledger WHERE entry_kind='generation_estimate' AND dataset_id=?1 AND generation_seq=?2")
            .bind(&[value_string(dataset),value_u64(seq)?])?.first::<u64>(Some("cost_nano_usd")).await?;
        frozen_json = json!({"frozen_plan_digest_hex":frozen.frozen_plan_digest_hex,"object_count":ordinals.len(),
            "estimated_cost_nano_usd":cost});
        for StatusOrdinal { ordinal } in ordinals {
            let bind = [
                value_string(dataset),
                value_u64(seq)?,
                value_string(&ordinal),
            ];
            let active_attempts = db.prepare("SELECT attempt_id,attempt_kind,state FROM v2_write_attempts
                WHERE dataset_id=?1 AND generation_seq=?2 AND logical_object_id=?3 AND state NOT IN ('published','dead')
                ORDER BY created_at_ms,attempt_id")
                .bind(&bind)?.all().await?.results::<StatusAttempt>()?;
            let tasks = db.prepare("SELECT t.task_id,t.state FROM tasks t JOIN v2_stage_task_specs s USING(task_id)
                WHERE t.task_kind='v2.stage' AND s.dataset_id=?1 AND s.generation_seq=?2
                  AND EXISTS(SELECT 1 FROM json_each(s.spec_json,'$.ordinals') j WHERE j.value=?3)
                ORDER BY t.created_at_ms,t.task_id")
                .bind(&bind)?.all().await?.results::<StatusTask>()?;
            // `committed` (finalized), `failed` and `cancelled` are terminal
            // task states; anything else (including quarantine) fails closed.
            let failed = tasks.iter().filter(|t| t.state == "failed").count();
            let open: Vec<_> = tasks
                .into_iter()
                .filter(|t| !matches!(t.state.as_str(), "committed" | "failed" | "cancelled"))
                .collect();
            let staging = db.prepare("SELECT w.winning_attempt_id AS attempt_id,i.bucket,i.physical_key,i.r2_etag,i.encoded_bytes,i.sha256_hex
                FROM v2_publication_winners w
                JOIN v2_write_attempts a ON a.attempt_id=w.winning_attempt_id AND a.state='published' AND a.attempt_kind='client_staging_upload'
                JOIN v2_published_r2_identities i ON i.attempt_id=a.attempt_id
                WHERE w.dataset_id=?1 AND w.generation_seq=?2 AND w.winner_scope_id='staging' AND w.logical_object_id=?3 AND w.repair_seq=0")
                .bind(&bind)?.first::<StatusStagingWinner>(None).await?;
            let seal = db.prepare("SELECT se.attempt_id,se.staging_attempt_id,se.key_id,i.bucket,i.physical_key,i.r2_etag,
                    se.cipher_sha256_hex,se.encoded_bytes,se.plaintext_sha256_hex,se.plaintext_bytes,se.frame_manifest_digest_hex
                FROM v2_publication_winners w
                JOIN v2_write_attempts a ON a.attempt_id=w.winning_attempt_id AND a.state='published' AND a.attempt_kind='crypto_seal_encrypt'
                JOIN v2_seal_publication_evidence se ON se.attempt_id=a.attempt_id
                JOIN v2_published_r2_identities i ON i.attempt_id=a.attempt_id
                WHERE w.dataset_id=?1 AND w.generation_seq=?2 AND w.winner_scope_id='ciphertext' AND w.logical_object_id=?3 AND w.repair_seq=0")
                .bind(&bind)?.first::<StatusSealWinner>(None).await?;
            let sink = replica_rows(db, seq, Some(&ordinal))
                .await?
                .into_iter()
                .next();
            let staging_live = match (&staging, &seal, &sink) {
                (Some(w), None, None) => live_head(env, "V2_STAGING_R2", &w.physical_key).await?,
                _ => Value::Null,
            };
            let seal_live = match (&seal, &sink) {
                (Some(w), None) => live_head(env, "V2_CIPHERTEXT_R2", &w.physical_key).await?,
                _ => Value::Null,
            };
            let staging = staging.map(|w| {
                let mut value = json!(w);
                value["live"] = staging_live;
                value
            });
            let seal = seal.map(|w| {
                let mut value = json!(w);
                value["live"] = seal_live;
                value
            });
            objects.push(json!({"ordinal":ordinal,"active_attempts":active_attempts,"open_staging_tasks":open,
                "failed_staging_task_count":failed,"staging_winner":staging,"seal_winner":seal,"sink_winner":sink}));
        }
    }
    let mut response = json_response(
        &json!({"dataset_id":dataset,"generation_seq":seq,"generation":generation_json,
            "frozen_plan":frozen_json,"objects":objects}),
        200,
    )?;
    response.headers_mut().set("cache-control", "no-store")?;
    Ok(response)
}

pub(crate) async fn committed_authority(
    db: &D1Database,
    dataset: &str,
    seq: u64,
) -> Result<Option<Vec<u8>>> {
    if dataset != CANARY_ID || seq != 1 {
        return Ok(None);
    }
    let (Some(g), Some(frozen), Some(c)) = (
        generation(db, dataset, seq).await?,
        signing(db, seq).await?,
        committed(db, seq).await?,
    ) else {
        return Ok(None);
    };
    if g.state != "committed"
        || g.committed_at_ms != Some(c.committed_at_ms)
        || g.commit_attestation_sha256.as_ref() != Some(&c.commit_attestation_sha256)
        || g.commit_attestation_sig_b64.as_ref() != Some(&c.commit_attestation_sig_b64)
        || g.commit_attestation_signer_key_id.as_ref() != Some(&c.signer_key_id)
        || c.signer_key_id != frozen.signer_key_id
    {
        return Ok(None);
    }
    let proof=db.prepare("SELECT * FROM replica_proofs_v2 WHERE proof_id=?1 AND dataset_id=?2 AND generation_seq=?3
        AND sink_id='gdrive-canary' AND account_id='gdrive-acct-1' AND endpoint_generation='gdrive-canary-eg1'
        AND reserved_checkpoint_sha256=?4 AND replica_root_sha256=?5")
        .bind(&[value_string(&c.proof_id),value_string(dataset),value_u64(seq)?,
            value_string(&g.reserved_checkpoint_sha256),value_string(&c.replica_root_sha256)])?
        .first::<carrack_backup_pack::recovery_v2::ReplicaProofRow>(None).await?;
    let pins=db.prepare("SELECT DISTINCT e.remote_parent_id,w.remote_drive_id FROM v2_sink_publication_evidence e
        JOIN v2_publication_winners w ON w.winning_attempt_id=e.attempt_id
        WHERE e.dataset_id=?1 AND e.generation_seq=?2 AND e.sink_id='gdrive-canary' AND e.account_id='gdrive-acct-1'
          AND e.endpoint_generation='gdrive-canary-eg1' LIMIT 2")
        .bind(&[value_string(dataset),value_u64(seq)?])?.all().await?.results::<PublishedSinkPin>()?;
    let (Some(proof), [pin]) = (proof, pins.as_slice()) else {
        return Ok(None);
    };
    if pin.remote_drive_id != "my_drive" || pin.remote_parent_id.is_empty() {
        return Ok(None);
    }
    let Some(bytes) = wire::authority_bytes(&g, &frozen, &c, &proof, pin) else {
        return Ok(None);
    };
    Ok(Some(bytes))
}

mod wire {
    use super::{
        CommitAttestation, CommitRequest, CommitRow, FreezeRequest, FrozenSigningRow,
        GenerationRow, MAX_AUTHORITY_BYTES, ObjectPlanRow, PlanProjection, PublishedSinkPin,
        ReplicaProjection, VerifiedFreeze, canonical_b64, checkpoint_binding, phase1, sha256_hex,
    };
    use carrack_backup_pack::recovery_v2::{
        CommittedGenerationRow, DataObjectPlan, ObjectPlanEntry, ObjectRole,
        REPLICA_MANIFEST_SCHEMA, RESTORE_AUTHORITY_SCHEMA, ReplicaManifest, ReplicaProofRow,
        RestoreAuthority, RestoreSinkPin, SignedPreparedCheckpoint, canonical_json_bytes,
        checkpoint_signer_key_id, counted_replica_set_digest, full_plan_digest,
        parse_canonical_json,
    };
    use serde::Serialize;
    use serde_json::json;

    fn canonical_string<T: Serialize + ?Sized>(value: &T) -> Option<String> {
        String::from_utf8(canonical_json_bytes(value).ok()?).ok()
    }

    fn project_entry(entry: &ObjectPlanEntry) -> Option<PlanProjection> {
        let member_range_json = match entry.member_range() {
            Some(range) => Some(canonical_string(range)?),
            None => None,
        };
        let member_range_digest_hex = entry
            .member_range()
            .map(carrack_backup_pack::recovery_v2::MemberRange::sha256)
            .transpose()
            .ok()?;
        Some(PlanProjection {
            row: ObjectPlanRow {
                ordinal: entry.ordinal().to_owned(),
                role: match entry.role() {
                    ObjectRole::Data => "data",
                    ObjectRole::Recovery => "recovery",
                }
                .to_owned(),
                plaintext_sha256_hex: entry.plaintext_sha256_hex().to_owned(),
                plaintext_bytes: entry.plaintext_bytes(),
                ciphertext_bytes: carrack_backup_pack::carrenc1_encoded_bytes(
                    entry.plaintext_bytes(),
                )
                .ok()?,
                wire_version: entry.wire_version(),
                frozen_manifest_sha256_hex: entry.frozen_manifest_sha256_hex().to_owned(),
                member_range_digest_hex,
                frame_manifest_digest_hex: entry.frame_manifest_digest_hex().to_owned(),
                plan_binding_digest_hex: entry.plan_binding_digest_hex().ok()?,
            },
            canonical_entry: canonical_string(entry)?,
            member_range_json,
        })
    }

    pub(super) fn verify_freeze(
        g: &GenerationRow,
        input: &FreezeRequest,
    ) -> Option<VerifiedFreeze> {
        let signed_bytes = canonical_b64(&input.signed_checkpoint_b64, MAX_AUTHORITY_BYTES).ok()?;
        let signed: SignedPreparedCheckpoint = parse_canonical_json(&signed_bytes).ok()?;
        signed.verify(&input.ed25519_verify_public_key_b64).ok()?;
        let data = DataObjectPlan::from_full_plan(&input.object_plan).ok()?;
        let data_bytes = canonical_json_bytes(&data).ok()?;
        if !checkpoint_binding(
            g,
            &signed.checkpoint,
            &input.ed25519_verify_public_key_b64,
            &signed_bytes,
            &data_bytes,
        ) {
            return None;
        }
        Some(VerifiedFreeze {
            signed_checkpoint_b64: input.signed_checkpoint_b64.clone(),
            public_key_b64: input.ed25519_verify_public_key_b64.clone(),
            signer_id: checkpoint_signer_key_id(&input.ed25519_verify_public_key_b64).ok()?,
            physical_plan_root: data.physical_plan_root().ok()?,
            full_plan_digest: full_plan_digest(&input.object_plan).ok()?,
            objects: input
                .object_plan
                .iter()
                .map(project_entry)
                .collect::<Option<Vec<_>>>()?,
        })
    }

    pub(super) fn replica_bytes(entries: &[ReplicaProjection]) -> Option<Vec<u8>> {
        // The D1 projection is not the canonical encoder. Parse the shared
        // typed manifest (including role and verification-mode enums) and
        // serialize it in its declared canonical order.
        let manifest: ReplicaManifest = serde_json::from_value(json!({
            "schema": REPLICA_MANIFEST_SCHEMA, "entries": entries
        }))
        .ok()?;
        manifest.validate().ok()?;
        canonical_json_bytes(&manifest).ok()
    }

    pub(super) fn counted_digest(root: &str) -> Option<String> {
        counted_replica_set_digest(&[(
            phase1::SINK_ID.to_owned(),
            phase1::ACCOUNT_ID.to_owned(),
            phase1::ENDPOINT.to_owned(),
            root.to_owned(),
        )])
        .ok()
    }

    pub(super) fn verify_commit(
        frozen: &FrozenSigningRow,
        input: &CommitRequest,
    ) -> Option<CommitAttestation> {
        let bytes = canonical_b64(&input.commit_attestation_b64, MAX_AUTHORITY_BYTES).ok()?;
        let attestation: CommitAttestation = parse_canonical_json(&bytes).ok()?;
        attestation
            .verify(
                &input.commit_attestation_sig_b64,
                &frozen.ed25519_verify_public_key_b64,
            )
            .ok()?;
        Some(attestation)
    }

    pub(super) fn authority_bytes(
        g: &GenerationRow,
        f: &FrozenSigningRow,
        c: &CommitRow,
        proof: &ReplicaProofRow,
        pin: &PublishedSinkPin,
    ) -> Option<Vec<u8>> {
        let generation: CommittedGenerationRow =
            serde_json::from_value(serde_json::to_value(g).ok()?).ok()?;
        let key_ids = serde_json::from_str(&g.key_ids_json).ok()?;
        let authority = RestoreAuthority {
            schema: RESTORE_AUTHORITY_SCHEMA.to_owned(),
            generation,
            ed25519_verify_public_key_b64: f.ed25519_verify_public_key_b64.clone(),
            signer_key_id: f.signer_key_id.clone(),
            key_ids,
            key_id_set_digest: g.key_id_set_digest_hex.clone(),
            sink: RestoreSinkPin {
                sink_id: phase1::SINK_ID.to_owned(),
                account_id: phase1::ACCOUNT_ID.to_owned(),
                endpoint_generation: phase1::ENDPOINT.to_owned(),
                drive_id: pin.remote_drive_id.clone(),
                root_folder_id: pin.remote_parent_id.clone(),
                object_prefix: phase1::OBJECT_PREFIX.to_owned(),
            },
            replica_manifest_b64: c.replica_manifest_b64.clone(),
            commit_attestation_b64: c.commit_attestation_b64.clone(),
            commit_attestation_sig_b64: c.commit_attestation_sig_b64.clone(),
            proof: proof.clone(),
        };
        let bytes = canonical_json_bytes(&authority).ok()?;
        // Check the same complete proof graph the offline machine will use,
        // without relying on current Google credentials or importing any keys.
        RestoreAuthority::parse_and_verify(&bytes, &sha256_hex(&bytes)).ok()?;
        Some(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use carrack_backup_pack::recovery_v2::{
        CheckpointSigningKey, DataObjectPlan, DataObjectPlanEntry, MemberRange,
        NATIVE_VERIFIER_REVISION, ObjectPlanEntry, PREPARED_CHECKPOINT_SCHEMA,
        RecoveryObjectPlanEntry, SignedPreparedCheckpoint, canonical_json_bytes,
    };

    fn freeze_fixture() -> (GenerationRow, FreezeRequest, SignedPreparedCheckpoint) {
        let signing_key = CheckpointSigningKey::from_bytes(&[0x45; 32]);
        let public_key = signing_key.verifying_key_b64();
        let key_id = "13".repeat(8);
        let keyset =
            carrack_backup_pack::key_id_set_digest_from_parts(CANARY_ID, &public_key, &[&key_id])
                .unwrap();
        let plan = vec![
            ObjectPlanEntry::Data(DataObjectPlanEntry {
                ordinal: "D0".into(),
                plaintext_sha256_hex: "11".repeat(32),
                plaintext_bytes: 1024,
                wire_version: 4,
                member_range: MemberRange {
                    first_member_ordinal: 0,
                    member_count: 1,
                    frozen_manifest_sha256_hex: "22".repeat(32),
                },
                frame_manifest_digest_hex: "33".repeat(32),
            }),
            ObjectPlanEntry::Recovery(RecoveryObjectPlanEntry {
                ordinal: "R0".into(),
                plaintext_sha256_hex: "44".repeat(32),
                plaintext_bytes: 2048,
                wire_version: 4,
                frozen_manifest_sha256_hex: "55".repeat(32),
                frame_manifest_digest_hex: "66".repeat(32),
            }),
        ];
        let signed = SignedPreparedCheckpoint::sign(
            PreparedCheckpoint {
                schema: PREPARED_CHECKPOINT_SCHEMA.into(),
                archive_id: CANARY_ID.into(),
                dataset_id: CANARY_ID.into(),
                generation_seq: 1,
                predecessor_checkpoint_sha256: ZERO.into(),
                logical_membership_root: "aa".repeat(32),
                namespace_root: "bb".repeat(32),
                physical_plan_root: DataObjectPlan::from_full_plan(&plan)
                    .unwrap()
                    .physical_plan_root()
                    .unwrap(),
                key_ids: vec![key_id.clone()],
                key_id_set_digest: keyset.clone(),
                packer_revision: carrack_backup_pack::V4_PACK_FORMAT_REVISION.into(),
                encoder_revision: "test-encoder".into(),
                native_verifier_revision: NATIVE_VERIFIER_REVISION.into(),
            },
            &signing_key,
        )
        .unwrap();
        let row = GenerationRow {
            dataset_id: CANARY_ID.into(),
            generation_seq: 1,
            generation_id: "local-test".into(),
            predecessor_generation_seq: 0,
            generation_kind: "standard".into(),
            archive_id: CANARY_ID.into(),
            physical_root_slug: CANARY_ID.into(),
            activation_seq: 1,
            catalog_ids_json: "[]".into(),
            state: "reserved".into(),
            reserved_checkpoint_sha256: signed.reserved_checkpoint_sha256().unwrap(),
            namespace_root_sha256: signed.checkpoint.namespace_root.clone(),
            logical_membership_root_sha256: signed.checkpoint.logical_membership_root.clone(),
            key_ids_json: serde_json::to_string(&[key_id]).unwrap(),
            key_id_set_digest_hex: keyset,
            reserved_at_ms: 1,
            committed_at_ms: None,
            commit_attestation_sha256: None,
            commit_attestation_sig_b64: None,
            commit_attestation_signer_key_id: None,
        };
        let request = FreezeRequest {
            signed_checkpoint_b64: STANDARD.encode(canonical_json_bytes(&signed).unwrap()),
            ed25519_verify_public_key_b64: public_key,
            object_plan: plan,
            audit_reason: "Local signed plan".into(),
        };
        (row, request, signed)
    }

    #[test]
    fn freeze_rejects_signature_even_when_the_reserved_hash_matches() {
        let (mut row, mut request, mut signed) = freeze_fixture();
        assert!(wire::verify_freeze(&row, &request).is_some());
        signed.signature_b64 = STANDARD.encode([0u8; 64]);
        row.reserved_checkpoint_sha256 = signed.reserved_checkpoint_sha256().unwrap();
        request.signed_checkpoint_b64 = STANDARD.encode(canonical_json_bytes(&signed).unwrap());
        assert!(wire::verify_freeze(&row, &request).is_none());
    }

    #[test]
    fn freeze_rejects_changed_physical_root_and_member_ranges() {
        let (row, mut request, _) = freeze_fixture();
        assert!(wire::verify_freeze(&row, &request).is_some());
        if let ObjectPlanEntry::Data(entry) = &mut request.object_plan[0] {
            entry.plaintext_sha256_hex = "77".repeat(32);
        }
        assert!(wire::verify_freeze(&row, &request).is_none());
        let (_, mut request, _) = freeze_fixture();
        if let ObjectPlanEntry::Data(entry) = &mut request.object_plan[0] {
            entry.member_range.first_member_ordinal = 1;
        }
        assert!(wire::verify_freeze(&row, &request).is_none());
    }
}

/// Incremental shadow generation authority. These helpers are deliberately
/// not called from the historical canary routes. P2-05 supplies exact
/// accepted attempts/receipts; P2-06 consumes the independent committed
/// authority for marker and anchor publication; P2-08 owns dispatch/drain.
#[allow(
    dead_code,
    reason = "P2-11 wires shadow routes; subsequent Wave 1 modules consume these contracts"
)]
pub(crate) mod shadow {
    use super::{MAX_OBJECTS, canonical_b64};
    use crate::cf_v2_dual_run_enrollment::repair_capability;
    use crate::cf_v2_generation_reservation::shadow::{ReserveRequest, RetainedCiphertext};
    use crate::cf_v2_phase1_common::{
        digest, invalid,
        shadow::{
            self as common, ACTOR, AttemptSlotRef, HeadRef, Operation, ReservationRef,
            SupersessionTarget, canonical, canonical_digest, require, safe_id,
        },
    };
    use crate::cf_v2_phase1_identity::shadow::{EscrowBinding, fresh_escrow};
    use crate::cf_v2_rollout_budget::{Charge, shadow::CampaignBudget};
    use crate::dataset_policy_support::{sha256_hex, value_opt_string, value_string, value_u64};
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use carrack_backup_pack::recovery_v2::{
        CommitAttestation, DataObjectPlan, DataObjectPlanEntry, FullObjectPlan, MemberRange,
        ObjectPlanEntry, ObjectRole, PreparedCheckpoint, RecoveryObjectPlanEntry, ReplicaManifest,
        ReplicaManifestEntry, ReplicaVerificationMode, RestoreSinkPin, SignedPreparedCheckpoint,
        checkpoint_signer_key_id, counted_replica_set_digest, full_plan_digest, ordinal_index,
        parse_canonical_json,
        shadow::{HistoricalRepairLink, RecoveryScope, SignedHistoricalRepairLink},
        verify_checkpoint_signature,
    };
    use carrack_cf_data_plane::crypto_seal_receipt::{
        SignedCryptoSealReceipt, verify_crypto_seal_receipt,
    };
    use serde::{Deserialize, Serialize};
    use serde_json::{Value, json};
    use worker::{
        Env, Request, Response, Result,
        d1::{D1Database, D1PreparedStatement},
    };

    pub(crate) struct VerifiedFreeze {
        pub(crate) checkpoint: PreparedCheckpoint,
        pub(crate) checkpoint_sha256_hex: String,
        pub(crate) signer_key_id: String,
        pub(crate) full_plan_digest: String,
    }

    pub(crate) struct FreezeInput<'a> {
        pub(crate) reservation: &'a ReservationRef,
        pub(crate) predecessor: &'a HeadRef,
        pub(crate) source_manifest_sha256_hex: &'a str,
        pub(crate) encoder_revision: &'a str,
        pub(crate) signed_checkpoint_b64: &'a str,
        pub(crate) verifying_key_b64: &'a str,
        pub(crate) object_plan: &'a FullObjectPlan,
    }

    impl<'a> From<&'a ReserveRequest> for FreezeInput<'a> {
        fn from(input: &'a ReserveRequest) -> Self {
            Self {
                reservation: &input.reservation,
                predecessor: &input.predecessor,
                source_manifest_sha256_hex: &input.window.source_manifest_sha256_hex,
                encoder_revision: &input.window.encoder_revision,
                signed_checkpoint_b64: &input.signed_checkpoint_b64,
                verifying_key_b64: &input.ed25519_verify_public_key_b64,
                object_plan: &input.object_plan,
            }
        }
    }

    /// Use the unchanged signed checkpoint and D/R encoders, but bind them
    /// to the explicit shadow archive, exact predecessor, frozen source
    /// manifest and complete attested signer/key set.
    pub(crate) fn verify_freeze(
        input: &ReserveRequest,
        archive: &str,
        dataset: &str,
        escrow: &EscrowBinding,
    ) -> Result<VerifiedFreeze> {
        verify_frozen_plan(&input.into(), archive, dataset, escrow)
    }

    pub(crate) fn verify_frozen_plan(
        input: &FreezeInput<'_>,
        archive: &str,
        dataset: &str,
        escrow: &EscrowBinding,
    ) -> Result<VerifiedFreeze> {
        require(
            (2..=MAX_OBJECTS).contains(&input.object_plan.len()),
            "Invalid shadow D/R plan count",
        )?;
        let checked = canonical_b64(input.signed_checkpoint_b64, 49_152)?;
        let signed: SignedPreparedCheckpoint = parse_canonical_json(&checked)
            .map_err(|_| invalid("Invalid canonical shadow checkpoint"))?;
        signed
            .verify(input.verifying_key_b64)
            .map_err(|_| invalid("Invalid shadow checkpoint signature"))?;
        let data = DataObjectPlan::from_full_plan(input.object_plan)
            .map_err(|_| invalid("Invalid canonical shadow D/R plan"))?;
        let physical_root = data
            .physical_plan_root()
            .map_err(|_| invalid("Invalid shadow physical plan root"))?;
        let c = &signed.checkpoint;
        require(
            c.archive_id == archive
                && c.dataset_id == dataset
                && c.generation_seq == input.reservation.generation_seq
                && c.predecessor_checkpoint_sha256 == input.predecessor.checkpoint_sha256
                && c.logical_membership_root == input.source_manifest_sha256_hex
                && c.encoder_revision == input.encoder_revision
                && c.encoder_revision.starts_with("zstd/")
                && c.encoder_revision.contains("/level-3/")
                && c.physical_plan_root == physical_root
                && c.key_ids == escrow.key_ids()?
                && c.key_id_set_digest == escrow.key_id_set_digest_hex,
            "Shadow checkpoint differs from signed source, exact predecessor, approved encoder, plan or escrow",
        )?;
        Ok(VerifiedFreeze {
            checkpoint: signed.checkpoint,
            checkpoint_sha256_hex: sha256_hex(checked),
            signer_key_id: checkpoint_signer_key_id(input.verifying_key_b64)
                .map_err(|_| invalid("Invalid shadow signer"))?,
            full_plan_digest: full_plan_digest(input.object_plan)
                .map_err(|_| invalid("Invalid frozen plan digest"))?,
        })
    }

    pub(crate) fn freeze_statements(
        db: &D1Database,
        input: &FreezeInput<'_>,
        verified: &VerifiedFreeze,
        now: u64,
    ) -> Result<Vec<D1PreparedStatement>> {
        let mut writes = Vec::with_capacity(input.object_plan.len() + 1);
        for p in input.object_plan {
            let role = match p.role() {
                ObjectRole::Data => "data",
                ObjectRole::Recovery => "recovery",
            };
            let ordinal_num = ordinal_index(p.ordinal(), p.role())
                .map_err(|_| invalid("Invalid shadow ordinal"))?;
            let cipher = carrack_backup_pack::carrenc1_encoded_bytes(p.plaintext_bytes())
                .map_err(|_| invalid("Invalid shadow cipher geometry"))?;
            let binding = p
                .plan_binding_digest_hex()
                .map_err(|_| invalid("Invalid plan binding"))?;
            let range = p.member_range();
            let first = range.map_or(Ok(worker::wasm_bindgen::JsValue::NULL), |r| {
                value_u64(r.first_member_ordinal)
            })?;
            let count = range.map_or(Ok(worker::wasm_bindgen::JsValue::NULL), |r| {
                value_u64(r.member_count)
            })?;
            writes.push(db.prepare("INSERT INTO v2_shadow_object_plan(reservation_id,ordinal,role,ordinal_index,wire_version,
               plaintext_bytes,ciphertext_bytes,plaintext_sha256_hex,frozen_manifest_sha256_hex,frame_manifest_digest_hex,plan_binding_digest_hex,first_member_ordinal,member_count)
               VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)")
                .bind(&[value_string(&input.reservation.reservation_id),value_string(p.ordinal()),value_string(role),value_u64(ordinal_num)?,
                    value_u64(u64::from(p.wire_version()))?,value_u64(p.plaintext_bytes())?,value_u64(cipher)?,
                    value_string(p.plaintext_sha256_hex()),value_string(p.frozen_manifest_sha256_hex()),value_string(p.frame_manifest_digest_hex()),
                    value_string(&binding),first,count])?);
        }
        writes.push(db.prepare("INSERT INTO v2_shadow_generation_signing_keys(reservation_id,signer_key_id,verifying_key_b64,signed_checkpoint_b64,
            checkpoint_sha256_hex,physical_plan_root_sha256_hex,frozen_plan_digest_hex,frozen_at_ms) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)")
            .bind(&[value_string(&input.reservation.reservation_id),value_string(&verified.signer_key_id),value_string(input.verifying_key_b64),
                value_string(input.signed_checkpoint_b64),value_string(&verified.checkpoint_sha256_hex),value_string(&verified.checkpoint.physical_plan_root),
                value_string(&verified.full_plan_digest),value_u64(now)?])?);
        Ok(writes)
    }

    #[derive(Clone, Debug, Deserialize, Serialize)]
    struct FrozenRow {
        archive_id: String,
        dataset_id: String,
        physical_root_slug: String,
        activation_seq: u64,
        policy_content_digest_hex: String,
        approved_destinations_digest_hex: String,
        source_dataset_id: String,
        source_archive_id: String,
        source_root_slug: String,
        stream_id: String,
        state: String,
        kind: String,
        predecessor_reservation_id: Option<String>,
        predecessor_checkpoint_sha256: String,
        reserved_checkpoint_sha256: String,
        namespace_root_sha256: String,
        logical_membership_root_sha256: String,
        planned_object_count: u64,
        reserved_at_ms: u64,
        source_manifest_sha256_hex: String,
        source_pin_sha256_hex: String,
        layout_spec_ref: String,
        encoder_revision: String,
        retained_until_ms: u64,
        signer_key_id: String,
        verifying_key_b64: String,
        signed_checkpoint_b64: String,
        frozen_plan_digest_hex: String,
        key_id_set_digest_hex: String,
        key_ids_json: String,
        grant_revision: u64,
        sink_id: String,
        account_id: String,
        endpoint_generation: String,
        drive_id: String,
        root_folder_id: String,
        object_prefix: String,
    }

    impl FrozenRow {
        fn predecessor(&self, r: &ReservationRef) -> HeadRef {
            HeadRef {
                generation_seq: r.generation_seq - 1,
                reservation_id: self.predecessor_reservation_id.clone(),
                checkpoint_sha256: self.predecessor_checkpoint_sha256.clone(),
            }
        }

        fn sink(&self) -> RestoreSinkPin {
            RestoreSinkPin {
                sink_id: self.sink_id.clone(),
                account_id: self.account_id.clone(),
                endpoint_generation: self.endpoint_generation.clone(),
                drive_id: self.drive_id.clone(),
                root_folder_id: self.root_folder_id.clone(),
                object_prefix: self.object_prefix.clone(),
            }
        }

        fn recovery_scope(&self, r: &ReservationRef) -> RecoveryScope {
            RecoveryScope {
                enrollment_id: r.enrollment_id.clone(),
                archive_id: self.archive_id.clone(),
                physical_root_slug: self.physical_root_slug.clone(),
                activation_seq: self.activation_seq,
                policy_content_digest_hex: self.policy_content_digest_hex.clone(),
                approved_destinations_digest_hex: self.approved_destinations_digest_hex.clone(),
                source_dataset_id: self.source_dataset_id.clone(),
                source_archive_id: self.source_archive_id.clone(),
                source_root_slug: self.source_root_slug.clone(),
                stream_id: self.stream_id.clone(),
                layout_spec_ref: self.layout_spec_ref.clone(),
                sink: self.sink(),
            }
        }
    }

    const FROZEN_ROW_SQL: &str = "SELECT g.archive_id,e.dataset_id,e.physical_root_slug,g.activation_seq,a.policy_content_digest_hex,a.approved_destinations_digest_hex,e.source_dataset_id,e.source_archive_id,e.source_root_slug,e.stream_id,g.state,g.kind,
           g.predecessor_reservation_id,g.predecessor_checkpoint_sha256,g.reserved_checkpoint_sha256,g.namespace_root_sha256,g.logical_membership_root_sha256,
           g.planned_object_count,g.reserved_at_ms,w.source_manifest_sha256_hex,w.source_pin_sha256_hex,w.layout_spec_ref,w.encoder_revision,w.retained_until_ms,
           k.signer_key_id,k.verifying_key_b64,k.signed_checkpoint_b64,k.frozen_plan_digest_hex,b.key_id_set_digest_hex,q.key_ids_json,b.grant_revision,
           a.sink_id,a.account_id,a.endpoint_generation,a.drive_id,a.root_folder_id,a.object_prefix
           FROM v2_shadow_generations g JOIN v2_shadow_enrollments e USING(enrollment_id)
           JOIN v2_shadow_policy_activations a USING(enrollment_id,activation_seq)
           JOIN v2_shadow_windows w USING(reservation_id) JOIN v2_shadow_generation_signing_keys k USING(reservation_id)
           JOIN v2_shadow_generation_escrow_bindings b USING(reservation_id) JOIN v2_shadow_keyring_audits q ON q.audit_id=b.audit_id
           WHERE g.enrollment_id=?1 AND g.reservation_id=?2 AND g.generation_seq=?3";

    async fn frozen_row(db: &D1Database, r: &ReservationRef) -> Result<FrozenRow> {
        require(r.valid(), "Invalid shadow reservation reference")?;
        db.prepare(FROZEN_ROW_SQL)
            .bind(&[
                value_string(&r.enrollment_id),
                value_string(&r.reservation_id),
                value_u64(r.generation_seq)?,
            ])?
            .first(None)
            .await?
            .ok_or_else(|| invalid("Exact shadow frozen reservation is unavailable"))
    }

    #[derive(Deserialize)]
    struct PlanRow {
        ordinal: String,
        role: ObjectRole,
        wire_version: u16,
        plaintext_bytes: u64,
        ciphertext_bytes: u64,
        plaintext_sha256_hex: String,
        frozen_manifest_sha256_hex: String,
        frame_manifest_digest_hex: String,
        plan_binding_digest_hex: String,
        first_member_ordinal: Option<u64>,
        member_count: Option<u64>,
    }

    impl PlanRow {
        fn entry(self) -> Result<ObjectPlanEntry> {
            let result = match self.role {
                ObjectRole::Data => ObjectPlanEntry::Data(DataObjectPlanEntry {
                    ordinal: self.ordinal,
                    plaintext_bytes: self.plaintext_bytes,
                    plaintext_sha256_hex: self.plaintext_sha256_hex,
                    wire_version: self.wire_version,
                    frame_manifest_digest_hex: self.frame_manifest_digest_hex,
                    member_range: MemberRange {
                        first_member_ordinal: self
                            .first_member_ordinal
                            .ok_or_else(|| invalid("Missing frozen first member ordinal"))?,
                        member_count: self
                            .member_count
                            .ok_or_else(|| invalid("Missing frozen member count"))?,
                        frozen_manifest_sha256_hex: self.frozen_manifest_sha256_hex,
                    },
                }),
                ObjectRole::Recovery => ObjectPlanEntry::Recovery(RecoveryObjectPlanEntry {
                    ordinal: self.ordinal,
                    plaintext_bytes: self.plaintext_bytes,
                    plaintext_sha256_hex: self.plaintext_sha256_hex,
                    wire_version: self.wire_version,
                    frame_manifest_digest_hex: self.frame_manifest_digest_hex,
                    frozen_manifest_sha256_hex: self.frozen_manifest_sha256_hex,
                }),
            };
            require(
                result.plan_binding_digest_hex().ok().as_ref()
                    == Some(&self.plan_binding_digest_hex)
                    && carrack_backup_pack::carrenc1_encoded_bytes(result.plaintext_bytes()).ok()
                        == Some(self.ciphertext_bytes),
                "Frozen shadow plan projection mismatch",
            )?;
            Ok(result)
        }
    }

    const PLAN_ROWS_SQL: &str = "SELECT ordinal,role,wire_version,plaintext_bytes,ciphertext_bytes,plaintext_sha256_hex,frozen_manifest_sha256_hex,
        frame_manifest_digest_hex,plan_binding_digest_hex,first_member_ordinal,member_count FROM v2_shadow_object_plan
        WHERE reservation_id=?1 ORDER BY CASE role WHEN 'data' THEN 0 ELSE 1 END,ordinal_index LIMIT 25";

    async fn full_plan(
        db: &D1Database,
        reservation: &str,
        row: &FrozenRow,
    ) -> Result<FullObjectPlan> {
        let rows = db
            .prepare(PLAN_ROWS_SQL)
            .bind(&[value_string(reservation)])?
            .all()
            .await?
            .results::<PlanRow>()?;
        let entries = rows
            .into_iter()
            .map(PlanRow::entry)
            .collect::<Result<Vec<_>>>()?;
        require(
            entries.len() as u64 == row.planned_object_count
                && full_plan_digest(&entries).ok().as_ref() == Some(&row.frozen_plan_digest_hex),
            "Exact complete frozen plan unavailable",
        )?;
        Ok(entries)
    }

    pub(crate) async fn original_data_plan(
        db: &D1Database,
        reservation: &ReservationRef,
    ) -> Result<DataObjectPlan> {
        let row = frozen_row(db, reservation).await?;
        require(
            row.state == "committed" && row.kind == "ordinary",
            "Expected committed original window",
        )?;
        DataObjectPlan::from_full_plan(&full_plan(db, &reservation.reservation_id, &row).await?)
            .map_err(|_| invalid("Invalid original frozen data plan"))
    }

    #[derive(Clone, Debug, Serialize)]
    pub(crate) struct LiveOrdinal {
        pub(crate) reservation: ReservationRef,
        pub(crate) archive_id: String,
        pub(crate) activation_seq: u64,
        pub(crate) attempt_set_revision: u64,
        pub(crate) entry: ObjectPlanEntry,
        pub(crate) plan_binding_digest_hex: String,
        pub(crate) ciphertext_bytes: u64,
    }

    /// P2-05 preflight of the exact live ordinary slot. Read-only; callers
    /// bind this revision and digest again in the attempt/grant CAS. No
    /// Wave 2 reconstruction or marker grant shares this D/R lane.
    pub(crate) async fn live_ordinal(
        db: &D1Database,
        r: &ReservationRef,
        ordinal: &str,
        revision: u64,
    ) -> Result<Option<LiveOrdinal>> {
        if !r.valid() || revision != 1 {
            return Ok(None);
        }
        let row = frozen_row(db, r).await?;
        if row.kind != "ordinary" || row.state != "reserved" {
            return Ok(None);
        }
        let p=db.prepare("SELECT p.ordinal,p.role,p.wire_version,p.plaintext_bytes,p.ciphertext_bytes,p.plaintext_sha256_hex,p.frozen_manifest_sha256_hex,
            p.frame_manifest_digest_hex,p.plan_binding_digest_hex,p.first_member_ordinal,p.member_count
            FROM v2_shadow_live_attempt_slots s JOIN v2_shadow_object_plan p USING(reservation_id,ordinal)
            JOIN v2_shadow_generations g USING(reservation_id)
            JOIN v2_shadow_generation_escrow_bindings b USING(reservation_id)
            JOIN v2_shadow_fresh_keyring k USING(enrollment_id) JOIN v2_shadow_fresh_sink f USING(enrollment_id,activation_seq)
            WHERE g.enrollment_id=?1 AND g.reservation_id=?2 AND g.generation_seq=?3 AND s.ordinal=?4 AND s.revision=?5 AND g.kind='ordinary'
              AND b.key_id_set_digest_hex=k.key_id_set_digest_hex AND f.grant_revision>=b.grant_revision
              AND s.plan_binding_digest_hex=p.plan_binding_digest_hex")
            .bind(&[value_string(&r.enrollment_id),value_string(&r.reservation_id),value_u64(r.generation_seq)?,value_string(ordinal),value_u64(revision)?])?.first::<PlanRow>(None).await?;
        p.map(|p| {
            let ciphertext_bytes = p.ciphertext_bytes;
            let plan_binding_digest_hex = p.plan_binding_digest_hex.clone();
            Ok(LiveOrdinal {
                reservation: r.clone(),
                archive_id: row.archive_id,
                activation_seq: row.activation_seq,
                attempt_set_revision: revision,
                entry: p.entry()?,
                plan_binding_digest_hex,
                ciphertext_bytes,
            })
        })
        .transpose()
    }

    #[derive(Serialize)]
    #[serde(tag = "kind", rename_all = "snake_case")]
    pub(crate) enum RepairOrdinalSource {
        Successor {
            source_pin_id: String,
            incident_id: String,
        },
        Reconstruction {
            source_pin_id: String,
            incident_id: String,
        },
        SinkOnly {
            retained_ciphertext: RetainedCiphertext,
        },
    }

    #[derive(Serialize)]
    pub(crate) struct LiveRepairOrdinal {
        pub(crate) ordinal: LiveOrdinal,
        pub(crate) capability_revision: u64,
        pub(crate) source: RepairOrdinalSource,
    }

    #[derive(Deserialize)]
    struct RepairOrdinalRow {
        #[serde(flatten)]
        plan: PlanRow,
        archive_id: String,
        activation_seq: u64,
        kind: String,
        incident_id: String,
        source_pin_id: Option<String>,
    }

    const LIVE_REPAIR_ORDINAL_SQL: &str = "SELECT p.*,g.archive_id,g.activation_seq,slot.kind,
        COALESCE(slot.incident_id,auth.incident_id) AS incident_id,COALESCE(slot.source_pin_id,auth.source_pin_id) AS source_pin_id
      FROM v2_shadow_live_attempt_slots s JOIN v2_shadow_attempt_sets slot USING(reservation_id,ordinal,revision)
      JOIN v2_shadow_object_plan p USING(reservation_id,ordinal) JOIN v2_shadow_generations g USING(reservation_id)
      JOIN v2_shadow_capabilities cap USING(enrollment_id,activation_seq)
      JOIN v2_shadow_generation_escrow_bindings b USING(reservation_id)
      JOIN v2_shadow_fresh_keyring k USING(enrollment_id) JOIN v2_shadow_fresh_sink f USING(enrollment_id,activation_seq)
      LEFT JOIN v2_shadow_repair_authorities auth USING(reservation_id)
      WHERE g.enrollment_id=?1 AND g.reservation_id=?2 AND g.generation_seq=?3 AND s.ordinal=?4 AND s.revision=?5
        AND cap.wave=2 AND cap.repair_enabled=1 AND cap.revision=?6
        AND b.key_id_set_digest_hex=k.key_id_set_digest_hex AND f.grant_revision>=b.grant_revision
        AND p.plan_binding_digest_hex=s.plan_binding_digest_hex
        AND NOT EXISTS(SELECT 1 FROM v2_shadow_open_holds h WHERE h.kind IN ('health','source','integrity')
          AND (h.enrollment_id=g.enrollment_id OR h.enrollment_id IS NULL))
        AND (g.kind!='successor_repair' OR EXISTS(SELECT 1 FROM v2_shadow_repair_source_pins pin
          JOIN v2_shadow_successor_capacity capacity ON capacity.reservation_id=g.reservation_id
          WHERE pin.pin_id=auth.source_pin_id AND pin.retained_until_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)))
        AND ((slot.kind='initial' AND g.kind='successor_repair'
          AND NOT EXISTS(SELECT 1 FROM v2_shadow_open_precommit_losses l WHERE l.reservation_id=s.reservation_id AND l.ordinal=s.ordinal))
         OR (slot.kind!='initial' AND EXISTS(SELECT 1 FROM v2_shadow_open_precommit_losses l
           WHERE l.reservation_id=s.reservation_id AND l.ordinal=s.ordinal AND l.incident_id=slot.incident_id)))
        AND (slot.kind!='reconstruction' OR EXISTS(SELECT 1 FROM v2_shadow_replacement_capacity paid
          JOIN v2_shadow_repair_source_pins pin ON pin.pin_id=slot.source_pin_id
          WHERE paid.reservation_id=s.reservation_id AND paid.ordinal=s.ordinal AND paid.revision=s.revision
            AND pin.retained_until_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)))";

    const RETAINED_CIPHERTEXT_SQL: &str = "SELECT e.attempt_id,e.bucket,e.physical_key,e.incarnation_id,e.r2_etag,e.encoded_bytes,e.sha256_hex
      FROM v2_shadow_live_attempt_slots s JOIN v2_shadow_attempt_sets a USING(reservation_id,ordinal,revision)
      JOIN v2_shadow_r2_evidence e ON e.attempt_id=a.retained_cipher_attempt_id
      JOIN v2_shadow_occupancy o ON o.attempt_id=e.attempt_id
      JOIN v2_shadow_copy_references r ON r.attempt_id=e.attempt_id AND r.holder_reservation_id=a.reservation_id
      WHERE s.reservation_id=?1 AND s.ordinal=?2 AND s.revision=?3 AND a.kind='sink_only'
        AND o.released_at_ms IS NULL AND r.kind='retained_ciphertext' AND r.released_at_ms IS NULL LIMIT 1";

    /// Data-plane grant preflight. The caller binds the returned slot and
    /// capability again in the mutation. Sink-only work carries the exact
    /// prior ciphertext and has no staging/sealing lane or new R2 charge.
    #[allow(
        dead_code,
        reason = "P2-05/P2-06/P2-08/P2-09/P2-11 M2 consume Wave 2 supersession hooks"
    )]
    pub(crate) async fn live_repair_ordinal(
        env: &Env,
        db: &D1Database,
        slot: &AttemptSlotRef,
    ) -> Result<Option<LiveRepairOrdinal>> {
        require(slot.valid(), "Invalid repair ordinal/revision")?;
        let r = &slot.reservation;
        let Some(cap) = repair_capability(env, db, &r.enrollment_id).await? else {
            return Ok(None);
        };
        let Some(row) = db
            .prepare(LIVE_REPAIR_ORDINAL_SQL)
            .bind(&[
                value_string(&r.enrollment_id),
                value_string(&r.reservation_id),
                value_u64(r.generation_seq)?,
                value_string(&slot.ordinal),
                value_u64(slot.revision)?,
                value_u64(cap.revision)?,
            ])?
            .first::<RepairOrdinalRow>(None)
            .await?
        else {
            return Ok(None);
        };
        let source = if row.kind == "sink_only" {
            let Some(retained_ciphertext) = db
                .prepare(RETAINED_CIPHERTEXT_SQL)
                .bind(&[
                    value_string(&r.reservation_id),
                    value_string(&slot.ordinal),
                    value_u64(slot.revision)?,
                ])?
                .first::<RetainedCiphertext>(None)
                .await?
            else {
                return Ok(None);
            };
            RepairOrdinalSource::SinkOnly {
                retained_ciphertext,
            }
        } else {
            let source_pin_id = row
                .source_pin_id
                .ok_or_else(|| invalid("Missing exact repair source pin"))?;
            if row.kind == "initial" {
                RepairOrdinalSource::Successor {
                    source_pin_id,
                    incident_id: row.incident_id,
                }
            } else {
                RepairOrdinalSource::Reconstruction {
                    source_pin_id,
                    incident_id: row.incident_id,
                }
            }
        };
        let ciphertext_bytes = row.plan.ciphertext_bytes;
        let plan_binding_digest_hex = row.plan.plan_binding_digest_hex.clone();
        Ok(Some(LiveRepairOrdinal {
            ordinal: LiveOrdinal {
                reservation: r.clone(),
                archive_id: row.archive_id,
                activation_seq: row.activation_seq,
                attempt_set_revision: slot.revision,
                entry: row.plan.entry()?,
                plan_binding_digest_hex,
                ciphertext_bytes,
            },
            capability_revision: cap.revision,
            source,
        }))
    }

    /// P2-05 preserves the exact canonical signed Crypto receipt digest in
    /// `v2_shadow_r2_evidence.receipt_sha256_hex`. P2-05 verifies it at seal
    /// acceptance; the commit path checks the receipt carrier again to
    /// recover the exact key ID (not an operator-selected key ID).
    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct CommitWinner {
        pub(crate) ordinal: String,
        pub(crate) attempt_set_revision: u64,
        pub(crate) sink_attempt_id: String,
        pub(crate) sink_receipt_sha256_hex: String,
        pub(crate) crypto_seal_receipt: SignedCryptoSealReceipt,
    }

    #[derive(Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct CommitRequest {
        pub(crate) reservation: ReservationRef,
        pub(crate) expected_activation_seq: u64,
        pub(crate) expected_integrity_revision: u64,
        pub(crate) expected_keyring_audit_id: String,
        pub(crate) expected_grant_revision: u64,
        pub(crate) expected_frozen_plan_digest_hex: String,
        pub(crate) replica_manifest_b64: String,
        pub(crate) commit_attestation_b64: String,
        pub(crate) commit_attestation_sig_b64: String,
        pub(crate) winners: Vec<CommitWinner>,
        pub(crate) audit_reason: String,
    }

    #[derive(Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct SupersessionCommit {
        pub(crate) expected_head: HeadRef,
        pub(crate) target: SupersessionTarget,
        pub(crate) signed_link: SignedHistoricalRepairLink,
    }

    #[derive(Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct CommitRepairRequest {
        pub(crate) commit: CommitRequest,
        pub(crate) expected_capability_revision: u64,
        /// In-place precommit replacement has no historical link.
        pub(crate) supersession: Option<SupersessionCommit>,
    }

    #[derive(Deserialize)]
    struct SuccessorLineage {
        #[serde(flatten)]
        target: SupersessionTarget,
        affected_checkpoint_sha256_hex: String,
    }

    const SUCCESSOR_LINEAGE_SQL: &str = "SELECT a.incident_id,a.affected_reservation_id AS superseded_reservation_id,
        affected.generation_seq AS superseded_generation_seq,a.affected_proof_id,a.original_window_reservation_id,
        proof.checkpoint_sha256_hex AS affected_checkpoint_sha256_hex
      FROM v2_shadow_repair_authorities a JOIN v2_shadow_generations g USING(reservation_id)
      JOIN v2_shadow_loss_incidents i ON i.incident_id=a.incident_id AND i.enrollment_id=g.enrollment_id
      JOIN v2_shadow_generations affected ON affected.reservation_id=a.affected_reservation_id
      JOIN v2_shadow_proofs proof ON proof.proof_id=a.affected_proof_id AND proof.reservation_id=affected.reservation_id
      WHERE g.enrollment_id=?1 AND g.reservation_id=?2 AND g.generation_seq=?3 AND g.kind='successor_repair'
        AND g.repair_incident_id=i.incident_id AND i.affected_reservation_id=affected.reservation_id AND i.affected_proof_id=proof.proof_id
        AND g.state IN ('reserved','committed') AND affected.state='committed' AND affected.generation_seq<g.generation_seq";

    async fn successor_lineage(db: &D1Database, r: &ReservationRef) -> Result<SuccessorLineage> {
        db.prepare(SUCCESSOR_LINEAGE_SQL)
            .bind(&[
                value_string(&r.enrollment_id),
                value_string(&r.reservation_id),
                value_u64(r.generation_seq)?,
            ])?
            .first(None)
            .await?
            .ok_or_else(|| invalid("Exact successor lineage unavailable"))
    }

    impl SuccessorLineage {
        fn link(&self, r: &ReservationRef, row: &FrozenRow) -> Result<HistoricalRepairLink> {
            Ok(HistoricalRepairLink {
                schema: "carrack-v2-shadow-historical-repair-link/v1".into(),
                archive_id: row.archive_id.clone(),
                scope_sha256_hex: row
                    .recovery_scope(r)
                    .digest()
                    .map_err(|_| invalid("Invalid supersession recovery scope"))?,
                affected_reservation_id: self.target.superseded_reservation_id.clone(),
                affected_proof_id: self.target.affected_proof_id.clone(),
                affected_checkpoint_sha256_hex: self.affected_checkpoint_sha256_hex.clone(),
                incident_id: self.target.incident_id.clone(),
                successor_reservation_id: r.reservation_id.clone(),
                successor_checkpoint_sha256_hex: row.reserved_checkpoint_sha256.clone(),
            })
        }
    }

    fn verify_repair_link(
        expected: &HistoricalRepairLink,
        signed: &SignedHistoricalRepairLink,
        verifying_key: &str,
    ) -> Result<()> {
        require(
            signed.link == *expected
                && verify_checkpoint_signature(
                    &canonical(expected)?,
                    &signed.signature_b64,
                    verifying_key,
                )
                .is_ok(),
            "Supersession signature or exact affected proof, incident or successor differs",
        )
    }

    /// Exact unsigned statement for the independently pinned archive signer.
    #[allow(
        dead_code,
        reason = "P2-05/P2-06/P2-08/P2-09/P2-11 M2 consume Wave 2 supersession hooks"
    )]
    pub(crate) async fn supersession_link_intent(
        env: &Env,
        db: &D1Database,
        r: &ReservationRef,
    ) -> Result<HistoricalRepairLink> {
        let cap = repair_capability(env, db, &r.enrollment_id)
            .await?
            .ok_or_else(|| invalid("Shadow repair is disabled"))?;
        let row = frozen_row(db, r).await?;
        require(
            row.state == "reserved"
                && row.activation_seq == cap.activation_seq
                && row.retained_until_ms > common::now(db).await?,
            "Expected live reserved successor",
        )?;
        successor_lineage(db, r).await?.link(r, &row)
    }

    #[derive(Deserialize)]
    struct WinnerRow {
        ordinal: String,
        attempt_id: String,
        revision: u64,
        source_cipher_attempt_id: String,
        sink_id: String,
        account_id: String,
        endpoint_generation: String,
        grant_revision: u64,
        provider_file_id: String,
        head_revision_id: String,
        parent_id: String,
        object_name: String,
        encoded_bytes: u64,
        cipher_sha256_hex: String,
        verification_mode: String,
        receipt_sha256_hex: String,
        verified_at_ms: u64,
        seal_bucket: String,
        seal_key: String,
        seal_etag: String,
        seal_receipt_sha256_hex: String,
        seal_grant_binding: String,
        seal_grant_issued_at_ms: u64,
        seal_grant_expires_at_ms: u64,
    }

    // Sink-only revisions bind the immutable prior seal rather than copying
    // its winner into the new revision. The final sink winner is always current.
    const WINNERS_SQL:&str="SELECT s.*,r.bucket AS seal_bucket,r.physical_key AS seal_key,r.r2_etag AS seal_etag,r.receipt_sha256_hex AS seal_receipt_sha256_hex,
        grant.binding_sha256_hex AS seal_grant_binding,grant.issued_at_ms AS seal_grant_issued_at_ms,grant.expires_at_ms AS seal_grant_expires_at_ms
      FROM v2_shadow_current_sink_winners s JOIN v2_shadow_r2_evidence r ON r.attempt_id=s.source_cipher_attempt_id
      JOIN v2_shadow_attempts seal ON seal.attempt_id=r.attempt_id
      JOIN v2_shadow_attempt_winners w ON w.attempt_id=seal.attempt_id
      JOIN v2_shadow_attempt_sets slot ON slot.reservation_id=s.reservation_id AND slot.ordinal=s.ordinal AND slot.revision=s.revision
      JOIN v2_shadow_attempt_grants grant ON grant.attempt_id=seal.attempt_id AND grant.grant_revision=(
        SELECT max(g.grant_revision) FROM v2_shadow_attempt_grants g WHERE g.attempt_id=seal.attempt_id)
      JOIN v2_shadow_object_plan p ON p.reservation_id=s.reservation_id AND p.ordinal=s.ordinal
      WHERE s.reservation_id=?1 AND seal.reservation_id=s.reservation_id AND seal.ordinal=s.ordinal
        AND seal.state='verified' AND seal.kind='seal' AND w.kind='seal' AND w.revision=seal.attempt_set_revision
        AND ((slot.kind='sink_only' AND slot.retained_cipher_attempt_id=seal.attempt_id AND seal.attempt_set_revision<s.revision)
             OR (slot.kind!='sink_only' AND seal.attempt_set_revision=s.revision))
        AND seal.plan_binding_digest_hex=p.plan_binding_digest_hex AND r.encoded_bytes=s.encoded_bytes AND r.sha256_hex=s.cipher_sha256_hex
        AND grant.grant_kind='seal' AND grant.reservation_id=s.reservation_id AND grant.attempt_set_revision=seal.attempt_set_revision
      ORDER BY CASE p.role WHEN 'data' THEN 0 ELSE 1 END,p.ordinal_index LIMIT 25";

    fn exact_winner(
        w: &WinnerRow,
        claimed: &CommitWinner,
        entry: &ReplicaManifestEntry,
        plan: &ObjectPlanEntry,
        row: &FrozenRow,
        escrow: &EscrowBinding,
    ) -> Result<bool> {
        let seal = &claimed.crypto_seal_receipt;
        let mode = match entry.verification_mode {
            ReplicaVerificationMode::FullReadback => "full_readback",
            ReplicaVerificationMode::LookupEnvelope => "checksum_plus_envelope",
        };
        Ok(w.ordinal == claimed.ordinal
            && w.ordinal == entry.ordinal
            && w.ordinal == plan.ordinal()
            && w.attempt_id == claimed.sink_attempt_id
            && w.revision == claimed.attempt_set_revision
            && w.receipt_sha256_hex == claimed.sink_receipt_sha256_hex
            && w.sink_id == row.sink_id
            && w.account_id == row.account_id
            && w.endpoint_generation == row.endpoint_generation
            && w.grant_revision >= row.grant_revision
            && w.grant_revision <= escrow.grant_revision
            && w.parent_id == row.root_folder_id
            && w.object_name.starts_with(&row.object_prefix)
            && w.provider_file_id == entry.provider_file_id
            && w.head_revision_id == entry.head_revision_id
            && w.object_name == entry.remote_object_name
            && w.encoded_bytes == entry.encoded_bytes
            && w.cipher_sha256_hex == entry.cipher_sha256_hex
            && w.verification_mode == mode
            && w.verified_at_ms == entry.verified_at_ms
            && seal.attempt_id == w.source_cipher_attempt_id
            && seal.archive_id == row.archive_id
            && seal.key_id == entry.key_id
            && escrow.key_ids()?.contains(&seal.key_id)
            && verify_crypto_seal_receipt(seal, &escrow.issuer_pubkey_hex).is_ok()
            && seal.attempt_grant_digest_hex.as_deref() == Some(w.seal_grant_binding.as_str())
            && seal.ciphertext_bucket == w.seal_bucket
            && seal.ciphertext_key == w.seal_key
            && seal.ciphertext_etag == w.seal_etag
            && seal.cipher_sha256_hex == w.cipher_sha256_hex
            && seal.encoded_bytes == w.encoded_bytes
            && seal.plaintext_sha256_hex == plan.plaintext_sha256_hex()
            && seal.plaintext_bytes == plan.plaintext_bytes()
            && seal.frame_manifest_digest_hex == plan.frame_manifest_digest_hex()
            && plan.plan_binding_digest_hex().ok().as_ref() == Some(&seal.plan_binding_digest_hex)
            && seal.sealed_at_ms >= w.seal_grant_issued_at_ms
            && seal.sealed_at_ms <= w.seal_grant_expires_at_ms
            && seal.sealed_at_ms <= w.verified_at_ms
            && canonical_digest(seal)? == w.seal_receipt_sha256_hex)
    }

    /// Independent recovery/export projection. Contains signed documents and
    /// public signer identity, but no key bytes, bearer, grant or credentials.
    /// The authority digest is stable after commit; marker/anchor verification
    /// are separate, mutable-in-time observations not counted by this digest.
    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct CommittedAuthority {
        pub(crate) schema: String,
        pub(crate) reservation: ReservationRef,
        pub(crate) archive_id: String,
        pub(crate) dataset_id: String,
        pub(crate) physical_root_slug: String,
        pub(crate) activation_seq: u64,
        pub(crate) policy_content_digest_hex: String,
        pub(crate) approved_destinations_digest_hex: String,
        pub(crate) source_dataset_id: String,
        pub(crate) source_archive_id: String,
        pub(crate) source_root_slug: String,
        pub(crate) stream_id: String,
        pub(crate) predecessor: HeadRef,
        pub(crate) reserved_checkpoint_sha256: String,
        pub(crate) source_manifest_sha256_hex: String,
        pub(crate) source_pin_sha256_hex: String,
        pub(crate) layout_spec_ref: String,
        pub(crate) encoder_revision: String,
        pub(crate) frozen_plan_digest_hex: String,
        pub(crate) signed_checkpoint_b64: String,
        pub(crate) verifying_key_b64: String,
        pub(crate) signer_key_id: String,
        pub(crate) key_id_set_digest_hex: String,
        pub(crate) sink: RestoreSinkPin,
        pub(crate) proof_id: String,
        pub(crate) namespace_root_sha256: String,
        pub(crate) replica_root_sha256_hex: String,
        pub(crate) replica_manifest_b64: String,
        pub(crate) commit_attestation_b64: String,
        pub(crate) commit_attestation_sha256_hex: String,
        pub(crate) signature_b64: String,
        pub(crate) committed_at_ms: u64,
    }

    impl CommittedAuthority {
        fn new(
            r: &ReservationRef,
            row: &FrozenRow,
            proof_id: &str,
            manifest_b64: &str,
            attestation_b64: &str,
            sig: &str,
            att: &CommitAttestation,
        ) -> Result<Self> {
            Ok(Self {
                schema: "carrack-v2-shadow-committed-authority/v1".into(),
                reservation: r.clone(),
                archive_id: row.archive_id.clone(),
                dataset_id: row.dataset_id.clone(),
                physical_root_slug: row.physical_root_slug.clone(),
                activation_seq: row.activation_seq,
                policy_content_digest_hex: row.policy_content_digest_hex.clone(),
                approved_destinations_digest_hex: row.approved_destinations_digest_hex.clone(),
                source_dataset_id: row.source_dataset_id.clone(),
                source_archive_id: row.source_archive_id.clone(),
                source_root_slug: row.source_root_slug.clone(),
                stream_id: row.stream_id.clone(),
                predecessor: row.predecessor(r),
                reserved_checkpoint_sha256: row.reserved_checkpoint_sha256.clone(),
                source_manifest_sha256_hex: row.source_manifest_sha256_hex.clone(),
                source_pin_sha256_hex: row.source_pin_sha256_hex.clone(),
                layout_spec_ref: row.layout_spec_ref.clone(),
                encoder_revision: row.encoder_revision.clone(),
                frozen_plan_digest_hex: row.frozen_plan_digest_hex.clone(),
                signed_checkpoint_b64: row.signed_checkpoint_b64.clone(),
                verifying_key_b64: row.verifying_key_b64.clone(),
                signer_key_id: row.signer_key_id.clone(),
                key_id_set_digest_hex: row.key_id_set_digest_hex.clone(),
                sink: row.sink(),
                proof_id: proof_id.to_owned(),
                namespace_root_sha256: row.namespace_root_sha256.clone(),
                replica_root_sha256_hex: att.replica_root_sha256.clone(),
                replica_manifest_b64: manifest_b64.to_owned(),
                commit_attestation_b64: attestation_b64.to_owned(),
                commit_attestation_sha256_hex: canonical_digest(att)?,
                signature_b64: sig.to_owned(),
                committed_at_ms: att.committed_at_ms,
            })
        }
    }

    fn verify_documents(
        r: &ReservationRef,
        row: &FrozenRow,
        plan: &FullObjectPlan,
        manifest_b64: &str,
        attestation_b64: &str,
        signature_b64: &str,
    ) -> Result<(ReplicaManifest, CommitAttestation)> {
        let manifest: ReplicaManifest =
            parse_canonical_json(&canonical_b64(manifest_b64, 196_608)?)
                .map_err(|_| invalid("Invalid canonical shadow replica manifest"))?;
        manifest
            .verify_full_plan(plan)
            .map_err(|_| invalid("Shadow replica manifest differs from exact frozen plan"))?;
        let att: CommitAttestation = parse_canonical_json(&canonical_b64(attestation_b64, 49_152)?)
            .map_err(|_| invalid("Invalid canonical shadow attestation"))?;
        att.verify(signature_b64, &row.verifying_key_b64)
            .map_err(|_| invalid("Invalid shadow commit signature"))?;
        let signed: SignedPreparedCheckpoint =
            parse_canonical_json(&canonical_b64(&row.signed_checkpoint_b64, 49_152)?)
                .map_err(|_| invalid("Invalid stored shadow checkpoint"))?;
        signed
            .verify(&row.verifying_key_b64)
            .map_err(|_| invalid("Invalid stored checkpoint signature"))?;
        let cp = &signed.checkpoint;
        let roots = manifest
            .replica_root_sha256()
            .map_err(|_| invalid("Invalid shadow replica root"))?;
        let counted = counted_replica_set_digest(&[(
            row.sink_id.clone(),
            row.account_id.clone(),
            row.endpoint_generation.clone(),
            roots.clone(),
        )])
        .map_err(|_| invalid("Invalid shadow counted principal"))?;
        let key_ids: Vec<String> = serde_json::from_str(&row.key_ids_json)?;
        require(
            cp.archive_id == row.archive_id
                && cp.dataset_id == row.dataset_id
                && cp.generation_seq == r.generation_seq
                && cp.predecessor_checkpoint_sha256 == row.predecessor_checkpoint_sha256
                && cp.namespace_root == row.namespace_root_sha256
                && cp.logical_membership_root == row.logical_membership_root_sha256
                && cp.logical_membership_root == row.source_manifest_sha256_hex
                && cp.encoder_revision == row.encoder_revision
                && cp.physical_plan_root
                    == DataObjectPlan::from_full_plan(plan)
                        .and_then(|p| p.physical_plan_root())
                        .map_err(|_| invalid("Invalid shadow data root"))?
                && cp.key_ids == key_ids
                && cp.key_id_set_digest == row.key_id_set_digest_hex
                && signed.reserved_checkpoint_sha256().ok().as_ref()
                    == Some(&row.reserved_checkpoint_sha256)
                && checkpoint_signer_key_id(&row.verifying_key_b64)
                    .ok()
                    .as_ref()
                    == Some(&row.signer_key_id)
                && att.archive_id == row.archive_id
                && att.generation_seq == r.generation_seq
                && att.predecessor_checkpoint_sha256 == row.predecessor_checkpoint_sha256
                && att.reserved_checkpoint_sha256 == row.reserved_checkpoint_sha256
                && att.replica_root_sha256 == roots
                && att.counted_replica_set_digest == counted
                && att.committed_at_ms >= row.reserved_at_ms
                && manifest.entries.iter().all(|e| {
                    e.verified_at_ms <= att.committed_at_ms
                        && key_ids.contains(&e.key_id)
                        && e.remote_object_name.starts_with(&row.object_prefix)
                }),
            "Shadow signed graph differs from immutable reservation or sink scope",
        )?;
        Ok((manifest, att))
    }

    // D1 terminal transition is the shared live-authority CAS. The triggers
    // advance the exact predecessor head, commit claims, and publish durable
    // marker and scrub intents/schedule in this same transaction. The final
    // row-count assertion rolls back proof/attestation if any check changed.
    pub(crate) const COMMIT_CAS_SQL:&str="UPDATE v2_shadow_generations AS g SET state='committed',terminal_at_ms=?4,terminal_reason='committed',terminal_audit_reason=?5
      WHERE g.enrollment_id=?1 AND g.reservation_id=?2 AND g.generation_seq=?3 AND g.state='reserved'
       AND g.activation_seq=?6 AND EXISTS(SELECT 1 FROM v2_shadow_live_reservations l WHERE l.reservation_id=g.reservation_id)
       AND EXISTS(SELECT 1 FROM v2_shadow_integrity_holds i WHERE i.enrollment_id=g.enrollment_id AND i.revision=?7)
       AND EXISTS(SELECT 1 FROM v2_shadow_fresh_keyring k WHERE k.enrollment_id=g.enrollment_id AND k.audit_id=?8)
       AND EXISTS(SELECT 1 FROM v2_shadow_fresh_sink f JOIN v2_shadow_policy_activations a USING(enrollment_id,activation_seq)
         JOIN v2_archive_sink_inventory inventory ON inventory.sink_id=a.sink_id
         WHERE f.enrollment_id=g.enrollment_id AND f.activation_seq=g.activation_seq AND f.grant_revision>=?9
           AND inventory.uses_managed_third_party_issuer=0 AND inventory.max_encoded_pack_bytes>=a.max_encoded_object_bytes)
       AND EXISTS(SELECT 1 FROM v2_shadow_generation_signing_keys k WHERE k.reservation_id=g.reservation_id AND k.frozen_plan_digest_hex=?10)
       AND EXISTS(SELECT 1 FROM v2_shadow_windows w WHERE w.reservation_id=g.reservation_id AND w.retained_until_ms>?4)
       AND NOT EXISTS(SELECT 1 FROM v2_shadow_open_holds h WHERE h.kind IN ('source','health','integrity') AND (h.enrollment_id=g.enrollment_id OR h.enrollment_id IS NULL))
       AND NOT EXISTS(SELECT 1 FROM v2_shadow_task_specs s JOIN tasks t USING(task_id) WHERE s.reservation_id=g.reservation_id AND t.state NOT IN ('committed','failed','cancelled'))
       AND NOT EXISTS(SELECT 1 FROM v2_shadow_task_specs s JOIN task_attempts a USING(task_id) WHERE s.reservation_id=g.reservation_id AND a.finished_at_ms IS NULL)
       AND NOT EXISTS(SELECT 1 FROM v2_shadow_attempt_grants a WHERE a.reservation_id=g.reservation_id
           AND NOT EXISTS(SELECT 1 FROM v2_shadow_grant_reconciliations b WHERE b.grant_id=a.grant_id))
       AND ((?11 IS NULL AND g.kind='ordinary'
         AND EXISTS(SELECT 1 FROM v2_shadow_capabilities c WHERE c.enrollment_id=g.enrollment_id AND c.activation_seq=g.activation_seq AND c.wave=1)
         AND NOT EXISTS(SELECT 1 FROM v2_shadow_current_attempt_slots s WHERE s.reservation_id=g.reservation_id AND s.revision!=1))
       OR (?11 IS NOT NULL
         AND EXISTS(SELECT 1 FROM v2_shadow_capabilities c WHERE c.enrollment_id=g.enrollment_id AND c.activation_seq=g.activation_seq
            AND c.wave=2 AND c.repair_enabled=1 AND c.revision=?11)
         AND NOT EXISTS(SELECT 1 FROM v2_shadow_open_precommit_losses i WHERE i.reservation_id=g.reservation_id)
         AND EXISTS(SELECT 1 FROM v2_shadow_heads h WHERE h.archive_id=g.archive_id AND h.generation_seq=g.generation_seq-1
            AND h.reservation_id IS g.predecessor_reservation_id AND h.checkpoint_sha256=g.predecessor_checkpoint_sha256)
         AND g.planned_object_count=json_array_length(?13)
         AND g.planned_object_count=(SELECT count(DISTINCT json_extract(value,'$[0]')) FROM json_each(?13))
         AND NOT EXISTS(SELECT 1 FROM json_each(?13) j WHERE NOT EXISTS(
            SELECT 1 FROM v2_shadow_current_sink_winners w WHERE w.reservation_id=g.reservation_id
              AND w.ordinal=json_extract(j.value,'$[0]') AND w.revision=json_extract(j.value,'$[1]')
              AND w.attempt_id=json_extract(j.value,'$[2]') AND w.receipt_sha256_hex=json_extract(j.value,'$[3]')))
         AND ((?12 IS NULL AND g.kind='ordinary' AND EXISTS(SELECT 1 FROM v2_shadow_current_attempt_slots s
             WHERE s.reservation_id=g.reservation_id AND s.revision>1))
          OR (?12 IS NOT NULL AND g.kind='successor_repair' AND EXISTS(
             SELECT 1 FROM v2_shadow_supersession_links l JOIN v2_shadow_repair_authorities a ON a.reservation_id=l.successor_reservation_id
             JOIN v2_shadow_repair_source_pins p ON p.pin_id=a.source_pin_id
             JOIN v2_shadow_successor_capacity slot ON slot.reservation_id=l.successor_reservation_id
             WHERE l.successor_reservation_id=g.reservation_id AND l.incident_id=g.repair_incident_id AND l.signed_link_sha256_hex=?12
              AND p.retained_until_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))))))";

    const SIGNED_LINK_SQL: &str = "INSERT INTO v2_shadow_supersession_links(successor_reservation_id,incident_id,affected_reservation_id,
        affected_proof_id,successor_proof_id,signed_link_sha256_hex,signed_link_b64,created_at_ms) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)";

    pub(crate) async fn commit(db: &D1Database, key: &str, input: &CommitRequest) -> Result<Value> {
        let r = &input.reservation;
        let op = Operation::new(&format!("commit:{}", r.reservation_id), key, input)?;
        if let Some(replay) = op.replay(db).await? {
            return Ok(replay);
        }
        commit_exact(db, &op, input, None).await
    }

    #[allow(
        dead_code,
        reason = "P2-05/P2-06/P2-08/P2-09/P2-11 M2 consume Wave 2 supersession hooks"
    )]
    pub(crate) async fn commit_repair(
        env: &Env,
        db: &D1Database,
        key: &str,
        input: &CommitRepairRequest,
    ) -> Result<Value> {
        let r = &input.commit.reservation;
        let op = Operation::new(&format!("commit:repair:{}", r.reservation_id), key, input)?;
        if let Some(replay) = op.replay(db).await? {
            return Ok(replay);
        }
        let cap = repair_capability(env, db, &r.enrollment_id)
            .await?
            .ok_or_else(|| invalid("Shadow repair is disabled"))?;
        require(
            cap.activation_seq == input.commit.expected_activation_seq
                && cap.revision == input.expected_capability_revision,
            "Stale repair commit capability",
        )?;
        commit_exact(db, &op, &input.commit, Some(input)).await
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one commit batch binds the signed graph, current winners, optional historical link and exact terminal CAS"
    )]
    async fn commit_exact(
        db: &D1Database,
        op: &Operation,
        input: &CommitRequest,
        repair: Option<&CommitRepairRequest>,
    ) -> Result<Value> {
        let r = &input.reservation;
        let supersession = repair.and_then(|request| request.supersession.as_ref());
        common::valid_reason(&input.audit_reason)?;
        let row = frozen_row(db, r).await?;
        let now = common::now(db).await?;
        require(
            row.state == "reserved"
                && row.kind
                    == if supersession.is_some() {
                        "successor_repair"
                    } else {
                        "ordinary"
                    }
                && row.activation_seq == input.expected_activation_seq
                && row.frozen_plan_digest_hex == input.expected_frozen_plan_digest_hex
                && row.retained_until_ms > now,
            "Expected exact live frozen reservation and commit lane",
        )?;
        let escrow = fresh_escrow(db, &r.enrollment_id, row.activation_seq).await?;
        require(
            escrow.audit_id == input.expected_keyring_audit_id
                && escrow.grant_revision >= input.expected_grant_revision
                && escrow.key_id_set_digest_hex == row.key_id_set_digest_hex
                && escrow.grant_revision >= row.grant_revision,
            "Shadow escrow or credential revision changed",
        )?;
        let plan = full_plan(db, &r.reservation_id, &row).await?;
        let (manifest, att) = verify_documents(
            r,
            &row,
            &plan,
            &input.replica_manifest_b64,
            &input.commit_attestation_b64,
            &input.commit_attestation_sig_b64,
        )?;
        require(
            att.committed_at_ms <= now && now - att.committed_at_ms <= 60_000,
            "Commit attestation must be current",
        )?;
        let rows = db
            .prepare(WINNERS_SQL)
            .bind(&[value_string(&r.reservation_id)])?
            .all()
            .await?
            .results::<WinnerRow>()?;
        require(
            rows.len() == manifest.entries.len()
                && rows.len() == input.winners.len()
                && rows.len() == plan.len()
                && match repair {
                    None => rows.iter().all(|winner| winner.revision == 1),
                    Some(_) if supersession.is_none() => {
                        rows.iter().any(|winner| winner.revision > 1)
                    }
                    Some(_) => true,
                },
            "Incomplete exact current D/R winner set",
        )?;
        for (((winner, claimed), entry), planned) in rows
            .iter()
            .zip(&input.winners)
            .zip(&manifest.entries)
            .zip(&plan)
        {
            require(
                exact_winner(winner, claimed, entry, planned, &row, &escrow)?,
                "Shadow current winner, grant or verified seal receipt differs",
            )?;
        }
        let proof_id = format!("shadow-proof-{}", sha256_hex(&r.reservation_id));
        let authority = CommittedAuthority::new(
            r,
            &row,
            &proof_id,
            &input.replica_manifest_b64,
            &input.commit_attestation_b64,
            &input.commit_attestation_sig_b64,
            &att,
        )?;
        let authority_digest = canonical_digest(&authority)?;
        let t = att.committed_at_ms;
        let proof=db.prepare("INSERT INTO v2_shadow_proofs(proof_id,reservation_id,checkpoint_sha256_hex,namespace_root_sha256_hex,replica_root_sha256_hex,
           authority_digest_hex,sink_id,account_id,endpoint_generation,codec,verified_at_ms)
           VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,'carrenc1',?10)")
            .bind(&[value_string(&proof_id),value_string(&r.reservation_id),value_string(&row.reserved_checkpoint_sha256),value_string(&row.namespace_root_sha256),
                value_string(&att.replica_root_sha256),value_string(&authority_digest),value_string(&row.sink_id),value_string(&row.account_id),
                value_string(&row.endpoint_generation),value_u64(t)?])?;
        let attest=db.prepare("INSERT INTO v2_shadow_commit_attestations(reservation_id,proof_id,signer_key_id,replica_manifest_b64,
           commit_attestation_b64,commit_attestation_sha256_hex,signature_b64,committed_at_ms) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)")
            .bind(&[value_string(&r.reservation_id),value_string(&proof_id),value_string(&row.signer_key_id),value_string(&input.replica_manifest_b64),
                value_string(&input.commit_attestation_b64),value_string(&authority.commit_attestation_sha256_hex),value_string(&input.commit_attestation_sig_b64),value_u64(t)?])?;
        let charge = mandatory_charge(db, r, &format!("commit:{}", op.id()), now).await?;
        let mut writes = vec![charge, proof, attest];
        let mut link_digest = None;
        if let Some(supersession) = supersession {
            let lineage = successor_lineage(db, r).await?;
            require(
                supersession.expected_head == row.predecessor(r)
                    && supersession.target == lineage.target,
                "Supersession head, original window or affected proof changed",
            )?;
            verify_repair_link(
                &lineage.link(r, &row)?,
                &supersession.signed_link,
                &row.verifying_key_b64,
            )?;
            let bytes = canonical(&supersession.signed_link)?;
            let hash = sha256_hex(&bytes);
            let target = &lineage.target;
            writes.push(db.prepare(SIGNED_LINK_SQL).bind(&[
                value_string(&r.reservation_id),
                value_string(&target.incident_id),
                value_string(&target.superseded_reservation_id),
                value_string(&target.affected_proof_id),
                value_string(&proof_id),
                value_string(&hash),
                value_string(&STANDARD.encode(bytes)),
                value_u64(t)?,
            ])?);
            link_digest = Some(hash);
        }
        let mut expected_winners = worker::wasm_bindgen::JsValue::NULL;
        if repair.is_some() {
            let pins = rows
                .iter()
                .map(|winner| {
                    (
                        &winner.ordinal,
                        winner.revision,
                        &winner.attempt_id,
                        &winner.receipt_sha256_hex,
                    )
                })
                .collect::<Vec<_>>();
            expected_winners = value_string(&serde_json::to_string(&pins)?);
            // Google evidence is now complete; release the temporary sink-only
            // pins before the terminal CAS in the same transaction.
            writes.push(db.prepare("UPDATE v2_shadow_copy_references SET released_at_ms=?2
                WHERE holder_reservation_id=?1 AND kind='retained_ciphertext' AND released_at_ms IS NULL")
                .bind(&[value_string(&r.reservation_id),value_u64(now)?])?);
        }
        let terminal = db.prepare(COMMIT_CAS_SQL).bind(&[
            value_string(&r.enrollment_id),
            value_string(&r.reservation_id),
            value_u64(r.generation_seq)?,
            value_u64(t)?,
            value_string(&input.audit_reason),
            value_u64(input.expected_activation_seq)?,
            value_u64(input.expected_integrity_revision)?,
            value_string(&input.expected_keyring_audit_id),
            value_u64(input.expected_grant_revision)?,
            value_string(&row.frozen_plan_digest_hex),
            repair.map_or(Ok(worker::wasm_bindgen::JsValue::NULL), |input| {
                value_u64(input.expected_capability_revision)
            })?,
            value_opt_string(link_digest.as_deref()),
            expected_winners,
        ])?;
        writes.push(terminal);
        let mut disposition = json!({"reservation":r,"state":"committed","proof_id":proof_id,"authority_digest_hex":authority_digest,
            "replica_root_sha256_hex":att.replica_root_sha256,"commit_attestation_sha256_hex":authority.commit_attestation_sha256_hex,
            "committed_at_ms":t,"marker_pending":true});
        if let Some(digest) = link_digest {
            disposition["signed_link_sha256_hex"] = json!(digest);
        }
        op.complete_checked(
            db,
            &mut writes,
            "shadow_generation_committed",
            &r.reservation_id,
            &input.audit_reason,
            now,
            disposition,
            Some(1),
        )
        .await
    }

    async fn mandatory_charge(
        db: &D1Database,
        r: &ReservationRef,
        operation_id: &str,
        now: u64,
    ) -> Result<D1PreparedStatement> {
        CampaignBudget::load(db, &r.enrollment_id, Some(&r.reservation_id))
            .await?
            .mandatory_statement(
                db,
                Some(&r.reservation_id),
                operation_id,
                &Charge::coordination()?,
                now,
            )
    }

    #[derive(Deserialize)]
    struct CommittedRow {
        proof_id: String,
        authority_digest_hex: String,
        replica_root_sha256_hex: String,
        commit_attestation_sha256_hex: String,
        replica_manifest_b64: String,
        commit_attestation_b64: String,
        signature_b64: String,
        committed_at_ms: u64,
    }

    /// Offline authority for exactly one committed reservation. It is
    /// intentionally distinct from a claim of remotely discoverable head;
    /// P2-06 must add verified marker and dual-anchor evidence separately.
    pub(crate) async fn committed_authority(
        db: &D1Database,
        r: &ReservationRef,
    ) -> Result<Option<CommittedAuthority>> {
        let row = frozen_row(db, r).await?;
        if row.state != "committed" || row.kind != "ordinary" {
            return Ok(None);
        }
        read_committed_authority(db, r, &row).await.map(Some)
    }

    const COMMITTED_AUTHORITY_SQL: &str = "SELECT p.proof_id,p.authority_digest_hex,p.replica_root_sha256_hex,c.commit_attestation_sha256_hex,
            c.replica_manifest_b64,c.commit_attestation_b64,c.signature_b64,c.committed_at_ms
            FROM v2_shadow_proofs p JOIN v2_shadow_commit_attestations c USING(reservation_id,proof_id)
            JOIN v2_shadow_generations g USING(reservation_id) WHERE g.reservation_id=?1 AND g.state='committed' AND g.terminal_at_ms=c.committed_at_ms
            AND p.checkpoint_sha256_hex=g.reserved_checkpoint_sha256 AND p.namespace_root_sha256_hex=g.namespace_root_sha256";

    async fn read_committed_authority(
        db: &D1Database,
        r: &ReservationRef,
        row: &FrozenRow,
    ) -> Result<CommittedAuthority> {
        let c = db
            .prepare(COMMITTED_AUTHORITY_SQL)
            .bind(&[value_string(&r.reservation_id)])?
            .first::<CommittedRow>(None)
            .await?
            .ok_or_else(|| invalid("Incomplete committed shadow proof"))?;
        let plan = full_plan(db, &r.reservation_id, row).await?;
        let (_, att) = verify_documents(
            r,
            row,
            &plan,
            &c.replica_manifest_b64,
            &c.commit_attestation_b64,
            &c.signature_b64,
        )?;
        let a = CommittedAuthority::new(
            r,
            row,
            &c.proof_id,
            &c.replica_manifest_b64,
            &c.commit_attestation_b64,
            &c.signature_b64,
            &att,
        )?;
        require(
            a.replica_root_sha256_hex == c.replica_root_sha256_hex
                && a.commit_attestation_sha256_hex == c.commit_attestation_sha256_hex
                && a.committed_at_ms == c.committed_at_ms
                && canonical_digest(&a)? == c.authority_digest_hex,
            "Committed shadow authority digest drift",
        )?;
        Ok(a)
    }

    #[derive(Serialize)]
    pub(crate) struct CommittedSuccessorAuthority {
        pub(crate) generation: CommittedAuthority,
        pub(crate) supersession: SupersessionTarget,
        pub(crate) signed_link: SignedHistoricalRepairLink,
        pub(crate) signed_link_sha256_hex: String,
    }

    #[derive(Deserialize)]
    struct StoredLink {
        signed_link_b64: String,
        signed_link_sha256_hex: String,
    }

    const COMMITTED_SUCCESSOR_LINK_SQL: &str = "SELECT signed_link_b64,signed_link_sha256_hex FROM v2_shadow_supersession_links
      WHERE successor_reservation_id=?1 AND successor_proof_id=?2 AND incident_id=?3 AND affected_reservation_id=?4 AND affected_proof_id=?5";

    /// P2-06 publishes and anchors a successor using both authenticated
    /// links. Reading committed authority remains available for publication
    /// after repair admission stops.
    #[allow(
        dead_code,
        reason = "P2-05/P2-06/P2-08/P2-09/P2-11 M2 consume Wave 2 supersession hooks"
    )]
    pub(crate) async fn committed_successor_authority(
        db: &D1Database,
        r: &ReservationRef,
    ) -> Result<Option<CommittedSuccessorAuthority>> {
        let row = frozen_row(db, r).await?;
        if row.state != "committed" || row.kind != "successor_repair" {
            return Ok(None);
        }
        let generation = read_committed_authority(db, r, &row).await?;
        let lineage = successor_lineage(db, r).await?;
        let link = db
            .prepare(COMMITTED_SUCCESSOR_LINK_SQL)
            .bind(&[
                value_string(&r.reservation_id),
                value_string(&generation.proof_id),
                value_string(&lineage.target.incident_id),
                value_string(&lineage.target.superseded_reservation_id),
                value_string(&lineage.target.affected_proof_id),
            ])?
            .first::<StoredLink>(None)
            .await?
            .ok_or_else(|| invalid("Missing immutable committed supersession link"))?;
        let bytes = canonical_b64(&link.signed_link_b64, 49_152)?;
        require(
            sha256_hex(&bytes) == link.signed_link_sha256_hex,
            "Stored supersession link digest differs",
        )?;
        let signed_link = parse_canonical_json(&bytes)
            .map_err(|_| invalid("Invalid canonical supersession link"))?;
        verify_repair_link(
            &lineage.link(r, &row)?,
            &signed_link,
            &row.verifying_key_b64,
        )?;
        Ok(Some(CommittedSuccessorAuthority {
            generation,
            supersession: lineage.target,
            signed_link,
            signed_link_sha256_hex: link.signed_link_sha256_hex,
        }))
    }

    /// Exact metadata status (no signed carriers, key bytes or credentials).
    pub(crate) async fn generation_status(db: &D1Database, r: &ReservationRef) -> Result<Value> {
        require(r.valid(), "Invalid reservation reference")?;
        let mut value=db.prepare("SELECT g.enrollment_id,g.reservation_id,g.archive_id,g.generation_seq,g.activation_seq,g.kind,g.state,
            g.predecessor_reservation_id,g.predecessor_checkpoint_sha256,g.reserved_checkpoint_sha256,g.namespace_root_sha256,g.logical_membership_root_sha256,
            g.planned_object_count,g.planned_stored_bytes,g.planned_r2_footprint_bytes,g.reserved_at_ms,g.terminal_at_ms,g.terminal_reason,g.terminal_incident_id,
            g.repair_incident_id,repair.affected_reservation_id,repair.affected_proof_id,repair.original_window_reservation_id,
            link.signed_link_sha256_hex,
            a.reason AS fenced_reason,a.incident_id AS fenced_incident_id,k.frozen_plan_digest_hex,p.proof_id,p.authority_digest_hex,
            EXISTS(SELECT 1 FROM v2_shadow_marker_evidence m WHERE m.reservation_id=g.reservation_id) AS marker_published,
            EXISTS(SELECT 1 FROM v2_shadow_fresh_heads h WHERE h.reservation_id=g.reservation_id) AS fresh_head_anchor
            FROM v2_shadow_generations g LEFT JOIN v2_shadow_abandonment_intents a USING(reservation_id)
            LEFT JOIN v2_shadow_generation_signing_keys k USING(reservation_id) LEFT JOIN v2_shadow_proofs p USING(reservation_id)
            LEFT JOIN v2_shadow_repair_authorities repair USING(reservation_id)
            LEFT JOIN v2_shadow_supersession_links link ON link.successor_reservation_id=g.reservation_id
            WHERE g.enrollment_id=?1 AND g.reservation_id=?2 AND g.generation_seq=?3")
            .bind(&[value_string(&r.enrollment_id),value_string(&r.reservation_id),value_u64(r.generation_seq)?])?.first::<Value>(None).await?.ok_or_else(||invalid("Unknown reservation"))?;
        value["current_slots"]=json!(db.prepare("SELECT s.ordinal,s.revision,w.kind,w.attempt_id,w.evidence_sha256_hex
            FROM v2_shadow_current_attempt_slots s LEFT JOIN v2_shadow_attempt_winners w USING(reservation_id,ordinal,revision)
            WHERE s.reservation_id=?1 ORDER BY s.ordinal,w.kind LIMIT 73")
            .bind(&[value_string(&r.reservation_id)])?.all().await?.results::<Value>()?);
        Ok(value)
    }

    #[derive(Clone, Copy, Debug, Deserialize, Serialize)]
    #[serde(rename_all = "snake_case")]
    pub(crate) enum LossKind {
        CommittedLoss,
        PrecommitLoss,
    }
    impl LossKind {
        const fn as_str(self) -> &'static str {
            match self {
                Self::CommittedLoss => "committed_loss",
                Self::PrecommitLoss => "precommit_loss",
            }
        }
    }

    /// Confirmed independent verification evidence only (not a timeout or
    /// transient sink error). The finite verifier/incident reconciler must
    /// establish that distinction before invoking this internal operation.
    #[derive(Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct ConfirmedLossRequest {
        pub(crate) affected: ReservationRef,
        pub(crate) expected_integrity_revision: u64,
        pub(crate) kind: LossKind,
        pub(crate) affected_proof_id: Option<String>,
        pub(crate) ordinal: Option<String>,
        pub(crate) evidence_sha256_hex: String,
        pub(crate) audit_reason: String,
    }

    // v2_shadow_incident_open AFTER INSERT contends on exactly the same
    // live authority as commit: it increments the integrity revision and
    // fences the live ordinary reservation, even during a frozen drill.
    // If commit won before this write its immutable proof remains valid.
    // Match migration 0128's historical qualification snapshot, not the
    // live drill qualification view: receipt validity windows need not overlap.
    pub(crate) const OPEN_LOSS_SQL:&str="INSERT INTO v2_shadow_loss_incidents(incident_id,enrollment_id,affected_reservation_id,affected_proof_id,ordinal,kind,
       lost_before_qualification,evidence_sha256_hex,confirmed_at_ms,actor,audit_reason)
      SELECT ?1,?2,?3,?4,?5,?6,CASE WHEN ?6='committed_loss'
        AND NOT EXISTS(SELECT 1 FROM v2_shadow_drill_mode_evidence api JOIN v2_shadow_drill_mode_evidence local USING(reservation_id,proof_id,batch_id)
          WHERE api.reservation_id=?3 AND api.proof_id=?4 AND api.mode='api_clean_restore' AND local.mode='local_dir_restore'
            AND api.custody_domain!=local.custody_domain AND api.disposition='qualified' AND local.disposition='qualified'
            AND api.verified_at_ms<=?8 AND local.verified_at_ms<=?8)
        THEN 1 ELSE 0 END,
        ?7,?8,?9,?10
      WHERE EXISTS(SELECT 1 FROM v2_shadow_generations g JOIN v2_shadow_integrity_holds h USING(enrollment_id)
        WHERE g.enrollment_id=?2 AND g.reservation_id=?3 AND g.generation_seq=?11 AND h.revision=?12
          AND (?5 IS NULL OR EXISTS(SELECT 1 FROM v2_shadow_object_plan p WHERE p.reservation_id=g.reservation_id AND p.ordinal=?5)
            OR (?6='committed_loss' AND ?5='marker' AND EXISTS(SELECT 1 FROM v2_shadow_marker_evidence m WHERE m.reservation_id=g.reservation_id))))";

    pub(crate) async fn open_confirmed_loss(
        db: &D1Database,
        key: &str,
        input: &ConfirmedLossRequest,
    ) -> Result<Value> {
        let r = &input.affected;
        let op = Operation::new(&format!("loss:{}", r.reservation_id), key, input)?;
        if let Some(replay) = op.replay(db).await? {
            return Ok(replay);
        }
        common::valid_reason(&input.audit_reason)?;
        require(
            r.valid()
                && digest(&input.evidence_sha256_hex)
                && match input.kind {
                    LossKind::CommittedLoss => {
                        input.affected_proof_id.as_deref().is_some_and(safe_id)
                    }
                    LossKind::PrecommitLoss => {
                        input.affected_proof_id.is_none() && input.ordinal.is_some()
                    }
                },
            "Loss must identify exact confirmed proof/reserved ordinal evidence",
        )?;
        let now = common::now(db).await?;
        let incident_id = format!("shadow-loss-{}", op.id());
        let write = db.prepare(OPEN_LOSS_SQL).bind(&[
            value_string(&incident_id),
            value_string(&r.enrollment_id),
            value_string(&r.reservation_id),
            value_opt_string(input.affected_proof_id.as_deref()),
            value_opt_string(input.ordinal.as_deref()),
            value_string(input.kind.as_str()),
            value_string(&input.evidence_sha256_hex),
            value_u64(now)?,
            value_string(ACTOR),
            value_string(&input.audit_reason),
            value_u64(r.generation_seq)?,
            value_u64(input.expected_integrity_revision)?,
        ])?;
        // Do not gate an integrity incident on budget or capacity. The
        // original reservation estimate includes incident reconciliation.
        op.complete_checked(db,&mut vec![write],"shadow_confirmed_loss_opened",&r.enrollment_id,&input.audit_reason,now,
            json!({"incident_id":incident_id,"affected":r,"kind":input.kind,"ordinary_admission_held":true}),Some(1)).await
    }

    #[derive(Clone, Copy, Debug, Deserialize, Serialize)]
    #[serde(rename_all = "snake_case")]
    pub(crate) enum AbandonReason {
        MissingSource,
        OperatorAbandonment,
        ReconciledFailure,
        RepairPreemption,
    }
    impl AbandonReason {
        const fn as_str(self) -> &'static str {
            match self {
                Self::MissingSource => "missing_source",
                Self::OperatorAbandonment => "operator_abandonment",
                Self::ReconciledFailure => "reconciled_failure",
                Self::RepairPreemption => "repair_preemption",
            }
        }
    }
    #[derive(Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct AbandonRequest {
        pub(crate) reservation: ReservationRef,
        pub(crate) expected_checkpoint_sha256_hex: String,
        pub(crate) reason: AbandonReason,
        pub(crate) audit_reason: String,
    }

    const FENCE_ABANDONMENT_SQL: &str = "INSERT INTO v2_shadow_abandonment_intents(reservation_id,reason,incident_id,fenced_at_ms,actor,audit_reason)
      SELECT g.reservation_id,?5,NULL,?6,?7,?8 FROM v2_shadow_generations g
      WHERE g.enrollment_id=?1 AND g.reservation_id=?2 AND g.generation_seq=?3 AND g.reserved_checkpoint_sha256=?4
        AND g.state='reserved' AND g.kind=?9
        AND (g.kind='ordinary' OR EXISTS(SELECT 1 FROM v2_shadow_repair_authorities a
          WHERE a.reservation_id=g.reservation_id AND a.incident_id=g.repair_incident_id))";

    pub(crate) async fn fence_abandonment(
        db: &D1Database,
        key: &str,
        input: &AbandonRequest,
    ) -> Result<Value> {
        fence_abandonment_exact(db, key, input, "ordinary").await
    }

    #[allow(
        dead_code,
        reason = "P2-05/P2-06/P2-08/P2-09/P2-11 M2 consume Wave 2 supersession hooks"
    )]
    pub(crate) async fn fence_successor_abandonment(
        db: &D1Database,
        key: &str,
        input: &AbandonRequest,
    ) -> Result<Value> {
        fence_abandonment_exact(db, key, input, "successor_repair").await
    }

    async fn fence_abandonment_exact(
        db: &D1Database,
        key: &str,
        input: &AbandonRequest,
        kind: &str,
    ) -> Result<Value> {
        let r = &input.reservation;
        let op = Operation::new(&format!("abandon:fence:{}", r.reservation_id), key, input)?;
        if let Some(replay) = op.replay(db).await? {
            return Ok(replay);
        }
        common::valid_reason(&input.audit_reason)?;
        require(
            r.valid()
                && digest(&input.expected_checkpoint_sha256_hex)
                && !matches!(input.reason, AbandonReason::RepairPreemption),
            "Repair preemption is fenced only by confirmed committed loss",
        )?;
        let now = common::now(db).await?;
        let fence = db.prepare(FENCE_ABANDONMENT_SQL).bind(&[
            value_string(&r.enrollment_id),
            value_string(&r.reservation_id),
            value_u64(r.generation_seq)?,
            value_string(&input.expected_checkpoint_sha256_hex),
            value_string(input.reason.as_str()),
            value_u64(now)?,
            value_string(ACTOR),
            value_string(&input.audit_reason),
            value_string(kind),
        ])?;
        let mut writes = Vec::new();
        let hold_id = if matches!(input.reason, AbandonReason::MissingSource) {
            let hold_id = format!("shadow-source-{}", sha256_hex(&r.reservation_id));
            // Source hold survives terminal abandonment. Only exact
            // verified source recovery may release it; pending members
            // remain pending, never silently consumed by repair.
            writes.push(db.prepare("INSERT INTO v2_shadow_holds(hold_id,enrollment_id,kind,scope_digest_hex,opened_at_ms,actor,audit_reason)
                VALUES(?1,?2,'source',(SELECT source_pin_sha256_hex FROM v2_shadow_windows WHERE reservation_id=?3),?4,?5,?6)")
                .bind(&[value_string(&hold_id),value_string(&r.enrollment_id),value_string(&r.reservation_id),value_u64(now)?,value_string(ACTOR),value_string(&input.audit_reason)])?);
            Some(hold_id)
        } else {
            None
        };
        writes.push(fence);
        op.complete_checked(db,&mut writes,"shadow_abandonment_fenced",&r.reservation_id,&input.audit_reason,now,
            json!({"reservation":r,"state":"fenced","reason":input.reason,"source_hold_id":hold_id}),Some(1)).await
    }

    #[derive(Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct FinalizeAbandonment {
        pub(crate) reservation: ReservationRef,
        pub(crate) expected_reason: AbandonReason,
        pub(crate) expected_incident_id: Option<String>,
        pub(crate) reconciliation_sha256_hex: String,
        pub(crate) audit_reason: String,
    }

    pub(crate) const ABANDON_CAS_SQL:&str="UPDATE v2_shadow_generations SET state='abandoned',terminal_at_ms=?6,terminal_reason=?4,terminal_incident_id=?5,terminal_audit_reason=?7
       WHERE enrollment_id=?1 AND reservation_id=?2 AND generation_seq=?3 AND state='reserved' AND kind=?8
        AND EXISTS(SELECT 1 FROM v2_shadow_abandonment_intents a WHERE a.reservation_id=?2 AND a.reason=?4 AND a.incident_id IS ?5)";

    // The immutable intent already binds the checkpoint checked at fencing.
    // Reconciliation of an admitted generation can finish after policy close.
    const DRAIN_ABANDONMENT_SQL: &str = "INSERT INTO v2_shadow_abandonment_reconciliations(reservation_id,reconciliation_sha256_hex,reconciled_at_ms,actor,audit_reason)
      VALUES((SELECT g.reservation_id FROM v2_shadow_generations g JOIN v2_shadow_abandonment_intents a USING(reservation_id)
        WHERE g.reservation_id=?1 AND g.enrollment_id=?2 AND g.generation_seq=?3 AND g.state='reserved' AND g.kind=?10
          AND a.reason=?4 AND a.incident_id IS ?5
          AND (g.kind='ordinary' OR EXISTS(SELECT 1 FROM v2_shadow_repair_authorities r
            WHERE r.reservation_id=g.reservation_id AND r.incident_id=g.repair_incident_id))),?6,?7,?8,?9)";

    /// No lease/grant or attempt is implicitly cancelled. Only P2-08's
    /// exact drain/reconciliation can make this terminal CAS eligible.
    /// `v2_shadow_generation_abandon` releases member claims atomically;
    /// occupancy and evidence remain untouched until retirement proves absence.
    pub(crate) async fn finalize_abandonment(
        db: &D1Database,
        key: &str,
        input: &FinalizeAbandonment,
    ) -> Result<Value> {
        finalize_abandonment_exact(db, key, input, "ordinary").await
    }

    #[allow(
        dead_code,
        reason = "P2-05/P2-06/P2-08/P2-09/P2-11 M2 consume Wave 2 supersession hooks"
    )]
    pub(crate) async fn finalize_successor_abandonment(
        db: &D1Database,
        key: &str,
        input: &FinalizeAbandonment,
    ) -> Result<Value> {
        finalize_abandonment_exact(db, key, input, "successor_repair").await
    }

    async fn finalize_abandonment_exact(
        db: &D1Database,
        key: &str,
        input: &FinalizeAbandonment,
        kind: &str,
    ) -> Result<Value> {
        let r = &input.reservation;
        let op = Operation::new(
            &format!("abandon:terminal:{}", r.reservation_id),
            key,
            input,
        )?;
        if let Some(replay) = op.replay(db).await? {
            return Ok(replay);
        }
        common::valid_reason(&input.audit_reason)?;
        require(
            r.valid()
                && digest(&input.reconciliation_sha256_hex)
                && matches!(input.expected_reason, AbandonReason::RepairPreemption)
                    == input.expected_incident_id.is_some(),
            "Invalid abandonment reason, incident or reconciliation",
        )?;
        let now = common::now(db).await?;
        let drain = db.prepare(DRAIN_ABANDONMENT_SQL).bind(&[
            value_string(&r.reservation_id),
            value_string(&r.enrollment_id),
            value_u64(r.generation_seq)?,
            value_string(input.expected_reason.as_str()),
            value_opt_string(input.expected_incident_id.as_deref()),
            value_string(&input.reconciliation_sha256_hex),
            value_u64(now)?,
            value_string(ACTOR),
            value_string(&input.audit_reason),
            value_string(kind),
        ])?;
        let refs = db.prepare("UPDATE v2_shadow_copy_references SET released_at_ms=?2
            WHERE holder_reservation_id=?1 AND kind='retained_ciphertext' AND released_at_ms IS NULL
              AND EXISTS(SELECT 1 FROM v2_shadow_generations WHERE reservation_id=?1 AND state='abandoned')")
            .bind(&[value_string(&r.reservation_id),value_u64(now)?])?;
        let terminal = db.prepare(ABANDON_CAS_SQL).bind(&[
            value_string(&r.enrollment_id),
            value_string(&r.reservation_id),
            value_u64(r.generation_seq)?,
            value_string(input.expected_reason.as_str()),
            value_opt_string(input.expected_incident_id.as_deref()),
            value_u64(now)?,
            value_string(&input.audit_reason),
            value_string(kind),
        ])?;
        // The drain insert requires the exact live intent, so the terminal
        // match cannot be lost within the same transaction. Resolve only
        // the abandoned reservation's own open precommit incidents (never
        // any committed_loss incident on another generation). Missing-source
        // abandonment retains its explicit source hold.
        let resolve = db.prepare("INSERT INTO v2_shadow_incident_resolutions(incident_id,replacement_reservation_id,evidence_sha256_hex,resolved_at_ms,actor,audit_reason)
          SELECT i.incident_id,i.affected_reservation_id,?2,?3,?4,?5 FROM v2_shadow_loss_incidents i
          JOIN v2_shadow_generations g ON g.reservation_id=i.affected_reservation_id
          WHERE g.reservation_id=?1 AND g.state='abandoned' AND g.terminal_reason=?6 AND i.kind='precommit_loss'
           AND NOT EXISTS(SELECT 1 FROM v2_shadow_incident_resolutions x WHERE x.incident_id=i.incident_id)")
            .bind(&[
                value_string(&r.reservation_id),
                value_string(&input.reconciliation_sha256_hex),
                value_u64(now)?,
                value_string(ACTOR),
                value_string(&input.audit_reason),
                value_string(input.expected_reason.as_str()),
            ])?;
        let writes = vec![drain, terminal, refs, resolve];
        let body = if matches!(input.expected_reason, AbandonReason::MissingSource) {
            json!({"reservation":r,"state":"abandoned","reason":input.expected_reason,"incident_id":input.expected_incident_id,"source_held":true})
        } else {
            json!({"reservation":r,"state":"abandoned","reason":input.expected_reason,"incident_id":input.expected_incident_id})
        };
        op.complete(
            db,
            writes,
            "shadow_generation_abandoned",
            &r.reservation_id,
            &input.audit_reason,
            now,
            body,
        )
        .await
    }

    /// Verified source recovery for the exact held frozen window. This is
    /// an internal P2-04/P2-08 hook; not a public arbitrary hold-clear route.
    #[derive(Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct SourceRecovered {
        pub(crate) abandoned: ReservationRef,
        pub(crate) expected_source_pin_sha256_hex: String,
        pub(crate) evidence_sha256_hex: String,
        pub(crate) audit_reason: String,
    }

    pub(crate) async fn release_source_hold(
        db: &D1Database,
        key: &str,
        input: &SourceRecovered,
    ) -> Result<Value> {
        let r = &input.abandoned;
        let op = Operation::new(
            &format!("source:recovered:{}", r.reservation_id),
            key,
            input,
        )?;
        if let Some(replay) = op.replay(db).await? {
            return Ok(replay);
        }
        common::valid_reason(&input.audit_reason)?;
        require(
            r.valid()
                && digest(&input.expected_source_pin_sha256_hex)
                && digest(&input.evidence_sha256_hex),
            "Invalid verified source recovery",
        )?;
        let now = common::now(db).await?;
        let id = format!("shadow-source-{}", sha256_hex(&r.reservation_id));
        let release=db.prepare("INSERT INTO v2_shadow_hold_releases(hold_id,evidence_sha256_hex,released_at_ms,actor,audit_reason)
          SELECT h.hold_id,?1,?2,?3,?4 FROM v2_shadow_open_holds h JOIN v2_shadow_generations g ON g.enrollment_id=h.enrollment_id
          JOIN v2_shadow_windows w USING(reservation_id)
          WHERE h.hold_id=?5 AND h.kind='source' AND h.scope_digest_hex=?6 AND g.enrollment_id=?7 AND g.reservation_id=?8 AND g.generation_seq=?9
            AND g.state='abandoned' AND g.terminal_reason='missing_source' AND w.source_pin_sha256_hex=h.scope_digest_hex")
            .bind(&[value_string(&input.evidence_sha256_hex),value_u64(now)?,value_string(ACTOR),value_string(&input.audit_reason),value_string(&id),
                value_string(&input.expected_source_pin_sha256_hex),value_string(&r.enrollment_id),value_string(&r.reservation_id),value_u64(r.generation_seq)?])?;
        op.complete_checked(
            db,
            &mut vec![release],
            "shadow_source_hold_released",
            &r.reservation_id,
            &input.audit_reason,
            now,
            json!({"reservation":r,"released_hold_id":id}),
            Some(1),
        )
        .await
    }

    macro_rules! handler {
        ($name:ident,$ty:ty,$operation:ident,$bound:expr) => {
            pub(crate) async fn $name(request: &mut Request, db: &D1Database) -> Result<Response> {
                let (key, input) = match common::read::<$ty>(request, $bound).await? {
                    Ok(v) => v,
                    Err(r) => return Ok(r),
                };
                common::response($operation(db, &key, &input).await)
            }
        };
    }
    handler!(commit_handler, CommitRequest, commit, 2 * 1024 * 1024);
    handler!(fence_handler, AbandonRequest, fence_abandonment, 8192);
    handler!(
        finalize_abandonment_handler,
        FinalizeAbandonment,
        finalize_abandonment,
        8192
    );

    pub(crate) async fn status_handler(db: &D1Database, r: &ReservationRef) -> Result<Response> {
        common::response(generation_status(db, r).await)
    }

    pub(crate) async fn authority_handler(db: &D1Database, r: &ReservationRef) -> Result<Response> {
        let Some(authority) = committed_authority(db, r).await? else {
            return crate::http::error_response(
                "shadow_not_committed",
                "Only exact committed shadow authority can be exported",
                409,
            );
        };
        let mut response = Response::from_bytes(canonical(&authority)?)?;
        response
            .headers_mut()
            .set("content-type", "application/json")?;
        response.headers_mut().set("cache-control", "no-store")?;
        Ok(response)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::cf_v2_generation_reservation::shadow::FrozenWindow;
        use carrack_backup_pack::recovery_v2::{
            COMMIT_ATTESTATION_SCHEMA, CheckpointSigningKey, NATIVE_VERIFIER_REVISION,
            PREPARED_CHECKPOINT_SCHEMA, REPLICA_MANIFEST_SCHEMA,
        };
        use carrack_cf_data_plane::crypto_seal_receipt::sign_crypto_seal_receipt;

        fn fixture() -> (ReserveRequest, EscrowBinding, CheckpointSigningKey) {
            let key = CheckpointSigningKey::from_bytes(&[0x45; 32]);
            let public = key.verifying_key_b64();
            let archive = "shadow-archive";
            let key_id = "11".repeat(8);
            let key_set = carrack_backup_pack::key_id_set_digest_from_parts(
                archive,
                &public,
                &[key_id.as_str()],
            )
            .unwrap();
            let plan = vec![
                ObjectPlanEntry::Data(DataObjectPlanEntry {
                    ordinal: "D0".into(),
                    plaintext_sha256_hex: "a".repeat(64),
                    plaintext_bytes: 1024,
                    wire_version: 4,
                    member_range: MemberRange {
                        first_member_ordinal: 0,
                        member_count: 1,
                        frozen_manifest_sha256_hex: "b".repeat(64),
                    },
                    frame_manifest_digest_hex: "c".repeat(64),
                }),
                ObjectPlanEntry::Recovery(RecoveryObjectPlanEntry {
                    ordinal: "R0".into(),
                    plaintext_sha256_hex: "d".repeat(64),
                    plaintext_bytes: 512,
                    wire_version: 4,
                    frozen_manifest_sha256_hex: "e".repeat(64),
                    frame_manifest_digest_hex: "f".repeat(64),
                }),
            ];
            let predecessor = HeadRef {
                generation_seq: 1,
                reservation_id: Some("previous-reservation".into()),
                checkpoint_sha256: "1".repeat(64),
            };
            let window = FrozenWindow {
                source_manifest_sha256_hex: "2".repeat(64),
                source_pin_sha256_hex: "3".repeat(64),
                layout_spec_ref: "hyperliquid-realtime/v1".into(),
                encoder_revision: "zstd/1.5.7/level-3/window-log-23/member-codes-v1".into(),
                retained_until_ms: 100_000,
                members: vec![],
            };
            let checkpoint = SignedPreparedCheckpoint::sign(
                PreparedCheckpoint {
                    schema: PREPARED_CHECKPOINT_SCHEMA.into(),
                    archive_id: archive.into(),
                    dataset_id: archive.into(),
                    generation_seq: 2,
                    predecessor_checkpoint_sha256: predecessor.checkpoint_sha256.clone(),
                    logical_membership_root: window.source_manifest_sha256_hex.clone(),
                    namespace_root: "4".repeat(64),
                    physical_plan_root: DataObjectPlan::from_full_plan(&plan)
                        .unwrap()
                        .physical_plan_root()
                        .unwrap(),
                    key_ids: vec![key_id.clone()],
                    key_id_set_digest: key_set.clone(),
                    packer_revision: carrack_backup_pack::V4_PACK_FORMAT_REVISION.into(),
                    encoder_revision: window.encoder_revision.clone(),
                    native_verifier_revision: NATIVE_VERIFIER_REVISION.into(),
                },
                &key,
            )
            .unwrap();
            let input = ReserveRequest {
                reservation: ReservationRef {
                    enrollment_id: "enrollment".into(),
                    reservation_id: "reservation-2".into(),
                    generation_seq: 2,
                },
                predecessor,
                expected_activation_seq: 1,
                expected_policy_revision: 1,
                expected_policy_digest_hex: "5".repeat(64),
                expected_capability_revision: 1,
                expected_integrity_revision: 0,
                expected_capacity_revision: 0,
                expected_keyring_audit_id: "audit".into(),
                expected_grant_revision: 1,
                window,
                signed_checkpoint_b64: STANDARD.encode(canonical(&checkpoint).unwrap()),
                ed25519_verify_public_key_b64: public,
                object_plan: plan,
                audit_reason: "Synthetic shadow freeze fixture".into(),
            };
            let escrow = EscrowBinding {
                audit_id: "audit".into(),
                key_backup_receipt_id: "escrow".into(),
                key_id_set_digest_hex: key_set,
                key_ids_json: serde_json::to_string(&vec![key_id]).unwrap(),
                export_sha256_hex: "6".repeat(64),
                issuer_pubkey_hex: String::new(),
                grant_revision: 1,
            };
            (input, escrow, key)
        }

        #[test]
        fn shadow_freeze_checks_signature_exact_predecessor_source_plan_and_escrow() {
            let (mut input, escrow, _) = fixture();
            assert!(verify_freeze(&input, "shadow-archive", "shadow-archive", &escrow).is_ok());
            let original = input.clone();
            input.predecessor.checkpoint_sha256 = "0".repeat(64);
            assert!(verify_freeze(&input, "shadow-archive", "shadow-archive", &escrow).is_err());
            input = original.clone();
            input.window.source_manifest_sha256_hex = "0".repeat(64);
            assert!(verify_freeze(&input, "shadow-archive", "shadow-archive", &escrow).is_err());
            input = original.clone();
            if let ObjectPlanEntry::Data(ref mut d) = input.object_plan[0] {
                d.member_range.member_count = 2;
            }
            assert!(verify_freeze(&input, "shadow-archive", "shadow-archive", &escrow).is_err());
            input = original.clone();
            input.ed25519_verify_public_key_b64 =
                CheckpointSigningKey::from_bytes(&[0x46; 32]).verifying_key_b64();
            assert!(verify_freeze(&input, "shadow-archive", "shadow-archive", &escrow).is_err());
            let mut changed = escrow.clone();
            changed.key_id_set_digest_hex = "0".repeat(64);
            assert!(
                verify_freeze(&original, "shadow-archive", "shadow-archive", &changed).is_err()
            );
        }

        fn row(
            input: &ReserveRequest,
            escrow: &EscrowBinding,
            frozen: &VerifiedFreeze,
        ) -> FrozenRow {
            FrozenRow {
                archive_id: frozen.checkpoint.archive_id.clone(),
                dataset_id: frozen.checkpoint.dataset_id.clone(),
                physical_root_slug: frozen.checkpoint.archive_id.clone(),
                activation_seq: 1,
                policy_content_digest_hex: input.expected_policy_digest_hex.clone(),
                approved_destinations_digest_hex: "0".repeat(64),
                source_dataset_id: "source".into(),
                source_archive_id: "source".into(),
                source_root_slug: "source".into(),
                stream_id: "stream".into(),
                state: "reserved".into(),
                kind: "ordinary".into(),
                predecessor_reservation_id: input.predecessor.reservation_id.clone(),
                predecessor_checkpoint_sha256: input.predecessor.checkpoint_sha256.clone(),
                reserved_checkpoint_sha256: frozen.checkpoint_sha256_hex.clone(),
                namespace_root_sha256: frozen.checkpoint.namespace_root.clone(),
                logical_membership_root_sha256: frozen.checkpoint.logical_membership_root.clone(),
                planned_object_count: 2,
                reserved_at_ms: 1000,
                source_manifest_sha256_hex: input.window.source_manifest_sha256_hex.clone(),
                source_pin_sha256_hex: input.window.source_pin_sha256_hex.clone(),
                layout_spec_ref: input.window.layout_spec_ref.clone(),
                encoder_revision: input.window.encoder_revision.clone(),
                retained_until_ms: input.window.retained_until_ms,
                signer_key_id: frozen.signer_key_id.clone(),
                verifying_key_b64: input.ed25519_verify_public_key_b64.clone(),
                signed_checkpoint_b64: input.signed_checkpoint_b64.clone(),
                frozen_plan_digest_hex: frozen.full_plan_digest.clone(),
                key_id_set_digest_hex: escrow.key_id_set_digest_hex.clone(),
                key_ids_json: escrow.key_ids_json.clone(),
                grant_revision: 1,
                sink_id: "gdrive-shadow".into(),
                account_id: "account".into(),
                endpoint_generation: "endpoint".into(),
                drive_id: "drive".into(),
                root_folder_id: "folder".into(),
                object_prefix: "carrack-v2-shadow-fixture-".into(),
            }
        }

        fn manifest(input: &ReserveRequest, row: &FrozenRow, key_id: &str) -> ReplicaManifest {
            ReplicaManifest {
                schema: REPLICA_MANIFEST_SCHEMA.into(),
                entries: input
                    .object_plan
                    .iter()
                    .map(|p| ReplicaManifestEntry {
                        ordinal: p.ordinal().into(),
                        role: p.role(),
                        plaintext_sha256_hex: p.plaintext_sha256_hex().into(),
                        plaintext_bytes: p.plaintext_bytes(),
                        wire_version: 4,
                        member_range_digest_hex: p.member_range().map(|r| r.sha256().unwrap()),
                        key_id: key_id.into(),
                        provider_file_id: format!("file-{}", p.ordinal()),
                        head_revision_id: format!("revision-{}", p.ordinal()),
                        remote_object_name: format!("{}{}.enc", row.object_prefix, p.ordinal()),
                        encoded_bytes: carrack_backup_pack::carrenc1_encoded_bytes(
                            p.plaintext_bytes(),
                        )
                        .unwrap(),
                        cipher_sha256_hex: sha256_hex(p.ordinal()),
                        frame_manifest_digest_hex: p.frame_manifest_digest_hex().into(),
                        verification_mode: ReplicaVerificationMode::FullReadback,
                        verified_at_ms: 2000,
                    })
                    .collect(),
            }
        }

        #[test]
        #[expect(
            clippy::too_many_lines,
            reason = "one signed graph and cryptographic seal fixture tests exact grant and revision fencing"
        )]
        fn shadow_commit_verifies_canonical_graph_and_exact_seal_key_grant_winner() {
            let (input, mut escrow, key) = fixture();
            let f = verify_freeze(&input, "shadow-archive", "shadow-archive", &escrow).unwrap();
            let row = row(&input, &escrow, &f);
            let key_id = &f.checkpoint.key_ids[0];
            let manifest = manifest(&input, &row, key_id);
            let root = manifest.replica_root_sha256().unwrap();
            let att = CommitAttestation {
                schema: COMMIT_ATTESTATION_SCHEMA.into(),
                archive_id: row.archive_id.clone(),
                generation_seq: 2,
                predecessor_checkpoint_sha256: row.predecessor_checkpoint_sha256.clone(),
                reserved_checkpoint_sha256: row.reserved_checkpoint_sha256.clone(),
                replica_root_sha256: root.clone(),
                counted_replica_set_digest: counted_replica_set_digest(&[(
                    row.sink_id.clone(),
                    row.account_id.clone(),
                    row.endpoint_generation.clone(),
                    root,
                )])
                .unwrap(),
                committed_at_ms: 3000,
            };
            let manifest_b64 = STANDARD.encode(canonical(&manifest).unwrap());
            let att_b64 = STANDARD.encode(canonical(&att).unwrap());
            let signature = att.sign(&key).unwrap();
            assert!(
                verify_documents(
                    &input.reservation,
                    &row,
                    &input.object_plan,
                    &manifest_b64,
                    &att_b64,
                    &signature
                )
                .is_ok()
            );
            let mut changed = att.clone();
            changed.predecessor_checkpoint_sha256 = "9".repeat(64);
            assert!(
                verify_documents(
                    &input.reservation,
                    &row,
                    &input.object_plan,
                    &manifest_b64,
                    &STANDARD.encode(canonical(&changed).unwrap()),
                    &changed.sign(&key).unwrap()
                )
                .is_err()
            );
            let entry = &manifest.entries[0];
            let plan = &input.object_plan[0];
            let crypto_key = p256::ecdsa::SigningKey::from_slice(&[0x33; 32]).unwrap();
            let receipt = sign_crypto_seal_receipt(
                &crypto_key,
                SignedCryptoSealReceipt {
                    attempt_id: "seal-1".into(),
                    archive_id: row.archive_id.clone(),
                    key_id: key_id.clone(),
                    cutover_epoch: 1,
                    ciphertext_bucket: "cipher".into(),
                    ciphertext_key: "cipher-key".into(),
                    ciphertext_etag: "etag".into(),
                    cipher_sha256_hex: entry.cipher_sha256_hex.clone(),
                    encoded_bytes: entry.encoded_bytes,
                    plaintext_sha256_hex: entry.plaintext_sha256_hex.clone(),
                    plaintext_bytes: entry.plaintext_bytes,
                    frame_manifest_digest_hex: entry.frame_manifest_digest_hex.clone(),
                    plan_binding_digest_hex: plan.plan_binding_digest_hex().unwrap(),
                    member_count: 1,
                    sealed_at_ms: 1500,
                    attempt_grant_digest_hex: Some("7".repeat(64)),
                    issuer_pubkey_hex: String::new(),
                    signature_hex: String::new(),
                },
            )
            .unwrap();
            escrow.issuer_pubkey_hex = receipt.issuer_pubkey_hex.clone();
            let mut w = WinnerRow {
                ordinal: entry.ordinal.clone(),
                attempt_id: "sink-1".into(),
                revision: 1,
                source_cipher_attempt_id: receipt.attempt_id.clone(),
                sink_id: row.sink_id.clone(),
                account_id: row.account_id.clone(),
                endpoint_generation: row.endpoint_generation.clone(),
                grant_revision: 1,
                provider_file_id: entry.provider_file_id.clone(),
                head_revision_id: entry.head_revision_id.clone(),
                parent_id: row.root_folder_id.clone(),
                object_name: entry.remote_object_name.clone(),
                encoded_bytes: entry.encoded_bytes,
                cipher_sha256_hex: entry.cipher_sha256_hex.clone(),
                verification_mode: "full_readback".into(),
                receipt_sha256_hex: "8".repeat(64),
                verified_at_ms: entry.verified_at_ms,
                seal_bucket: receipt.ciphertext_bucket.clone(),
                seal_key: receipt.ciphertext_key.clone(),
                seal_etag: receipt.ciphertext_etag.clone(),
                seal_receipt_sha256_hex: canonical_digest(&receipt).unwrap(),
                seal_grant_binding: "7".repeat(64),
                seal_grant_issued_at_ms: 1000,
                seal_grant_expires_at_ms: 2000,
            };
            let mut claim = CommitWinner {
                ordinal: entry.ordinal.clone(),
                attempt_set_revision: 1,
                sink_attempt_id: w.attempt_id.clone(),
                sink_receipt_sha256_hex: w.receipt_sha256_hex.clone(),
                crypto_seal_receipt: receipt,
            };
            assert!(exact_winner(&w, &claim, entry, plan, &row, &escrow).unwrap());
            claim.attempt_set_revision = 2;
            assert!(!exact_winner(&w, &claim, entry, plan, &row, &escrow).unwrap());
            w.revision = 2;
            assert!(exact_winner(&w, &claim, entry, plan, &row, &escrow).unwrap());
            w.grant_revision = 2;
            assert!(!exact_winner(&w, &claim, entry, plan, &row, &escrow).unwrap());
            w.grant_revision = 1;
            w.seal_grant_binding = "0".repeat(64);
            assert!(!exact_winner(&w, &claim, entry, plan, &row, &escrow).unwrap());
        }

        #[test]
        fn signed_historical_link_authenticates_the_affected_proof_and_successor() {
            let key = CheckpointSigningKey::from_bytes(&[0x45; 32]).verifying_key_b64();
            let link = HistoricalRepairLink {
                schema: "carrack-v2-shadow-historical-repair-link/v1".into(),
                archive_id: "shadow-archive".into(),
                scope_sha256_hex: "1".repeat(64),
                affected_reservation_id: "original-window".into(),
                affected_proof_id: "affected-proof".into(),
                affected_checkpoint_sha256_hex: "2".repeat(64),
                incident_id: "incident".into(),
                successor_reservation_id: "successor".into(),
                successor_checkpoint_sha256_hex: "3".repeat(64),
            };
            // Independent OpenSSL Ed25519 signature over the compact typed JSON.
            let mut signed = SignedHistoricalRepairLink {
                link: link.clone(),
                signature_b64: "dTCtMZV77/gmHRSNA+e9U5Po3oAsp2fDZKOlHhavx4cZ6vXGY6Nf7AQrXYsxhK6Vqd+lspIpAaSlGDNkxxg5Bg==".into(),
            };
            assert!(verify_repair_link(&link, &signed, &key).is_ok());
            signed.link.affected_reservation_id = "current-head".into();
            assert!(verify_repair_link(&link, &signed, &key).is_err());
            assert!(verify_repair_link(&signed.link, &signed, &key).is_err());
            signed.link = link.clone();
            let other = CheckpointSigningKey::from_bytes(&[0x46; 32]).verifying_key_b64();
            assert!(verify_repair_link(&link, &signed, &other).is_err());
        }
    }
}
