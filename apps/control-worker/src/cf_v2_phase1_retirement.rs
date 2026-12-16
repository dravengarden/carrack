//! Exact-attempt temporary-copy retirement, separately fenced from 0124 and
//! legacy GC. Neither Google nor V1 deletion is representable in this module.

use carrack_cf_data_plane::attempt_grant::SinkScrubMode;
use futures_util::{
    StreamExt as _,
    future::{Either, select},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::future::Future;
use std::time::Duration;
use worker::d1::{D1Database, D1PreparedStatement};
use worker::{
    Bucket, Conditional, Delay, Env, Fetch, Headers, Method, Request, RequestInit, RequestRedirect,
    Response, Result,
};

use crate::cf_v2_phase1_common::{self as phase1, Buckets, CANARY_ID, DAY_MS, Mutation, Presence};
use crate::cf_v2_phase1_scrub::{self as scrub, ScrubReply};
use crate::cf_v2_rollout_budget::{self as budget, Charge, RolloutMeters};
use crate::d1_compat::{batch_changes, run_changes};
use crate::dataset_policy_support::{
    json_response, sha256_hex, valid_audit_reason, value_opt_string, value_string, value_u64,
};
use crate::http::error_response;

const FENCE_KEY: &str = "control/v2-fence.json";
const ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const DRAIN_MS: u64 = 660_000;
const LOCK_MS: u64 = 120_000;
/// Bounded lease TTL leaving 30 s of Worker-to-D1 clock-skew headroom below
/// `v2_temp_lock_bounded`'s 120 s D1 trigger ceiling while preserving `LOCK_MS`
/// as the 120 s minimum-free drain requirement.
const LOCK_LEASE_MS: u64 = 90_000;
const MIN_WAVE_TOKEN_MS: u64 = 3_000_000;
const MAX_WAVE_COPIES: u64 = 4;

async fn bounded<T>(future: impl Future<Output = Result<T>>) -> Result<T> {
    match select(
        Box::pin(future),
        Box::pin(Delay::from(Duration::from_secs(5))),
    )
    .await
    {
        Either::Left((r, _)) => r,
        Either::Right(((), _)) => Err(phase1::invalid(
            "Phase 1 retirement operation exceeded five seconds",
        )),
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[expect(
    clippy::struct_field_names,
    reason = "external fence wire fields are frozen"
)]
struct Fence {
    state: String,
    epoch: u64,
    fence_seq: u64,
    chain_hash: String,
}

impl Fence {
    fn valid(&self) -> bool {
        matches!(self.state.as_str(), "armed" | "disarmed")
            && self.epoch > 0
            && phase1::digest(&self.chain_hash)
            && (self.fence_seq != 0 || self.chain_hash == ZERO)
    }
}

#[derive(Clone, Serialize)]
struct LiveFence {
    #[serde(flatten)]
    contents: Fence,
    etag: String,
}

fn ciphertext_bucket(env: &Env) -> Result<Bucket> {
    Buckets::load(env)?;
    env.bucket("V2_CIPHERTEXT_R2")
}

fn payload_bucket(env: &Env, name: &str) -> Result<Bucket> {
    let buckets = Buckets::load(env)?;
    if name == buckets.ciphertext {
        env.bucket("V2_CIPHERTEXT_R2")
    } else if name == buckets.staging {
        env.bucket("V2_STAGING_R2")
    } else {
        Err(phase1::invalid("Refusing non-Phase 1 R2 bucket"))
    }
}

async fn read_fence(env: &Env) -> Result<Option<LiveFence>> {
    let bucket = ciphertext_bucket(env)?;
    bounded(async {
        let Some(obj) = bucket.get(FENCE_KEY).execute().await? else {
            return Ok(None);
        };
        if obj.size() > 4096 {
            return Err(phase1::invalid(
                "External fence exceeds bounded document size",
            ));
        }
        let etag = obj.etag();
        let body = obj
            .body()
            .ok_or_else(|| phase1::invalid("External fence body absent"))?
            .bytes()
            .await?;
        let contents: Fence = serde_json::from_slice(&body)?;
        if !contents.valid() || etag.is_empty() {
            return Err(phase1::invalid("External fence is invalid"));
        }
        Ok(Some(LiveFence { contents, etag }))
    })
    .await
}

async fn put_fence(
    env: &Env,
    fence: &Fence,
    expected_etag: Option<&str>,
) -> Result<Option<LiveFence>> {
    let condition = if let Some(etag) = expected_etag {
        Conditional {
            etag_matches: Some(etag.to_owned()),
            ..Default::default()
        }
    } else {
        Conditional {
            etag_does_not_match: Some("*".to_owned()),
            ..Default::default()
        }
    };
    let bucket = ciphertext_bucket(env)?;
    let bytes = serde_json::to_vec(fence)?;
    let result = bounded(bucket.put(FENCE_KEY, bytes).only_if(condition).execute()).await?;
    Ok(result.map(|obj| LiveFence {
        contents: fence.clone(),
        etag: obj.etag(),
    }))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct LogHead {
    fence_seq: u64,
    chain_hash: String,
    prev_chain: String,
    decision_digest_hex: String,
    event_kind: String,
}
impl Default for LogHead {
    fn default() -> Self {
        Self {
            fence_seq: 0,
            chain_hash: ZERO.to_owned(),
            prev_chain: ZERO.to_owned(),
            decision_digest_hex: ZERO.to_owned(),
            event_kind: "delete_start".to_owned(),
        }
    }
}

async fn log_head(db: &D1Database) -> Result<LogHead> {
    Ok(bounded(db.prepare("SELECT fence_seq,chain_hash,prev_chain,decision_digest_hex,event_kind FROM v2_temp_retirement_fence_log ORDER BY fence_seq DESC LIMIT 1")
        .first::<LogHead>(None)).await?.unwrap_or_default())
}

fn chain_hash(prev: &str, decision: &str) -> Result<String> {
    if !phase1::digest(prev) || !phase1::digest(decision) {
        return Err(phase1::invalid("Invalid retirement chain digest"));
    }
    let mut bytes = hex::decode(prev).map_err(|_| phase1::invalid("Invalid chain head"))?;
    bytes.extend(hex::decode(decision).map_err(|_| phase1::invalid("Invalid decision digest"))?);
    Ok(sha256_hex(bytes))
}

#[derive(Clone, Copy, Eq, PartialEq, Debug)]
enum Reconciliation {
    Exact,
    PendingAppend,
    Conflict,
}

fn reconciliation(fence: &Fence, head: &LogHead, at_fence: Option<&str>) -> Reconciliation {
    if at_fence != Some(fence.chain_hash.as_str()) {
        return Reconciliation::Conflict;
    }
    if head.fence_seq == fence.fence_seq && head.chain_hash == fence.chain_hash {
        return Reconciliation::Exact;
    }
    if head.fence_seq == fence.fence_seq.saturating_add(1)
        && head.prev_chain == fence.chain_hash
        && chain_hash(&head.prev_chain, &head.decision_digest_hex)
            .ok()
            .as_ref()
            == Some(&head.chain_hash)
    {
        return Reconciliation::PendingAppend;
    }
    Reconciliation::Conflict
}

async fn log_reconciliation(db: &D1Database, fence: &Fence) -> Result<(LogHead, Reconciliation)> {
    let head = log_head(db).await?;
    let at_fence = if fence.fence_seq == 0 {
        Some(ZERO.to_owned())
    } else {
        bounded(
            db.prepare("SELECT chain_hash FROM v2_temp_retirement_fence_log WHERE fence_seq=?1")
                .bind(&[value_u64(fence.fence_seq)?])?
                .first::<String>(Some("chain_hash")),
        )
        .await?
    };
    let check = reconciliation(fence, &head, at_fence.as_deref());
    Ok((head, check))
}

#[derive(Deserialize, Serialize)]
struct Authority {
    epoch: u64,
    nonce_sha256_hex: String,
}

async fn authority(db: &D1Database) -> Result<Option<Authority>> {
    bounded(
        db.prepare(
            "SELECT epoch,nonce_sha256_hex FROM v2_temp_retirement_authority WHERE singleton=1",
        )
        .first(None),
    )
    .await
}

fn configured_epoch_nonce(env: &Env) -> Option<Authority> {
    let epoch = env
        .var("CARRACK_V2_TEMP_RETIREMENT_EPOCH")
        .ok()?
        .to_string()
        .parse::<u64>()
        .ok()?;
    let nonce = env
        .secret("CARRACK_V2_TEMP_RETIREMENT_NONCE")
        .ok()?
        .to_string();
    (epoch > 0 && nonce.len() >= 32).then(|| Authority {
        epoch,
        nonce_sha256_hex: sha256_hex(nonce),
    })
}

fn allowlist(env: &Env) -> Option<Vec<String>> {
    let raw = env
        .var("CARRACK_V2_TEMP_RETIREMENT_DATASETS")
        .ok()?
        .to_string();
    let ids: Vec<String> = serde_json::from_str(&raw).ok()?;
    (ids.is_empty() || ids == [CANARY_ID]).then_some(ids)
}

fn legacy_gc_disabled(env: &Env) -> bool {
    env.var("CARRACK_V2_GC_EXTERNAL_ENABLED")
        .is_ok_and(|v| v.to_string() == "false")
}

async fn armed_authority(env: &Env, db: &D1Database) -> Result<Option<Authority>> {
    if allowlist(env).as_deref() != Some(&[CANARY_ID.to_owned()])
        || !phase1::enabled(env, CANARY_ID)
    {
        return Ok(None);
    }
    let Some(config) = configured_epoch_nonce(env) else {
        return Ok(None);
    };
    Ok(authority(db)
        .await?
        .filter(|a| a.epoch == config.epoch && a.nonce_sha256_hex == config.nonce_sha256_hex))
}

#[derive(Deserialize, Serialize)]
struct LockRow {
    lease_id: Option<String>,
    lease_expires_at_ms: u64,
    free_since_ms: u64,
}

impl LockRow {
    fn free_for_ms(&self, now: u64) -> u64 {
        now.saturating_sub(if self.lease_id.is_some() {
            self.lease_expires_at_ms
        } else {
            self.free_since_ms
        })
    }
}
async fn lock_row(db: &D1Database) -> Result<LockRow> {
    bounded(db.prepare("SELECT lease_id,lease_expires_at_ms,free_since_ms FROM v2_temp_retirement_executor_lock WHERE singleton=1")
        .first::<LockRow>(None)).await?.ok_or_else(||phase1::invalid("Retirement lock missing"))
}

struct Lock {
    id: String,
    expires: u64,
}

impl Lock {
    async fn acquire(db: &D1Database, now: u64) -> Result<Option<Self>> {
        Self::acquire_after_free(db, now, 0).await
    }
    async fn acquire_after_free(
        db: &D1Database,
        now: u64,
        minimum_free_ms: u64,
    ) -> Result<Option<Self>> {
        let id = phase1::random_operation_id("retire-lock")?;
        let expires = now.saturating_add(LOCK_LEASE_MS);
        let threshold = now.saturating_sub(minimum_free_ms);
        let changes = bounded(run_changes(
            &db.prepare(
                "UPDATE v2_temp_retirement_executor_lock
            SET lease_id=?1,lease_expires_at_ms=?2,free_since_ms=0
            WHERE singleton=1 AND ((lease_id IS NULL AND free_since_ms<=?3)
                OR (lease_id IS NOT NULL AND lease_expires_at_ms<=MIN(?3, CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))))",
            )
            .bind(&[
                value_string(&id),
                value_u64(expires)?,
                value_u64(threshold)?,
            ])?,
        ))
        .await?;
        Ok((changes == 1).then_some(Self { id, expires }))
    }
    async fn held(&self, db: &D1Database) -> Result<bool> {
        let now = worker::Date::now().as_millis();
        if self.expires <= now.saturating_add(5_000) {
            return Ok(false);
        }
        let row = lock_row(db).await?;
        Ok(row.lease_id.as_deref() == Some(&self.id)
            && row.lease_expires_at_ms == self.expires
            && self.expires > worker::Date::now().as_millis().saturating_add(5_000))
    }
    async fn release(self, db: &D1Database) -> Result<()> {
        bounded(run_changes(&db.prepare("UPDATE v2_temp_retirement_executor_lock
            SET lease_id=NULL,lease_expires_at_ms=0,free_since_ms=MAX(free_since_ms,?2) WHERE singleton=1 AND lease_id=?1")
            .bind(&[value_string(&self.id),value_u64(worker::Date::now().as_millis())?])?)).await?;
        Ok(())
    }
}

#[derive(Clone, Deserialize)]
struct FenceTransition {
    transition_id: String,
    request_sha256_hex: String,
    kind: String,
    from_epoch: u64,
    to_epoch: u64,
    to_nonce_sha256_hex: String,
    prior_fence_json: String,
    prior_etag: String,
    target_fence_json: String,
    target_fence_seq: u64,
    target_chain_hash: String,
    audit_reason: String,
    completed_at_ms: Option<u64>,
}
const TRANSITION_FIELDS:&str="transition_id,request_sha256_hex,kind,from_epoch,to_epoch,to_nonce_sha256_hex,
    prior_fence_json,prior_etag,target_fence_json,target_fence_seq,target_chain_hash,audit_reason,completed_at_ms";
async fn pending_transition(db: &D1Database) -> Result<Option<FenceTransition>> {
    bounded(db.prepare(format!("SELECT {TRANSITION_FIELDS} FROM v2_temp_fence_transitions WHERE completed_at_ms IS NULL")).first(None)).await
}
async fn find_transition(db: &D1Database, id: &str) -> Result<Option<FenceTransition>> {
    bounded(
        db.prepare(format!(
            "SELECT {TRANSITION_FIELDS} FROM v2_temp_fence_transitions WHERE transition_id=?1"
        ))
        .bind(&[value_string(id)])?
        .first(None),
    )
    .await
}

#[expect(
    clippy::too_many_arguments,
    reason = "exact audited transition binds request, old external CAS identity, D1 head and new authority"
)]
fn transition_insert(
    db: &D1Database,
    m: &Mutation,
    lock: &Lock,
    kind: &str,
    prior: &LiveFence,
    target: &Fence,
    config: &Authority,
    reason: &str,
    now: u64,
) -> Result<D1PreparedStatement> {
    let id = m.identity();
    let prior_json = serde_json::to_string(&prior.contents)?;
    let target_json = serde_json::to_string(target)?;
    db.prepare("INSERT INTO v2_temp_fence_transitions(transition_id,request_sha256_hex,kind,from_epoch,to_epoch,to_nonce_sha256_hex,
        prior_fence_json,prior_etag,target_fence_json,target_fence_seq,target_chain_hash,created_at_ms,audit_reason,created_lease_id)
        VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)")
        .bind(&[value_string(&id),value_string(m.request_hash()),value_string(kind),value_u64(prior.contents.epoch)?,value_u64(target.epoch)?,
            value_string(&config.nonce_sha256_hex),value_string(&prior_json),value_string(&prior.etag),value_string(&target_json),
            value_u64(target.fence_seq)?,value_string(&target.chain_hash),value_u64(now)?,value_string(reason),value_string(&lock.id)])
}

#[expect(
    clippy::too_many_arguments,
    reason = "exact audited transition binds both external states and the current authority"
)]
async fn persist_transition(
    db: &D1Database,
    m: &Mutation,
    lock: &Lock,
    kind: &str,
    prior: &LiveFence,
    target: &Fence,
    config: &Authority,
    reason: &str,
    now: u64,
) -> Result<FenceTransition> {
    bounded(run_changes(&transition_insert(
        db, m, lock, kind, prior, target, config, reason, now,
    )?))
    .await?;
    find_transition(db, &m.identity())
        .await?
        .ok_or_else(|| phase1::invalid("Fence transition intent not recorded"))
}

impl FenceTransition {
    fn response(&self, live: &LiveFence) -> Result<Value> {
        let prior: Fence = serde_json::from_str(&self.prior_fence_json)?;
        Ok(
            json!({"transition_id":self.transition_id,"prior":prior,"fence":live,
            "enabled_datasets":[],"requires_config_disable_and_reconciliation":self.kind=="disarm"}),
        )
    }

    async fn completed_response(&self, db: &D1Database, live: &LiveFence) -> Result<Option<Value>> {
        if self.kind != "abandon_started" {
            return Ok(Some(self.response(live)?));
        }
        // Return the immutable, already recorded disposition, not a new
        // authority over an object that may have a new retirement cycle.
        let response=db.prepare("SELECT json_extract(detail_json,'$.disposition') AS disposition FROM audit_events WHERE audit_event_id=?1")
            .bind(&[value_string(&format!("audit_v2_fence_transition_{}",self.transition_id))])?
            .first::<String>(Some("disposition")).await?;
        response
            .map(|v| serde_json::from_str(&v).map_err(Into::into))
            .transpose()
    }
}

// The only effects of transition recovery are one exact CAS and audited D1
// completion. No physical deletion is reachable, and a pending transition
// blocks all normal retirement work even after an isolate crash.
async fn finish_transition(
    env: &Env,
    db: &D1Database,
    lock: &Lock,
    transition: &FenceTransition,
) -> Result<Option<Value>> {
    let prior: Fence = serde_json::from_str(&transition.prior_fence_json)?;
    let target: Fence = serde_json::from_str(&transition.target_fence_json)?;
    let Some(live) = read_fence(env).await? else {
        return Ok(None);
    };
    if transition.completed_at_ms.is_some() {
        return if live.contents == target {
            transition.completed_response(db, &live).await
        } else {
            Ok(None)
        };
    }
    let head = log_head(db).await?;
    let Some(auth) = authority(db).await? else {
        return Ok(None);
    };
    if !lock.held(db).await?
        || auth.epoch != transition.from_epoch
        || head.fence_seq != transition.target_fence_seq
        || head.chain_hash != transition.target_chain_hash
        || target.fence_seq != head.fence_seq
        || target.chain_hash != head.chain_hash
    {
        return Ok(None);
    }
    if transition.kind == "rearm" {
        if allowlist(env) != Some(Vec::new())
            || !configured_epoch_nonce(env).is_some_and(|c| {
                c.epoch == transition.to_epoch
                    && c.nonce_sha256_hex == transition.to_nonce_sha256_hex
            })
        {
            return Ok(None);
        }
    } else if auth.nonce_sha256_hex != transition.to_nonce_sha256_hex {
        return Ok(None);
    }
    if live.contents != target && (live.contents != prior || live.etag != transition.prior_etag) {
        fence_hold(
            db,
            "External fence is neither exact durable transition predecessor nor target",
            worker::Date::now().as_millis(),
        )
        .await?;
        return Ok(None);
    }
    let abandonment = if transition.kind == "abandon_started" {
        if allowlist(env) != Some(Vec::new())
            || prior.state != "disarmed"
            || target.state != "disarmed"
            || !legacy_gc_disabled(env)
        {
            return Ok(None);
        }
        let Some(disposition) = abandonment_disposition(env, db, lock, transition).await? else {
            return Ok(None);
        };
        Some(disposition)
    } else {
        None
    };
    let written = if live.contents == target {
        live
    } else if live.contents == prior && live.etag == transition.prior_etag && lock.held(db).await? {
        let Some(written) = put_fence(env, &target, Some(&live.etag)).await? else {
            return Ok(None);
        };
        written
    } else {
        return Ok(None);
    };
    if !lock.held(db).await? {
        return Ok(None);
    }
    let now = worker::Date::now().as_millis();
    let mut writes = Vec::new();
    if transition.kind == "rearm" {
        writes.push(db.prepare("UPDATE v2_temp_retirement_authority SET epoch=CASE WHEN epoch=?5 THEN ?1 ELSE 0 END,
            nonce_sha256_hex=?2,updated_at_ms=?3,audit_reason=?4 WHERE singleton=1")
            .bind(&[value_u64(transition.to_epoch)?,value_string(&transition.to_nonce_sha256_hex),value_u64(now)?,
                value_string(&transition.audit_reason),value_u64(transition.from_epoch)?])?);
    }
    let mut response = transition.response(&written)?;
    if let Some(disposition) = abandonment {
        response["abandonment"] = disposition;
    }
    writes.push(db.prepare("UPDATE v2_temp_fence_transitions SET completed_at_ms=?2,completed_etag=?3,completed_lease_id=?4 WHERE transition_id=?1")
        .bind(&[value_string(&transition.transition_id),value_u64(now)?,value_string(&written.etag),value_string(&lock.id)])?);
    writes.push(db.prepare("INSERT INTO audit_events(audit_event_id,actor,action,resource_kind,resource_id,detail_json,created_at_ms)
        VALUES(?1,'control-api-token',?2,'v2_phase1','canary-v2-google-001',?3,?4)")
        .bind(&[value_string(&format!("audit_v2_fence_transition_{}",transition.transition_id)),value_string(&format!("v2_temp_fence_{}",transition.kind)),
            value_string(&serde_json::to_string(&json!({"audit_reason":transition.audit_reason,"disposition":response}))?),value_u64(now)?])?);
    bounded(batch_changes(db, writes)).await?;
    Ok(Some(response))
}

// A one-entry D1 append ahead of a DISARMED live fence is acknowledged
// without ever making the fence armed or dispatching a DELETE.
async fn reconcile_disarmed(
    env: &Env,
    db: &D1Database,
    lock: &Lock,
    live: LiveFence,
) -> Result<Option<LiveFence>> {
    if live.contents.state != "disarmed" || !lock.held(db).await? {
        return Ok(None);
    }
    let (head, relation) = log_reconciliation(db, &live.contents).await?;
    match relation {
        Reconciliation::Exact => Ok(Some(live)),
        Reconciliation::PendingAppend => {
            if head.event_kind != "delete_start" {
                // A retain outcome has its own durable transition. Never
                // acknowledge an orphan abandonment as a normal start.
                return Ok(None);
            }
            let target = Fence {
                state: "disarmed".into(),
                epoch: live.contents.epoch,
                fence_seq: head.fence_seq,
                chain_hash: head.chain_hash,
            };
            if !lock.held(db).await? {
                return Ok(None);
            }
            put_fence(env, &target, Some(&live.etag)).await
        }
        Reconciliation::Conflict => Ok(None),
    }
}

async fn resume_request(
    env: &Env,
    db: &D1Database,
    lock: &Lock,
    m: &Mutation,
    kind: &str,
) -> Result<Option<Response>> {
    let Some(transition) = find_transition(db, &m.identity()).await? else {
        if pending_transition(db).await?.is_some() {
            return Ok(Some(error_response(
                "fence_transition_pending",
                "Complete the durable pending transition using status:reconcile",
                409,
            )?));
        }
        return Ok(None);
    };
    if transition.kind != kind || transition.request_sha256_hex != m.request_hash() {
        return Ok(Some(error_response(
            "fence_transition_conflict",
            "Idempotency-Key binds a different fence transition",
            409,
        )?));
    }
    let response = finish_transition(env, db, lock, &transition).await?;
    Ok(Some(if let Some(value) = response {
        json_response(&value, 200)?
    } else {
        error_response(
            "fence_transition_conflict",
            "Exact durable transition cannot be reconciled with live state",
            409,
        )?
    }))
}

async fn fence_hold(db: &D1Database, reason: &str, now: u64) -> Result<()> {
    budget::open_hold(
        db,
        "retirement_fence",
        Some(CANARY_ID),
        reason,
        "control-retirement",
        now,
    )
    .await?;
    Ok(())
}

async fn fence_held(db: &D1Database) -> Result<bool> {
    Ok(bounded(db.prepare("SELECT 1 AS allowed FROM v2_admission_holds WHERE kind='retirement_fence' AND cleared_at_ms IS NULL LIMIT 1")
        .first::<Presence>(None)).await?.is_some())
}

async fn reconcile_armed(
    env: &Env,
    db: &D1Database,
    config: &Authority,
    lock: &Lock,
) -> Result<Option<LiveFence>> {
    if !lock.held(db).await? || fence_held(db).await? || pending_transition(db).await?.is_some() {
        return Ok(None);
    }
    let Some(live) = read_fence(env).await? else {
        fence_hold(
            db,
            "Armed retirement requires an existing external fence",
            worker::Date::now().as_millis(),
        )
        .await?;
        return Ok(None);
    };
    if live.contents.state != "armed" {
        return Ok(None);
    }
    if live.contents.epoch != config.epoch {
        fence_hold(
            db,
            "External retirement fence epoch mismatch",
            worker::Date::now().as_millis(),
        )
        .await?;
        return Ok(None);
    }
    let (head, relation) = log_reconciliation(db, &live.contents).await?;
    match relation {
        Reconciliation::Exact => Ok(Some(live)),
        Reconciliation::PendingAppend => {
            if head.event_kind != "delete_start" {
                fence_hold(
                    db,
                    "Abandonment append requires its exact disarmed transition",
                    worker::Date::now().as_millis(),
                )
                .await?;
                return Ok(None);
            }
            if !lock.held(db).await? {
                return Ok(None);
            }
            let new = Fence {
                state: "armed".to_owned(),
                epoch: config.epoch,
                fence_seq: head.fence_seq,
                chain_hash: head.chain_hash,
            };
            put_fence(env, &new, Some(&live.etag)).await
        }
        Reconciliation::Conflict => {
            fence_hold(
                db,
                "External fence and D1 log disagree or have rewound",
                worker::Date::now().as_millis(),
            )
            .await?;
            Ok(None)
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Retirement {
    attempt_id: String,
    dataset_id: String,
    generation_seq: u64,
    ordinal: String,
    class: String,
    bucket: String,
    physical_key: String,
    incarnation_id: String,
    r2_etag: Option<String>,
    encoded_bytes: u64,
    hold_epoch: Option<u64>,
    policy_epoch: Option<u64>,
    decision_digest_hex: Option<String>,
    fence_seq: Option<u64>,
    state: String,
    retire_committed_at_ms: Option<u64>,
    token_grant_revision: Option<u64>,
    token_expires_at_ms: Option<u64>,
    token_observed_at_ms: Option<u64>,
    late_write_window_ends_at_ms: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AbandonmentEvidence {
    schema: String,
    outcome: String,
    transition_id: String,
    attempt_id: String,
    dataset_id: String,
    generation_seq: u64,
    class: String,
    bucket: String,
    physical_key: String,
    incarnation_id: String,
    head: R2Identity,
    started_decision_digest_hex: String,
    started_fence_seq: u64,
    token_grant_revision: Option<u64>,
    token_expires_at_ms: Option<u64>,
    token_observed_at_ms: Option<u64>,
    observed_at_ms: u64,
    audit_reason: String,
}

impl AbandonmentEvidence {
    fn matches(&self, buckets: &Buckets, row: &Retirement, transition: &FenceTransition) -> bool {
        self.schema == "carrack-v2-temp-retirement-abandon/v1"
            && self.outcome == "retain"
            && self.transition_id == transition.transition_id
            && self.audit_reason == transition.audit_reason
            && self.attempt_id == row.attempt_id
            && self.dataset_id == row.dataset_id
            && self.generation_seq == row.generation_seq
            && self.class == row.class
            && self.bucket == row.bucket
            && self.physical_key == row.physical_key
            && self.incarnation_id == row.incarnation_id
            && row.fence_seq == Some(self.started_fence_seq)
            && row.decision_digest_hex.as_deref() == Some(self.started_decision_digest_hex.as_str())
            && row.token_grant_revision == self.token_grant_revision
            && row.token_expires_at_ms == self.token_expires_at_ms
            && row.token_observed_at_ms == self.token_observed_at_ms
            && identity_matches(row, Some(&self.head))
            && canonical_key(buckets, row)
    }
}

async fn exact_started(
    db: &D1Database,
    attempt: &str,
    decision: &str,
    seq: u64,
) -> Result<Option<Retirement>> {
    bounded(db.prepare("SELECT r.*,a.late_write_window_ends_at_ms FROM v2_temp_copy_retirements r JOIN v2_write_attempts a USING(attempt_id)
        WHERE r.attempt_id=?1 AND r.decision_digest_hex=?2 AND r.fence_seq=?3 AND r.state IN ('delete_started','absent_confirmed')")
        .bind(&[value_string(attempt),value_string(decision),value_u64(seq)?])?.first(None)).await
}

#[derive(Deserialize)]
struct AbandonLog {
    attempt_id: String,
    abandoned_start_seq: u64,
    decision_digest_hex: String,
    prev_chain: String,
    chain_hash: String,
    abandonment_json: String,
}

// Re-check the retained identity on recovery as well as before recording
// intent. A subsequently absent object is reconciled with the original
// absence guard; a changed/unknown object never enables a new decision.
async fn abandonment_disposition(
    env: &Env,
    db: &D1Database,
    lock: &Lock,
    transition: &FenceTransition,
) -> Result<Option<Value>> {
    let Some(log) = bounded(db.prepare("SELECT attempt_id,abandoned_start_seq,decision_digest_hex,prev_chain,chain_hash,abandonment_json
        FROM v2_temp_retirement_fence_log WHERE fence_seq=?1 AND event_kind='abandon_started'")
        .bind(&[value_u64(transition.target_fence_seq)?])?.first::<AbandonLog>(None)).await? else {
            return Ok(None);
        };
    let evidence: AbandonmentEvidence = serde_json::from_str(&log.abandonment_json)?;
    if sha256_hex(log.abandonment_json.as_bytes()) != log.decision_digest_hex
        || chain_hash(&log.prev_chain, &log.decision_digest_hex)? != log.chain_hash
        || log.chain_hash != transition.target_chain_hash
        || log.attempt_id != evidence.attempt_id
        || log.abandoned_start_seq != evidence.started_fence_seq
    {
        return Ok(None);
    }
    let Some(row) = exact_started(
        db,
        &log.attempt_id,
        &evidence.started_decision_digest_hex,
        log.abandoned_start_seq,
    )
    .await?
    else {
        return Ok(None);
    };
    if !evidence.matches(&Buckets::load(env)?, &row, transition) || !lock.held(db).await? {
        return Ok(None);
    }
    let outcome = if row.state == "absent_confirmed" {
        "absent_confirmed"
    } else {
        let head = head_payload(env, &row).await?;
        if head.is_none() {
            if !confirm_absence(env, db, lock, &row).await? {
                return Ok(None);
            }
            "absent_confirmed"
        } else if identity_matches(&row, head.as_ref()) {
            "retained"
        } else {
            fence_hold(
                db,
                "Abandonment recovery found a changed started-copy identity; retaining object",
                worker::Date::now().as_millis(),
            )
            .await?;
            return Ok(None);
        }
    };
    Ok(Some(json!({"attempt_id":row.attempt_id,"outcome":outcome,
        "started_fence_seq":evidence.started_fence_seq,
        "started_decision_digest_hex":evidence.started_decision_digest_hex,
        "abandonment_fence_seq":transition.target_fence_seq,
        "abandonment_digest_hex":log.decision_digest_hex,"deleted":0})))
}

fn canonical_key(buckets: &Buckets, row: &Retirement) -> bool {
    if row.dataset_id != CANARY_ID || row.generation_seq != 1 {
        return false;
    }
    if row.bucket == buckets.staging && matches!(row.class.as_str(), "staging" | "dead_orphan") {
        let Some(tail) = row
            .physical_key
            .strip_prefix("v2/datasets/canary-v2-google-001/ingest/hawk/")
        else {
            return false;
        };
        let parts: Vec<_> = tail.split('/').collect();
        if let [executor_generation, "attempts", attempt, name] = parts.as_slice() {
            return *attempt == row.attempt_id
                && executor_generation
                    .parse::<u64>()
                    .ok()
                    .and_then(|g| {
                        carrack_backup_pack::v2_dataset_staging_attempt_key(
                            None, CANARY_ID, "hawk", g, attempt, name,
                        )
                        .ok()
                    })
                    .as_deref()
                    == Some(&row.physical_key);
        }
    }
    if row.bucket == buckets.ciphertext
        && matches!(row.class.as_str(), "ciphertext" | "dead_orphan")
    {
        let Some(tail) = row
            .physical_key
            .strip_prefix("v2/datasets/canary-v2-google-001/packs/attempts/")
        else {
            return false;
        };
        let parts: Vec<_> = tail.split('/').collect();
        if let [attempt, name] = parts.as_slice() {
            return *attempt == row.attempt_id
                && name
                    .strip_suffix(".carrenc1")
                    .and_then(|upload| {
                        carrack_backup_pack::v2_dataset_ciphertext_attempt_key(
                            None, CANARY_ID, attempt, upload,
                        )
                        .ok()
                    })
                    .as_deref()
                    == Some(&row.physical_key);
        }
    }
    false
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
struct R2Identity {
    etag: String,
    bytes: u64,
}

async fn head_payload(env: &Env, row: &Retirement) -> Result<Option<R2Identity>> {
    if !canonical_key(&Buckets::load(env)?, row) {
        return Err(phase1::invalid("Noncanonical retirement payload key"));
    }
    let bucket = payload_bucket(env, &row.bucket)?;
    let object = bounded(bucket.head(&row.physical_key)).await?;
    Ok(object.map(|o| R2Identity {
        etag: o.etag(),
        bytes: o.size(),
    }))
}

fn identity_matches(row: &Retirement, head: Option<&R2Identity>) -> bool {
    match (row.r2_etag.as_deref(), head) {
        (Some(etag), Some(h)) => etag == h.etag && row.encoded_bytes == h.bytes,
        (None, None) => row.class == "dead_orphan",
        _ => false,
    }
}

#[derive(Deserialize)]
struct Eligibility {
    base_eligible: u8,
    dead_eligible: u8,
    published_eligible: u8,
    stage_order_ready: u8,
    lookup_after_drain: u8,
    token_live: u8,
    lookup_token_live: u8,
}

impl Eligibility {
    fn eligible(&self) -> bool {
        self.base_eligible == 1
            && self.stage_order_ready == 1
            && (self.dead_eligible == 1 || self.published_eligible == 1)
    }
    fn ready_to_start(&self) -> bool {
        self.eligible()
            && (self.dead_eligible == 1 || (self.lookup_after_drain == 1 && self.token_live == 1))
    }
}

// The early mode is deliberately not selectable by an environment flag or
// a Phase 1 route. Its typed evidence predicate is compiled and tested, but
// the D1 retirement transition guard also requires recovery-proven eligibility.
#[derive(Clone, Debug)]
#[allow(
    dead_code,
    reason = "Phase 2 immutable source-pin admission is not authorized"
)]
struct ImmutableSourcePin {
    plan_binding_digest_hex: String,
    plaintext_sha256_hex: String,
    plaintext_bytes: u64,
    immutable_locator_digest_hex: String,
    retained_until_commit_and_drills: bool,
}

#[allow(dead_code, reason = "Phase 1 hard-selects recovery-proven retirement")]
fn after_sink_copy_verified(
    common_eligible: bool,
    exact_sink_copy_verified: bool,
    plan: &phase1::ObjectPlanRow,
    source: Option<&ImmutableSourcePin>,
) -> bool {
    common_eligible
        && exact_sink_copy_verified
        && source.is_some_and(|pin| {
            pin.plan_binding_digest_hex == plan.plan_binding_digest_hex
                && pin.plaintext_sha256_hex == plan.plaintext_sha256_hex
                && pin.plaintext_bytes == plan.plaintext_bytes
                && phase1::digest(&pin.immutable_locator_digest_hex)
                && pin.retained_until_commit_and_drills
        })
}

async fn eligibility(db: &D1Database, attempt: &str) -> Result<Option<Eligibility>> {
    bounded(db.prepare("SELECT base_eligible,dead_eligible,published_eligible,stage_order_ready,lookup_after_drain,token_live,lookup_token_live FROM v2_temp_retirement_eligibility WHERE attempt_id=?1")
        .bind(&[value_string(attempt)])?.first(None)).await
}

#[derive(Deserialize, Serialize)]
struct Epochs {
    hold_epoch: u64,
    policy_epoch: u64,
}

async fn epochs(db: &D1Database) -> Result<Epochs> {
    bounded(
        db.prepare("SELECT hold_epoch,policy_epoch FROM control_hold_state WHERE singleton=1")
            .first(None),
    )
    .await?
    .ok_or_else(|| phase1::invalid("Retirement epoch state missing"))
}

#[derive(Deserialize, Serialize)]
struct TokenReadiness {
    account_id: String,
    sink_id: String,
    grant_id: String,
    endpoint_generation: String,
    drive_id: String,
    root_folder_id: String,
    grant_revision: u64,
    access_expires_at_ms: u64,
    observed_at_ms: u64,
    has_access_token: bool,
    activity_busy: bool,
}

impl TokenReadiness {
    fn ready(&self, now: u64) -> bool {
        self.account_id == phase1::ACCOUNT_ID
            && self.sink_id == phase1::SINK_ID
            && self.grant_id == phase1::GRANT_ID
            && self.endpoint_generation == phase1::ENDPOINT
            && self.drive_id == "my_drive"
            && !self.root_folder_id.is_empty()
            && self.has_access_token
            && !self.activity_busy
            && self.grant_revision > 0
            && self.observed_at_ms.abs_diff(now) <= 15_000
            && self.access_expires_at_ms >= now.saturating_add(MIN_WAVE_TOKEN_MS)
    }
}

async fn token_readiness(env: &Env, db: &D1Database, now: u64) -> Result<Option<TokenReadiness>> {
    let (Ok(token), Ok(service)) = (
        env.secret("BYTE_MOVER_API_TOKEN"),
        env.service("V2_BYTE_MOVER"),
    ) else {
        return Ok(None);
    };
    let charge = budget::operation_statement(
        db,
        1,
        &phase1::random_operation_id("retirement-token-observation")?,
        &Charge::operation(RolloutMeters {
            worker_requests: 1,
            do_requests: 1,
            worker_cpu_ms: 100,
            d1_rows_read: 16,
            d1_rows_written: 1,
            do_rows_read: 4,
            do_duration_gb_ms: 2_000,
            ..Default::default()
        })?,
        now,
    )?;
    bounded(run_changes(&charge)).await?;
    let headers = Headers::new();
    headers.set("authorization", &format!("Bearer {token}"))?;
    let mut init = RequestInit::new();
    init.with_method(Method::Get).with_headers(headers);
    let request = Request::new_with_init(
        "https://byte-mover.internal/api/v1/byte-mover/canary-retirement-readiness",
        &init,
    )?;
    let observed = bounded(async {
        let mut response = service.fetch_request(request).await?;
        if response.status_code() != 200 {
            return Ok(None);
        }
        Ok(Some(response.json::<TokenReadiness>().await?))
    })
    .await;
    let Ok(Some(readiness)) = observed else {
        return Ok(None);
    };
    if !readiness.ready(now) {
        return Ok(None);
    }
    let exact=db.prepare("SELECT 1 AS allowed FROM credential_health h JOIN v2_archive_sink_inventory s
        ON s.sink_id=h.sink_id AND s.account_id=h.account_id AND s.endpoint_generation=h.endpoint_generation
        WHERE h.grant_id='gdrive-grant-1' AND h.sink_id='gdrive-canary' AND h.account_id='gdrive-acct-1'
        AND h.endpoint_generation='gdrive-canary-eg1' AND h.grant_revision=?1 AND json_extract(s.tags_json,'$.cf_root_folder_id')=?2
        AND EXISTS(SELECT 1 FROM v2_phase1_health WHERE sink_healthy=1)
        AND NOT EXISTS(SELECT 1 FROM credential_refresh_interlocks r WHERE r.sink_id=s.sink_id AND r.cleared_at_ms IS NULL)")
        .bind(&[value_u64(readiness.grant_revision)?,value_string(&readiness.root_folder_id)])?
        .first::<Presence>(None).await?.is_some();
    Ok(exact.then_some(readiness))
}

async fn commit_candidate(
    db: &D1Database,
    row: &Retirement,
    now: u64,
    token: Option<&TokenReadiness>,
) -> Result<bool> {
    let Some(eligible) = eligibility(db, &row.attempt_id).await? else {
        return Ok(false);
    };
    // Missing commit, drills, first full scrub, or delay expiry is normal
    // preparation, NOT a failed scrub execution and cannot open a hold.
    if !eligible.eligible() || (row.class != "dead_orphan" && token.is_none_or(|t| !t.ready(now))) {
        return Ok(false);
    }
    let token = if row.class == "dead_orphan" {
        None
    } else {
        token
    };
    let epoch = epochs(db).await?;
    let decision = sha256_hex(serde_json::to_vec(&json!({
        "schema":"carrack-v2-temp-retirement/v1","attempt_id":row.attempt_id,
        "dataset_id":row.dataset_id,"generation_seq":row.generation_seq,"ordinal":row.ordinal,"class":row.class,
        "bucket":row.bucket,"key":row.physical_key,"incarnation_id":row.incarnation_id,
        "r2_etag":row.r2_etag,"encoded_bytes":row.encoded_bytes,"epochs":epoch,"retire_committed_at_ms":now,
        "mode":"after_generation_recovery_proven","verified_token_readiness":token
    }))?);
    let optional = |value: Option<u64>| {
        value
            .map(value_u64)
            .transpose()
            .map(|v| v.unwrap_or(worker::wasm_bindgen::JsValue::NULL))
    };
    let update=db.prepare("UPDATE v2_temp_copy_retirements SET state='retire_committed',hold_epoch=?2,policy_epoch=?3,
        decision_digest_hex=?4,retire_committed_at_ms=?5,token_grant_revision=?6,token_expires_at_ms=?7,token_observed_at_ms=?8
        WHERE attempt_id=?1 AND state IN ('candidate','retire_committed')")
        .bind(&[value_string(&row.attempt_id),value_u64(epoch.hold_epoch)?,value_u64(epoch.policy_epoch)?,
            value_string(&decision),value_u64(now)?,optional(token.map(|t|t.grant_revision))?,
            optional(token.map(|t|t.access_expires_at_ms))?,optional(token.map(|t|t.observed_at_ms))?])?;
    let id = format!("audit_temp_{decision}");
    let audit=db.prepare("INSERT INTO audit_events(audit_event_id,actor,action,resource_kind,resource_id,detail_json,created_at_ms)
        VALUES(?1,'control-retirement','v2_temp_retire_committed','v2_write_attempt',?2,?3,?4)")
        .bind(&[value_string(&id),value_string(&row.attempt_id),value_string(&serde_json::to_string(&json!({
            "decision":decision,"epochs":epoch,"drain_ms":DRAIN_MS,"verified_token_readiness":token
        }))?),value_u64(now)?])?;
    Ok(bounded(batch_changes(db, vec![update, audit]))
        .await?
        .first()
        == Some(&1))
}

async fn candidate_rows(env: &Env, db: &D1Database) -> Result<Vec<Retirement>> {
    let buckets = Buckets::load(env)?;
    bounded(async{
        db.prepare("SELECT a.attempt_id,a.dataset_id,a.generation_seq,a.logical_object_id AS ordinal,
            CASE WHEN a.state='dead' THEN 'dead_orphan' WHEN a.attempt_kind='client_staging_upload' THEN 'staging' ELSE 'ciphertext' END AS class,
            a.bucket,a.physical_key,a.incarnation_id,i.r2_etag,COALESCE(i.encoded_bytes,0) AS encoded_bytes,
            NULL AS hold_epoch,NULL AS policy_epoch,NULL AS decision_digest_hex,NULL AS fence_seq,'new' AS state,
            NULL AS retire_committed_at_ms,a.late_write_window_ends_at_ms
            FROM v2_write_attempts a LEFT JOIN v2_published_r2_identities i ON i.attempt_id=a.attempt_id
            JOIN v2_occupancy o ON o.attempt_id=a.attempt_id AND o.released_at_ms IS NULL
            WHERE a.dataset_id='canary-v2-google-001' AND a.bucket IN (?1,?2)
             AND (a.state='dead' OR (a.state='published' AND i.attempt_id IS NOT NULL
                AND EXISTS(SELECT 1 FROM archive_generations_v2 g JOIN v2_canary_qualifying_replica q USING(dataset_id,generation_seq)
                    WHERE g.dataset_id=a.dataset_id AND g.generation_seq=a.generation_seq AND g.state='committed')))
             AND a.late_write_window_ends_at_ms<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
             AND NOT EXISTS (SELECT 1 FROM v2_temp_copy_retirements r WHERE r.attempt_id=a.attempt_id)
            ORDER BY CASE WHEN a.attempt_kind='client_staging_upload' THEN 0 ELSE 1 END,a.created_at_ms,a.attempt_id LIMIT 4").bind(&[value_string(&buckets.staging),value_string(&buckets.ciphertext)])?.all().await?.results::<Retirement>()
    }).await
}

async fn add_candidate(env: &Env, db: &D1Database, mut row: Retirement, now: u64) -> Result<()> {
    if !canonical_key(&Buckets::load(env)?, &row) {
        return Ok(());
    }
    if row.class == "dead_orphan" {
        let head = head_payload(env, &row).await?;
        row.r2_etag = head.as_ref().map(|h| h.etag.clone());
        row.encoded_bytes = head.map_or(0, |h| h.bytes);
    }
    bounded(run_changes(&db.prepare("INSERT INTO v2_temp_copy_retirements(attempt_id,dataset_id,generation_seq,ordinal,class,bucket,physical_key,incarnation_id,r2_etag,encoded_bytes,state,created_at_ms)
        VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,'candidate',?11)")
        .bind(&[value_string(&row.attempt_id),value_string(&row.dataset_id),value_u64(row.generation_seq)?,value_string(&row.ordinal),
            value_string(&row.class),value_string(&row.bucket),value_string(&row.physical_key),value_string(&row.incarnation_id),
            value_opt_string(row.r2_etag.as_deref()),value_u64(row.encoded_bytes)?,value_u64(now)?])?)).await?;
    Ok(())
}

async fn retirement_rows(db: &D1Database, state: &str, limit: u64) -> Result<Vec<Retirement>> {
    bounded(async{
        db.prepare("SELECT r.*,a.late_write_window_ends_at_ms FROM v2_temp_copy_retirements r JOIN v2_write_attempts a USING(attempt_id)
            LEFT JOIN v2_temp_retirement_inspections work USING(attempt_id)
            WHERE r.state=?1 ORDER BY COALESCE(work.inspected_at_ms,0),r.created_at_ms,r.attempt_id LIMIT ?2")
            .bind(&[value_string(state),value_u64(limit)?])?.all().await?.results::<Retirement>()
    }).await
}

const ACTIONABLE_RETIREMENTS_SQL:&str="SELECT r.*,a.late_write_window_ends_at_ms FROM v2_temp_copy_retirements r JOIN v2_write_attempts a USING(attempt_id)
            LEFT JOIN v2_temp_retirement_inspections work USING(attempt_id)
            JOIN control_hold_state epoch ON epoch.singleton=1
            WHERE r.state='delete_started' OR (r.state='retire_committed' AND (r.retire_committed_at_ms+660000<=?1
                OR r.hold_epoch!=epoch.hold_epoch OR r.policy_epoch!=epoch.policy_epoch))
            ORDER BY COALESCE(work.inspected_at_ms,0),r.created_at_ms,r.attempt_id LIMIT ?2";

async fn eligible_candidates(db: &D1Database, limit: u64) -> Result<Vec<Retirement>> {
    bounded(async{
        db.prepare("SELECT r.*,a.late_write_window_ends_at_ms FROM v2_temp_copy_retirements r
            JOIN v2_write_attempts a USING(attempt_id) JOIN v2_temp_retirement_eligibility e USING(attempt_id)
            LEFT JOIN v2_temp_retirement_inspections work USING(attempt_id)
            WHERE r.state='candidate' AND e.base_eligible=1 AND e.stage_order_ready=1 AND (e.dead_eligible=1 OR e.published_eligible=1)
            ORDER BY COALESCE(work.inspected_at_ms,0),r.created_at_ms,r.attempt_id LIMIT ?1")
            .bind(&[value_u64(limit)?])?.all().await?.results::<Retirement>()
    }).await
}

async fn actionable_retirements(db: &D1Database, limit: u64, now: u64) -> Result<Vec<Retirement>> {
    bounded(async {
        db.prepare(ACTIONABLE_RETIREMENTS_SQL)
            .bind(&[value_u64(now)?, value_u64(limit)?])?
            .all()
            .await?
            .results::<Retirement>()
    })
    .await
}
async fn inspected(db: &D1Database, attempt: &str, now: u64) -> Result<()> {
    bounded(batch_changes(db,vec![
        db.prepare("INSERT INTO v2_temp_retirement_inspections(attempt_id,inspected_at_ms)
            SELECT ?1,?2 WHERE NOT EXISTS(SELECT 1 FROM v2_temp_retirement_inspections WHERE attempt_id=?1)")
            .bind(&[value_string(attempt),value_u64(now)?])?,
        db.prepare("UPDATE v2_temp_retirement_inspections SET inspected_at_ms=?2 WHERE attempt_id=?1 AND inspected_at_ms<?2")
            .bind(&[value_string(attempt),value_u64(now)?])?,
    ])).await?;
    Ok(())
}

fn empty_multipart_inventory(xml: &str, key: &str) -> bool {
    carrack_s3_create_only::parse_list_multipart_uploads(xml.as_bytes())
        .is_ok_and(|r| r.prefix == key && !r.is_truncated && r.uploads.is_empty())
}

async fn staging_multipart_empty(env: &Env, row: &Retirement) -> Result<bool> {
    let buckets = Buckets::load(env)?;
    if row.bucket != buckets.staging || !canonical_key(&buckets, row) {
        return Ok(false);
    }
    let issuer =
        crate::r2_temporary_credentials::V2StagingCredentialIssuer::from_env(env, "apac-tokyo")
            .ok_or_else(|| phase1::invalid("Existing staging parent credential unavailable"))?;
    let signed = issuer
        .list_canary_multipart_uploads(
            &row.bucket,
            &row.physical_key,
            worker::Date::now().as_millis(),
        )
        .map_err(phase1::invalid)?;
    let headers = Headers::new();
    for (k, v) in &signed.headers {
        headers.set(k, v)?;
    }
    let mut init = RequestInit::new();
    init.with_method(Method::Get)
        .with_headers(headers)
        .with_redirect(RequestRedirect::Manual);
    let req = Request::new_with_init(&signed.url, &init)?;
    bounded(async {
        let mut response = Fetch::Request(req).send().await?;
        if response.status_code() != 200 {
            return Ok(false);
        }
        let mut bytes = Vec::new();
        let mut stream = response.stream()?;
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            if bytes.len().saturating_add(chunk.len()) > 64 * 1024 {
                return Ok(false);
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(std::str::from_utf8(&bytes)
            .is_ok_and(|s| empty_multipart_inventory(s, &row.physical_key)))
    })
    .await
}

async fn confirm_absence(
    env: &Env,
    db: &D1Database,
    lock: &Lock,
    row: &Retirement,
) -> Result<bool> {
    if row.state != "delete_started"
        || !canonical_key(&Buckets::load(env)?, row)
        || head_payload(env, row).await?.is_some()
    {
        return Ok(false);
    }
    let now = worker::Date::now().as_millis();
    if now < row.late_write_window_ends_at_ms {
        return Ok(false);
    }
    let staging = row.bucket == Buckets::load(env)?.staging;
    let empty_mpu = if staging {
        staging_multipart_empty(env, row).await?
    } else {
        true
    };
    if !empty_mpu {
        return Ok(false);
    }
    let (Some(decision), Some(seq)) = (row.decision_digest_hex.as_deref(), row.fence_seq) else {
        return Ok(false);
    };
    if !lock.held(db).await? {
        return Ok(false);
    }
    let evidence = sha256_hex(serde_json::to_vec(
        &json!({"attempt_id":row.attempt_id,"bucket":row.bucket,"key":row.physical_key,
        "incarnation":row.incarnation_id,"head":"absent","staging_multipart_empty":staging,
        "fence_seq":row.fence_seq,"observed_at_ms":now}),
    )?);
    let mark=db.prepare("UPDATE v2_temp_copy_retirements SET state='absent_confirmed',absent_confirmed_at_ms=?2,absence_evidence_sha256_hex=?3
        WHERE attempt_id=?1 AND state='delete_started' AND decision_digest_hex=?4 AND fence_seq=?5
        AND EXISTS(SELECT 1 FROM v2_temp_retirement_executor_lock WHERE singleton=1 AND lease_id=?6
            AND lease_expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)+5000)")
        .bind(&[value_string(&row.attempt_id),value_u64(now)?,value_string(&evidence),value_string(decision),value_u64(seq)?,value_string(&lock.id)])?;
    let mut writes = vec![mark];
    if row.class != "dead_orphan" || now > row.late_write_window_ends_at_ms.saturating_add(DAY_MS) {
        writes.push(db.prepare("UPDATE v2_occupancy SET released_at_ms=?2,absence_evidence_sha256_hex=?3 WHERE attempt_id=?1 AND released_at_ms IS NULL
            AND EXISTS(SELECT 1 FROM v2_temp_copy_retirements WHERE attempt_id=?1 AND state='absent_confirmed' AND absence_evidence_sha256_hex=?3)")
            .bind(&[value_string(&row.attempt_id),value_u64(now)?,value_string(&evidence)])?);
    }
    let charge = budget::operation_statement(
        db,
        row.generation_seq,
        // Charge each actual HEAD/reconciliation attempt. A lost lease
        // CAS must not consume the only ledger identity for a later retry.
        &phase1::random_operation_id("retire-absent")?,
        &Charge::operation(RolloutMeters {
            r2_class_b_ops: 2,
            r2_class_a_ops: u64::from(staging),
            ..Default::default()
        })?,
        now,
    )?;
    writes.push(charge);
    let r = bounded(batch_changes(db, writes)).await?;
    Ok(r.first() == Some(&1))
}

async fn release_dead_absences(env: &Env, db: &D1Database, limit: u64) -> Result<u64> {
    let rows=bounded(async{
        db.prepare("SELECT r.*,a.late_write_window_ends_at_ms FROM v2_temp_copy_retirements r JOIN v2_write_attempts a USING(attempt_id)
            JOIN v2_occupancy o USING(attempt_id) LEFT JOIN v2_temp_retirement_inspections work USING(attempt_id) WHERE r.class='dead_orphan' AND r.state='absent_confirmed'
            AND o.released_at_ms IS NULL AND a.late_write_window_ends_at_ms+86400000<CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
            ORDER BY COALESCE(work.inspected_at_ms,0),r.created_at_ms LIMIT ?1").bind(&[value_u64(limit)?])?.all().await?.results::<Retirement>()
    }).await?;
    let mut released = 0;
    for row in rows {
        inspected(db, &row.attempt_id, worker::Date::now().as_millis()).await?;
        let observed = match head_payload(env, &row).await {
            Ok(head) => head,
            Err(err) => {
                worker::console_error!("Canary dead-absence HEAD remains inconclusive: {}", err);
                continue;
            }
        };
        if observed.is_some() {
            fence_hold(
                db,
                "An absent-confirmed attempt key reappeared after the multipart lifecycle drain",
                worker::Date::now().as_millis(),
            )
            .await?;
            continue;
        }
        if row.bucket == Buckets::load(env)?.staging {
            match staging_multipart_empty(env, &row).await {
                Ok(true) => {}
                Ok(false) => continue,
                Err(err) => {
                    worker::console_error!(
                        "Canary dead-absence inventory remains inconclusive: {}",
                        err
                    );
                    continue;
                }
            }
        }
        let now = worker::Date::now().as_millis();
        let evidence = sha256_hex(serde_json::to_vec(
            &json!({"attempt":row.attempt_id,"bucket":row.bucket,"key":row.physical_key,
            "incarnation":row.incarnation_id,"head":"absent","one_day_lifecycle_drained":true,"at_ms":now}),
        )?);
        released += bounded(run_changes(&db.prepare("UPDATE v2_occupancy SET released_at_ms=?2,absence_evidence_sha256_hex=?3 WHERE attempt_id=?1 AND released_at_ms IS NULL")
            .bind(&[value_string(&row.attempt_id),value_u64(now)?,value_string(&evidence)])?)).await?;
    }
    Ok(released)
}

// A single last D1 snapshot binds the irreversible decision, lease,
// current recovery authority and all live blockers. No intervening await
// is permitted between this guard and the attempt-scoped R2 DELETE.
async fn dispatch_allowed(db: &D1Database, lock: &Lock, row: &Retirement) -> Result<bool> {
    let (Some(decision), Some(seq)) = (row.decision_digest_hex.as_deref(), row.fence_seq) else {
        return Ok(false);
    };
    Ok(bounded(db.prepare("SELECT 1 AS allowed FROM v2_temp_copy_retirements r JOIN v2_temp_retirement_eligibility e USING(attempt_id)
        WHERE r.attempt_id=?1 AND r.state='delete_started' AND r.decision_digest_hex=?2 AND r.fence_seq=?3
        AND e.base_eligible=1 AND e.stage_order_ready=1 AND (e.dead_eligible=1 OR (e.published_eligible=1 AND e.lookup_after_drain=1 AND e.token_live=1))
        AND NOT EXISTS(SELECT 1 FROM v2_temp_retirement_fence_log b WHERE b.abandoned_start_seq=r.fence_seq)
        AND NOT EXISTS(SELECT 1 FROM v2_temp_fence_transitions WHERE completed_at_ms IS NULL)
        AND EXISTS(SELECT 1 FROM v2_temp_retirement_executor_lock l WHERE l.singleton=1 AND l.lease_id=?4
            AND l.lease_expires_at_ms= ?5 AND l.lease_expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)+5000)")
        .bind(&[value_string(&row.attempt_id),value_string(decision),value_u64(seq)?,value_string(&lock.id),value_u64(lock.expires)?])?
        .first::<Presence>(None)).await?.is_some())
}

async fn execute_started(
    env: &Env,
    db: &D1Database,
    config: &Authority,
    lock: &Lock,
    row: &Retirement,
) -> Result<()> {
    if !canonical_key(&Buckets::load(env)?, row) {
        fence_hold(
            db,
            "Noncanonical started temporary retirement key",
            worker::Date::now().as_millis(),
        )
        .await?;
        return Ok(());
    }
    let Some(live) = reconcile_armed(env, db, config, lock).await? else {
        return Ok(());
    };
    if row
        .fence_seq
        .is_none_or(|seq| seq > live.contents.fence_seq)
    {
        return Ok(());
    }
    let head = head_payload(env, row).await?;
    if head.is_none() {
        confirm_absence(env, db, lock, row).await?;
        return Ok(());
    }
    if !identity_matches(row, head.as_ref()) {
        fence_hold(
            db,
            "Started retirement R2 identity mismatch; refusing delete",
            worker::Date::now().as_millis(),
        )
        .await?;
        return Ok(());
    }
    let Some(eligible) = eligibility(db, &row.attempt_id).await? else {
        return Ok(());
    };
    if !eligible.eligible() || eligible.token_live != 1 {
        return Ok(());
    }
    if !eligible.ready_to_start() {
        if row.class != "dead_orphan" && eligible.lookup_token_live == 1 {
            run_post_drain_lookup(env, db, row).await?;
        }
        return Ok(());
    }
    // Last live external read and exact executor-lock check before the
    // irreversible, attempt-key-only DELETE. Disarm always wins a fence PUT CAS.
    if !lock.held(db).await? || fence_held(db).await? {
        return Ok(());
    }
    let bucket = payload_bucket(env, &row.bucket)?;
    let now = worker::Date::now().as_millis();
    let charge = budget::operation_statement(
        db,
        row.generation_seq,
        &phase1::random_operation_id("temp-delete")?,
        &Charge::operation(RolloutMeters {
            r2_class_b_ops: 3,
            ..Default::default()
        })?,
        now,
    )?;
    bounded(run_changes(&charge)).await?;
    let current = read_fence(env).await?;
    if current
        .as_ref()
        .is_none_or(|f| f.etag != live.etag || f.contents != live.contents)
    {
        return Ok(());
    }
    // Deliberately last: re-evaluate complete live eligibility for
    // every retry and preserve even a possible last surviving copy.
    if !dispatch_allowed(db, lock, row).await?
        || lock.expires <= worker::Date::now().as_millis().saturating_add(5_000)
    {
        return Ok(());
    }
    bounded(bucket.delete(&row.physical_key)).await?;
    confirm_absence(env, db, lock, row).await?;
    Ok(())
}

async fn run_post_drain_lookup(env: &Env, db: &D1Database, row: &Retirement) -> Result<()> {
    let drained = row
        .retire_committed_at_ms
        .unwrap_or(u64::MAX)
        .saturating_add(DRAIN_MS);
    let ordinal=bounded(db.prepare("SELECT q.ordinal FROM v2_replica_scrub_schedule q WHERE q.dataset_id=?1 AND q.generation_seq=?2
        AND NOT EXISTS(SELECT 1 FROM v2_scrub_current s WHERE s.dataset_id=q.dataset_id AND s.generation_seq=q.generation_seq AND s.ordinal=q.ordinal
            AND s.last_lookup_at_ms>=?3 AND s.last_lookup_at_ms+1800000>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))
        AND NOT EXISTS(SELECT 1 FROM v2_scrub_executions x WHERE x.dataset_id=q.dataset_id AND x.generation_seq=q.generation_seq AND x.ordinal=q.ordinal AND x.mode='lookup' AND x.outcome IS NULL)
        ORDER BY substr(ordinal,1,1),CAST(substr(ordinal,2) AS INTEGER) LIMIT 1")
        .bind(&[value_string(CANARY_ID),value_u64(row.generation_seq)?,value_u64(drained)?])?.first::<String>(Some("ordinal"))).await?;
    let Some(ordinal) = ordinal else {
        return Ok(());
    };
    let now = worker::Date::now().as_millis();
    let Some((issued, writes)) = scrub::prepare_issue(
        db,
        env,
        row.generation_seq,
        &ordinal,
        SinkScrubMode::Lookup,
        Some(60_000),
        phase1::random_operation_id("scrub_retirement")?.replace(':', "_"),
        now,
    )
    .await?
    else {
        // No issued execution means no fabricated scrub failure. A
        // pending one is reconciled by its own ledger/expiry path.
        return Ok(());
    };
    // A first exact grant is retained before dispatch. No OAuth or provider
    // credentials leave the sink account. The internal service binding is not
    // an alternate operator or refresh authority.
    bounded(batch_changes(db, writes)).await?;
    let headers = Headers::new();
    headers.set("content-type", "application/json")?;
    headers.set(
        "authorization",
        &format!("Bearer {}", env.secret("BYTE_MOVER_API_TOKEN")?),
    )?;
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_headers(headers)
        .with_body(Some(
            serde_json::to_string(&json!({"grant":issued.grant}))?.into(),
        ));
    let req = Request::new_with_init(
        "https://byte-mover.internal/api/v1/byte-mover/scrub-verify",
        &init,
    )?;
    let service = env.service("V2_BYTE_MOVER")?;
    let result = bounded(async {
        let mut resp = service.fetch_request(req).await?;
        if resp.status_code() != 200 {
            return Ok(None);
        }
        Ok(Some(resp.json::<ScrubReply>().await?))
    })
    .await;
    match result {
        Ok(Some(reply))
            if scrub::accept_result(
                db,
                &reply.receipt,
                &issued.scrub_id,
                worker::Date::now().as_millis(),
            )
            .await?
            .is_some() => {}
        _ => {
            scrub::record_inconclusive(
                db,
                &issued.scrub_id,
                "Post-drain pinned lookup response was inconclusive",
                worker::Date::now().as_millis(),
            )
            .await?;
        }
    }
    Ok(())
}

async fn quarantine_before_start(
    db: &D1Database,
    row: &Retirement,
    head: Option<&R2Identity>,
    now: u64,
) -> Result<()> {
    let decision = row
        .decision_digest_hex
        .as_deref()
        .ok_or_else(|| phase1::invalid("Quarantine requires committed decision"))?;
    // Unretire is independently audited and may win during the HEAD.
    // Reject a stale decision atomically rather than creating a false
    // quarantine audit/hold against a different pre-start incarnation.
    let mut writes=vec![db.prepare("UPDATE v2_temp_copy_retirements
        SET state=CASE WHEN state='retire_committed' AND decision_digest_hex=?2 THEN 'quarantined' ELSE 'conflict' END
        WHERE attempt_id=?1")
        .bind(&[value_string(&row.attempt_id),value_string(decision)])?];
    writes.extend(budget::hold_statements(
        db,
        "retirement_fence",
        Some(CANARY_ID),
        "Retirement candidate R2 identity mismatch; copy quarantined before delete start",
        "control-retirement",
        now,
        Some(&format!("quarantine:{decision}")),
    )?);
    let audit=db.prepare("INSERT INTO audit_events(audit_event_id,actor,action,resource_kind,resource_id,detail_json,created_at_ms)
       VALUES(?1,'control-retirement','v2_temp_retirement_quarantined','v2_write_attempt',?2,?3,?4)")
       .bind(&[value_string(&format!("audit_v2_temp_quarantine:{decision}")),value_string(&row.attempt_id),
          value_string(&serde_json::to_string(&json!({"attempt_id":row.attempt_id,"decision_digest_hex":decision,
          "bucket":row.bucket,"physical_key":row.physical_key,"expected_etag":row.r2_etag,
          "expected_bytes":row.encoded_bytes,"observed_head":head}))?),value_u64(now)?])?;
    writes.push(audit);
    bounded(batch_changes(db, writes)).await?;
    Ok(())
}

async fn start_delete(
    env: &Env,
    db: &D1Database,
    config: &Authority,
    lock: &Lock,
    mut row: Retirement,
) -> Result<()> {
    let now = worker::Date::now().as_millis();
    if !canonical_key(&Buckets::load(env)?, &row) || !lock.held(db).await? {
        return Ok(());
    }
    let Some(eligible) = eligibility(db, &row.attempt_id).await? else {
        return Ok(());
    };
    if !eligible.eligible() {
        return Ok(());
    }
    let epoch = epochs(db).await?;
    if row.hold_epoch != Some(epoch.hold_epoch) || row.policy_epoch != Some(epoch.policy_epoch) {
        let token = if row.class == "dead_orphan" {
            None
        } else {
            token_readiness(env, db, now).await?
        };
        commit_candidate(db, &row, now, token.as_ref()).await?;
        return Ok(());
    }
    if row
        .retire_committed_at_ms
        .is_none_or(|t| t.saturating_add(DRAIN_MS) > now)
    {
        return Ok(());
    }
    if eligible.token_live != 1 {
        return Ok(());
    }
    if !eligible.ready_to_start() {
        if eligible.lookup_token_live == 1 {
            run_post_drain_lookup(env, db, &row).await?;
        }
        return Ok(());
    }
    let head = head_payload(env, &row).await?;
    if !identity_matches(&row, head.as_ref()) {
        return quarantine_before_start(db, &row, head.as_ref(), now).await;
    }
    let Some(live) = reconcile_armed(env, db, config, lock).await? else {
        return Ok(());
    };
    if !lock.held(db).await? {
        return Ok(());
    }
    let decision = row
        .decision_digest_hex
        .as_deref()
        .ok_or_else(|| phase1::invalid("Missing committed decision"))?;
    let seq = live
        .contents
        .fence_seq
        .checked_add(1)
        .ok_or_else(|| phase1::invalid("Fence sequence overflow"))?;
    let chain = chain_hash(&live.contents.chain_hash, decision)?;
    let now = worker::Date::now().as_millis();
    let append=db.prepare("INSERT INTO v2_temp_retirement_fence_log(fence_seq,attempt_id,decision_digest_hex,prev_chain,chain_hash,created_at_ms,executor_lease_id)
        VALUES(?1,?2,?3,?4,?5,?6,?7)")
        .bind(&[value_u64(seq)?,value_string(&row.attempt_id),value_string(decision),value_string(&live.contents.chain_hash),
            value_string(&chain),value_u64(now)?,value_string(&lock.id)])?;
    let charge = budget::operation_statement(
        db,
        row.generation_seq,
        &format!("fence-start:{decision}"),
        &Charge::operation(RolloutMeters {
            r2_class_a_ops: 1,
            r2_class_b_ops: 3,
            ..Default::default()
        })?,
        now,
    )?;
    bounded(batch_changes(db, vec![append, charge])).await?;
    // The trigger above moves to delete_started atomically. D1 alone cannot
    // authorize a delete: the external conditional PUT must acknowledge it.
    let next = Fence {
        state: "armed".to_owned(),
        epoch: config.epoch,
        fence_seq: seq,
        chain_hash: chain,
    };
    if !lock.held(db).await? || put_fence(env, &next, Some(&live.etag)).await?.is_none() {
        return Ok(());
    }
    row.fence_seq = Some(seq);
    "delete_started".clone_into(&mut row.state);
    execute_started(env, db, config, lock, &row).await
}

#[allow(
    dead_code,
    reason = "P2-11 wires canary-only retirement separately from cf_v2_orchestrator::tick"
)]
pub(crate) async fn tick_canary(env: &Env, db: &D1Database, now: u64) -> Result<()> {
    // V1 already ran first. Canary cleanup keeps its own full four-copy
    // wave; shadow retirement runs once per Cron event in
    // cf_v2_orchestrator::tick so shadow dispatch never exceeds MAX_WAVE_COPIES.
    canary_tick(env, db, now, MAX_WAVE_COPIES).await
}

#[allow(
    dead_code,
    reason = "superseded by tick_canary once P2-11 wires cf_v2_orchestrator::tick"
)]
pub(crate) async fn tick(env: &Env, db: &D1Database, now: u64) -> Result<()> {
    // V1 already ran first. Each retirement lane has its own lease and
    // bounded wave: enabling shadow must not shrink canary cleanup. Run
    // shadow's non-destructive expired-lease maintenance even when its
    // destructive dispatcher is disabled or the canary lane failed.
    let canary = canary_tick(env, db, now, MAX_WAVE_COPIES).await;
    let shadow = shadow::tick(env, db, 2).await;
    canary.and(shadow)
}

async fn canary_tick(env: &Env, db: &D1Database, now: u64, limit: u64) -> Result<()> {
    if allowlist(env).as_deref() != Some(&[CANARY_ID.to_owned()])
        || !phase1::enabled(env, CANARY_ID)
    {
        return Ok(());
    }
    // Avoid an idle lock/retirement sweep on the shared Control cron.
    let pending=bounded(db.prepare("SELECT 1 AS allowed FROM v2_occupancy o JOIN v2_write_attempts a USING(attempt_id)
        WHERE o.dataset_id='canary-v2-google-001' AND o.released_at_ms IS NULL
        AND a.state IN ('published','dead') AND a.late_write_window_ends_at_ms<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
        LIMIT 1").first::<Presence>(None)).await?.is_some();
    if !pending {
        return Ok(());
    }
    if pending_transition(db).await?.is_some() {
        return Ok(());
    }
    let Some(config) = armed_authority(env, db).await? else {
        fence_hold(
            db,
            "Enabled canary retirement does not match the D1 epoch/nonce authority",
            now,
        )
        .await?;
        return Ok(());
    };
    let Some(lock) = Lock::acquire(db, now).await? else {
        return Ok(());
    };
    let result = tick_locked(env, db, &config, &lock, limit).await;
    let release = lock.release(db).await;
    result.and(release)
}

async fn tick_locked(
    env: &Env,
    db: &D1Database,
    config: &Authority,
    lock: &Lock,
    limit: u64,
) -> Result<()> {
    // Confirmed absence reconciliation is non-destructive and must not be
    // crowded out by draining or individually blocked delete candidates.
    let mut remaining = limit.saturating_sub(release_dead_absences(env, db, 1).await?);
    if reconcile_armed(env, db, config, lock).await?.is_none() {
        return Ok(());
    }
    let now = worker::Date::now().as_millis();
    // Started and committed work share the same oldest-inspected queue.
    // Even with just one actionable slot, a stuck started row rotates
    // behind committed rows. Draining decisions do not take a slot; when
    // there is room, preserve one slot for candidate discovery/commit.
    let action_slots = remaining.saturating_sub(u64::from(remaining > 1));
    for row in actionable_retirements(db, action_slots, now).await? {
        if !lock.held(db).await? || fence_held(db).await? || pending_transition(db).await?.is_some()
        {
            return Ok(());
        }
        inspected(db, &row.attempt_id, worker::Date::now().as_millis()).await?;
        if row.state == "delete_started" {
            execute_started(env, db, config, lock, &row).await?;
        } else {
            start_delete(env, db, config, lock, row).await?;
        }
        remaining -= 1;
    }
    if remaining == 0 || !lock.held(db).await? || fence_held(db).await? {
        return Ok(());
    }
    let eligible_inflight=db.prepare("SELECT COUNT(*) AS count FROM v2_temp_copy_retirements r JOIN v2_temp_retirement_eligibility e USING(attempt_id)
        WHERE r.state IN ('retire_committed','delete_started') AND e.base_eligible=1 AND e.stage_order_ready=1
        AND (e.dead_eligible=1 OR (e.published_eligible=1 AND e.token_live=1))").first::<u64>(Some("count")).await?.unwrap_or(MAX_WAVE_COPIES);
    let wave_room = MAX_WAVE_COPIES.saturating_sub(eligible_inflight);
    // First register candidates when the active wave is draining. A wave
    // itself shares a single commit timestamp and access-token observation.
    if wave_room > 0 {
        let candidates = eligible_candidates(db, remaining.min(wave_room)).await?;
        let wave_now = worker::Date::now().as_millis();
        let mut token = None;
        if candidates.iter().any(|r| r.class != "dead_orphan") {
            token = token_readiness(env, db, wave_now).await?;
        }
        for row in candidates {
            if !lock.held(db).await? || fence_held(db).await? {
                return Ok(());
            }
            inspected(db, &row.attempt_id, worker::Date::now().as_millis()).await?;
            if commit_candidate(db, &row, wave_now, token.as_ref()).await? {
                remaining -= 1;
            }
            if remaining == 0 {
                break;
            }
        }
    }
    for row in candidate_rows(env, db)
        .await?
        .into_iter()
        .take(usize::try_from(remaining).unwrap_or(0))
    {
        if !lock.held(db).await? || fence_held(db).await? {
            return Ok(());
        }
        add_candidate(env, db, row, worker::Date::now().as_millis()).await?;
    }
    Ok(())
}

pub(crate) async fn status(env: &Env, db: &D1Database) -> Result<Response> {
    let live = read_fence(env).await?;
    let head = log_head(db).await?;
    let relation = if let Some(f) = live.as_ref() {
        Some(log_reconciliation(db, &f.contents).await?.1)
    } else {
        None
    };
    let auth = authority(db).await?;
    let lock = lock_row(db).await?;
    let counts = bounded(async {
        db.prepare("SELECT state,COUNT(*) AS count FROM v2_temp_copy_retirements GROUP BY state")
            .all()
            .await?
            .results::<Value>()
    })
    .await?;
    let mut state_counts = Vec::new();
    let mut delete_started_count = 0;
    for state in [
        "candidate",
        "retire_committed",
        "delete_started",
        "absent_confirmed",
        "quarantined",
    ] {
        let count = counts
            .iter()
            .find(|r| r["state"].as_str() == Some(state))
            .and_then(|r| r["count"].as_u64())
            .unwrap_or(0);
        if state == "delete_started" {
            delete_started_count = count;
        }
        state_counts.push(json!({"state":state,"count":count}));
    }
    let holds=bounded(async{db.prepare("SELECT hold_id,kind,scope,dataset_id,reason,opened_at_ms FROM v2_admission_holds WHERE cleared_at_ms IS NULL").all().await?.results::<Value>()}).await?;
    let now = worker::Date::now().as_millis();
    let pending = pending_transition(db).await?;
    let decisions=db.prepare("SELECT attempt_id,decision_digest_hex,token_expires_at_ms FROM v2_temp_copy_retirements WHERE state='retire_committed' ORDER BY attempt_id LIMIT 49")
        .all().await?.results::<Value>()?;
    let started=db.prepare("SELECT r.attempt_id,r.decision_digest_hex,r.fence_seq,r.class,r.bucket,r.physical_key,r.token_grant_revision,r.token_expires_at_ms,
        e.token_live,e.lookup_token_live FROM v2_temp_copy_retirements r JOIN v2_temp_retirement_eligibility e USING(attempt_id)
        WHERE r.state='delete_started' ORDER BY r.attempt_id LIMIT 49").all().await?.results::<Value>()?;
    let quarantined=db.prepare("SELECT attempt_id,decision_digest_hex,bucket,physical_key FROM v2_temp_copy_retirements
        WHERE state='quarantined' ORDER BY attempt_id LIMIT 49").all().await?.results::<Value>()?;
    let abandoned=db.prepare("SELECT attempt_id,abandoned_start_seq,abandonment_fence_seq,decision_digest_hex,previous_token_revision,completed_at_ms
        FROM v2_temp_retirement_abandonments ORDER BY abandonment_fence_seq DESC LIMIT 49").all().await?.results::<Value>()?;
    json_response(
        &json!({"fence":live,"d1_epoch":auth.as_ref().map(|a|a.epoch),"d1_fence_seq":head.fence_seq,
        "d1_chain_hash":head.chain_hash,"fence_log_match":pending.is_none() && relation==Some(Reconciliation::Exact) && live.as_ref().zip(auth.as_ref()).is_some_and(|(f,a)|f.contents.epoch==a.epoch),
        "one_pending_append":relation==Some(Reconciliation::PendingAppend),"enabled_datasets":allowlist(env),
        "configured_epoch":env.var("CARRACK_V2_TEMP_RETIREMENT_EPOCH").ok().and_then(|v|v.to_string().parse::<u64>().ok()),
        "nonce_configured":env.secret("CARRACK_V2_TEMP_RETIREMENT_NONCE").is_ok(),
        "legacy_external_gc_disabled":legacy_gc_disabled(env),
        "shadow_retirement_rollback_safe":shadow::rollback_safe(env,db).await.unwrap_or(false),
        "executor_lock":lock,"lock_free_for_ms":lock.free_for_ms(now),"state_counts":state_counts,"delete_started_count":delete_started_count,"holds":holds,
        "pending_transition":pending.map(|p|json!({"transition_id":p.transition_id,"kind":p.kind,"from_epoch":p.from_epoch,"to_epoch":p.to_epoch})),
        "pre_start_decisions":decisions,"started_decisions":started,
        "quarantined_decisions":quarantined,"abandoned_started_decisions":abandoned}),
        200,
    )
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Initialize {
    epoch: u64,
    audit_reason: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Disarm {
    expected_epoch: u64,
    expected_fence_seq: u64,
    expected_chain_hash: String,
    audit_reason: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Rearm {
    previous_epoch: u64,
    epoch: u64,
    expected_fence_seq: u64,
    expected_chain_hash: String,
    audit_reason: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Unretire {
    expected_decision_digest_hex: String,
    audit_reason: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AbandonStarted {
    expected_decision_digest_hex: String,
    expected_start_fence_seq: u64,
    audit_reason: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AuditReason {
    audit_reason: String,
}

pub(crate) async fn initialize(
    request: &mut Request,
    env: &Env,
    db: &D1Database,
    now: u64,
) -> Result<Response> {
    let (m, input) =
        match Mutation::read::<Initialize>(request, "v2:retirement:initialize", 4096).await? {
            Ok(v) => v,
            Err(r) => return Ok(r),
        };
    if let Some(r) = m.replay(db).await? {
        return Ok(r);
    }
    let Some(config) = configured_epoch_nonce(env) else {
        return error_response(
            "fence_config_required",
            "New exact retirement epoch and nonce required",
            409,
        );
    };
    if allowlist(env) != Some(Vec::new())
        || input.epoch != config.epoch
        || input.epoch != 1
        || !valid_audit_reason(&input.audit_reason)
        || authority(db).await?.is_some()
        || log_head(db).await?.fence_seq != 0
    {
        return error_response(
            "fence_initialize_conflict",
            "Only an empty, disabled Phase 1 fence may be initialized",
            409,
        );
    }
    let desired = Fence {
        state: "armed".to_owned(),
        epoch: 1,
        fence_seq: 0,
        chain_hash: ZERO.to_owned(),
    };
    // An interrupted first create may be adopted only if exact empty state
    // still matches; initialization never overwrites an existing fence.
    let live = if let Some(existing) = read_fence(env).await? {
        (existing.contents == desired).then_some(existing)
    } else {
        put_fence(env, &desired, None).await?
    };
    let Some(live) = live else {
        return error_response(
            "external_fence_conflict",
            "External fence creation was not confirmed",
            409,
        );
    };
    let insert=db.prepare("INSERT INTO v2_temp_retirement_authority(singleton,epoch,nonce_sha256_hex,updated_at_ms,audit_reason) VALUES(1,?1,?2,?3,?4)")
        .bind(&[value_u64(config.epoch)?,value_string(&config.nonce_sha256_hex),value_u64(now)?,value_string(&input.audit_reason)])?;
    m.complete(
        db,
        vec![insert],
        "v2_temp_fence_initialized",
        CANARY_ID,
        &input.audit_reason,
        now,
        &serde_json::to_value(live)?,
    )
    .await
}

pub(crate) async fn disarm(
    request: &mut Request,
    env: &Env,
    db: &D1Database,
    now: u64,
) -> Result<Response> {
    let (m, input) = match Mutation::read::<Disarm>(request, "v2:retirement:disarm", 4096).await? {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    if !valid_audit_reason(&input.audit_reason) {
        return error_response("invalid_fence_request", "Audit reason required", 400);
    }
    let Some(lock) = Lock::acquire(db, now).await? else {
        return error_response(
            "retirement_lock_busy",
            "Retry disarm after current executor lease drains",
            409,
        );
    };
    let result = async {
        if let Some(response) = resume_request(env, db, &lock, &m, "disarm").await? {
            return Ok(response);
        }
        let (Some(auth), Some(live)) = (authority(db).await?, read_fence(env).await?) else {
            return error_response(
                "external_fence_missing",
                "Exact initialized external fence required",
                409,
            );
        };
        if auth.epoch != live.contents.epoch
            || live.contents.epoch != input.expected_epoch
            || live.contents.fence_seq != input.expected_fence_seq
            || live.contents.chain_hash != input.expected_chain_hash
        {
            return error_response(
                "external_fence_conflict",
                "Expected fence head does not match current live fence",
                409,
            );
        }
        let (head, relation) = log_reconciliation(db, &live.contents).await?;
        if relation == Reconciliation::Conflict
            || (relation == Reconciliation::PendingAppend && head.event_kind != "delete_start")
        {
            return error_response(
                "external_fence_conflict",
                "Fence log cannot be reconciled",
                409,
            );
        }
        let target = Fence {
            state: "disarmed".into(),
            epoch: auth.epoch,
            fence_seq: head.fence_seq,
            chain_hash: head.chain_hash,
        };
        let transition = persist_transition(
            db,
            &m,
            &lock,
            "disarm",
            &live,
            &target,
            &auth,
            &input.audit_reason,
            now,
        )
        .await?;
        match finish_transition(env, db, &lock, &transition).await? {
            Some(v) => json_response(&v, 200),
            None => error_response(
                "fence_transition_pending",
                "Disarm intent preserved; retry exact transition or status:reconcile",
                409,
            ),
        }
    }
    .await;
    let release = lock.release(db).await;
    release?;
    result
}

pub(crate) async fn recover_absence(
    request: &mut Request,
    env: &Env,
    db: &D1Database,
    now: u64,
) -> Result<Response> {
    let (m, input) =
        match Mutation::read::<AuditReason>(request, "v2:retirement:reconcile", 4096).await? {
            Ok(v) => v,
            Err(r) => return Ok(r),
        };
    if !valid_audit_reason(&input.audit_reason) {
        return error_response("invalid_fence_request", "Audit reason required", 400);
    }
    if let Some(r) = m.replay(db).await? {
        return Ok(r);
    }
    if db
        .prepare("SELECT 1 AS allowed FROM audit_events WHERE audit_event_id=?1")
        .bind(&[value_string(&format!("audit_v2_{}", m.identity()))])?
        .first::<Presence>(None)
        .await?
        .is_some()
    {
        return error_response(
            "reconcile_execution_closed",
            "Use a new Idempotency-Key for a new absence reconciliation",
            409,
        );
    }
    let mut confirmed = 0u64;
    let Some(lock) = Lock::acquire(db, now).await? else {
        return error_response(
            "retirement_lock_busy",
            "Wait for retirement executor lock",
            409,
        );
    };
    let result = async {
        if let Some(transition) = pending_transition(db).await?
            && finish_transition(env, db, &lock, &transition)
                .await?
                .is_none()
        {
            return Ok::<_, worker::Error>(false);
        }
        if let Some(live) = read_fence(env).await?
            && live.contents.state == "disarmed"
            && reconcile_disarmed(env, db, &lock, live).await?.is_none()
        {
            return Ok(false);
        }
        for row in retirement_rows(db, "delete_started", 4).await? {
            if !lock.held(db).await? {
                break;
            }
            inspected(db, &row.attempt_id, worker::Date::now().as_millis()).await?;
            if confirm_absence(env, db, &lock, &row).await? {
                confirmed += 1;
            }
        }
        release_dead_absences(env, db, 1).await?;
        Ok(true)
    }
    .await;
    lock.release(db).await?;
    if !result? {
        return error_response(
            "fence_transition_pending",
            "Pending fence transition or disarmed append cannot yet be reconciled",
            409,
        );
    }
    m.complete(
        db,
        vec![],
        "v2_temp_absence_reconciled",
        CANARY_ID,
        &input.audit_reason,
        now,
        &json!({"confirmed":confirmed,"deleted":0}),
    )
    .await
}

pub(crate) async fn unretire(
    request: &mut Request,
    db: &D1Database,
    attempt: &str,
    now: u64,
) -> Result<Response> {
    let (m, input) = match Mutation::read::<Unretire>(
        request,
        &format!("v2:retirement:unretire:{attempt}"),
        4096,
    )
    .await?
    {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    if !valid_audit_reason(&input.audit_reason)
        || !phase1::digest(&input.expected_decision_digest_hex)
    {
        return error_response(
            "invalid_fence_request",
            "Exact decision and audit reason required",
            400,
        );
    }
    if let Some(r) = m.replay(db).await? {
        return Ok(r);
    }
    let row=bounded(db.prepare("SELECT state FROM v2_temp_copy_retirements WHERE attempt_id=?1 AND decision_digest_hex=?2")
        .bind(&[value_string(attempt),value_string(&input.expected_decision_digest_hex)])?.first::<String>(Some("state"))).await?;
    if row.as_deref() != Some("retire_committed") {
        return error_response(
            "unretire_conflict",
            "Only the exact pre-start committed decision may be unretired",
            409,
        );
    }
    // The row cannot disappear. A stale decision deliberately violates the
    // state CHECK/transition trigger, rolling back the audit and idempotency
    // row along with the mutation instead of recording a zero-row success.
    let update=db.prepare("UPDATE v2_temp_copy_retirements SET
        state=CASE WHEN state='retire_committed' AND decision_digest_hex=?2 THEN 'candidate' ELSE 'unretire_conflict' END,
        decision_digest_hex=NULL,hold_epoch=NULL,policy_epoch=NULL,retire_committed_at_ms=NULL,
        token_grant_revision=NULL,token_expires_at_ms=NULL,token_observed_at_ms=NULL
        WHERE attempt_id=?1")
        .bind(&[value_string(attempt),value_string(&input.expected_decision_digest_hex)])?;
    m.complete(
        db,
        vec![update],
        "v2_temp_unretired",
        attempt,
        &input.audit_reason,
        now,
        &json!({"attempt_id":attempt,"state":"candidate"}),
    )
    .await
}

/// Close one irreversibly logged start without deleting its surviving
/// object. The new disarmed log event is acknowledged before the old
/// deletion authority can become terminal and K4 can refresh.
pub(crate) async fn abandon_started(
    request: &mut Request,
    env: &Env,
    db: &D1Database,
    attempt: &str,
    now: u64,
) -> Result<Response> {
    let (m, input) = match Mutation::read::<AbandonStarted>(
        request,
        &format!("v2:retirement:abandon-started:{attempt}"),
        4096,
    )
    .await?
    {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    if !valid_audit_reason(&input.audit_reason)
        || !phase1::digest(&input.expected_decision_digest_hex)
        || input.expected_start_fence_seq == 0
    {
        return error_response(
            "invalid_fence_request",
            "Exact started decision and audit reason required",
            400,
        );
    }
    if allowlist(env) != Some(Vec::new()) || !legacy_gc_disabled(env) {
        return error_response(
            "abandon_started_conflict",
            "Disable both retirement allowlist and legacy external GC first",
            409,
        );
    }
    if let Some(r) = m.replay(db).await? {
        return Ok(r);
    }
    let existing = find_transition(db, &m.identity()).await?;
    let Some(lock) =
        Lock::acquire_after_free(db, now, if existing.is_some() { 0 } else { LOCK_MS }).await?
    else {
        return error_response(
            "retirement_lock_busy",
            "Abandonment requires a 120-second drained executor lock",
            409,
        );
    };
    let result = abandon_started_locked(env, db, &lock, &m, &input, attempt).await;
    lock.release(db).await?;
    result
}

#[expect(
    clippy::too_many_lines,
    reason = "serializes exact HEAD, immutable abandonment evidence and a restartable disarmed CAS"
)]
async fn abandon_started_locked(
    env: &Env,
    db: &D1Database,
    lock: &Lock,
    m: &Mutation,
    input: &AbandonStarted,
    attempt: &str,
) -> Result<Response> {
    if let Some(r) = resume_request(env, db, lock, m, "abandon_started").await? {
        return Ok(r);
    }
    let (Some(auth), Some(live)) = (authority(db).await?, read_fence(env).await?) else {
        return error_response(
            "abandon_started_conflict",
            "Initialized disarmed fence required",
            409,
        );
    };
    if live.contents.state != "disarmed"
        || live.contents.epoch != auth.epoch
        || log_reconciliation(db, &live.contents).await?.1 != Reconciliation::Exact
    {
        return error_response(
            "abandon_started_conflict",
            "Reconcile the exact disarmed D1/R2 head before abandonment",
            409,
        );
    }
    let Some(row) = exact_started(
        db,
        attempt,
        &input.expected_decision_digest_hex,
        input.expected_start_fence_seq,
    )
    .await?
    else {
        return error_response(
            "abandon_started_conflict",
            "Exact started retirement decision not found",
            409,
        );
    };
    if !canonical_key(&Buckets::load(env)?, &row) {
        return error_response(
            "abandon_started_conflict",
            "Only an exact canary temporary copy start may be abandoned",
            409,
        );
    }
    let head = head_payload(env, &row).await?;
    let now = worker::Date::now().as_millis();
    if !lock.held(db).await? {
        return error_response(
            "retirement_lock_busy",
            "Retirement executor lease is no longer live",
            409,
        );
    }
    // An actually absent object needs the original exact absence path,
    // never a fabricated presence observation or occupancy release.
    let Some(head) = head else {
        if row.state != "absent_confirmed" && !confirm_absence(env, db, lock, &row).await? {
            return error_response(
                "abandonment_absence_unconfirmed",
                "Exact absence and multipart drain not yet confirmed",
                409,
            );
        }
        return m.complete(db,vec![],"v2_temp_started_absence_reconciled",attempt,&input.audit_reason,now,
            &json!({"attempt_id":attempt,"outcome":"absent_confirmed","deleted":0,"fence":live})).await;
    };
    if row.state != "delete_started" || !identity_matches(&row, Some(&head)) {
        return error_response(
            "abandonment_identity_mismatch",
            "Retain unknown or changed object; original HEAD identity is required",
            409,
        );
    }
    // Dead orphans have no credential pin. Retain them without trusting
    // Google health: this closes only the old delete authority, not occupancy.
    // The D1 append guard independently binds the exact dead, non-winning attempt.
    let token_eligible = if row.class == "dead_orphan" {
        row.token_grant_revision.is_none()
            && row.token_expires_at_ms.is_none()
            && row.token_observed_at_ms.is_none()
    } else {
        row.token_grant_revision.is_some()
            && row.token_observed_at_ms.is_some()
            && row
                .token_expires_at_ms
                .is_some_and(|expiry| expiry <= now.saturating_add(600_000))
    };
    if !token_eligible || now < row.late_write_window_ends_at_ms {
        return error_response(
            "abandon_started_conflict",
            "Require an unpinned dead orphan or expired published token, after the late-write window",
            409,
        );
    }
    let evidence = AbandonmentEvidence {
        schema: "carrack-v2-temp-retirement-abandon/v1".into(),
        outcome: "retain".into(),
        transition_id: m.identity(),
        attempt_id: attempt.to_owned(),
        dataset_id: row.dataset_id.clone(),
        generation_seq: row.generation_seq,
        class: row.class.clone(),
        bucket: row.bucket.clone(),
        physical_key: row.physical_key.clone(),
        incarnation_id: row.incarnation_id.clone(),
        head,
        started_decision_digest_hex: input.expected_decision_digest_hex.clone(),
        started_fence_seq: input.expected_start_fence_seq,
        token_grant_revision: row.token_grant_revision,
        token_expires_at_ms: row.token_expires_at_ms,
        token_observed_at_ms: row.token_observed_at_ms,
        observed_at_ms: now,
        audit_reason: input.audit_reason.clone(),
    };
    let evidence_json = serde_json::to_string(&evidence)?;
    let digest = sha256_hex(evidence_json.as_bytes());
    let seq = live
        .contents
        .fence_seq
        .checked_add(1)
        .ok_or_else(|| phase1::invalid("Fence sequence overflow"))?;
    let target = Fence {
        state: "disarmed".into(),
        epoch: auth.epoch,
        fence_seq: seq,
        chain_hash: chain_hash(&live.contents.chain_hash, &digest)?,
    };
    let append=db.prepare("INSERT INTO v2_temp_retirement_fence_log(fence_seq,attempt_id,decision_digest_hex,prev_chain,chain_hash,
        created_at_ms,executor_lease_id,event_kind,abandoned_start_seq,abandonment_json)
        VALUES(?1,?2,?3,?4,?5,?6,?7,'abandon_started',?8,?9)")
        .bind(&[value_u64(seq)?,value_string(attempt),value_string(&digest),value_string(&live.contents.chain_hash),
            value_string(&target.chain_hash),value_u64(now)?,value_string(&lock.id),value_u64(input.expected_start_fence_seq)?,value_string(&evidence_json)])?;
    let transition = transition_insert(
        db,
        m,
        lock,
        "abandon_started",
        &live,
        &target,
        &auth,
        &input.audit_reason,
        now,
    )?;
    let charge = budget::operation_statement(
        db,
        row.generation_seq,
        &format!("fence-abandon:{digest}"),
        &Charge::operation(RolloutMeters {
            r2_class_a_ops: 1,
            r2_class_b_ops: 4,
            ..Default::default()
        })?,
        now,
    )?;
    bounded(batch_changes(db, vec![append, transition, charge])).await?;
    let pending = find_transition(db, &m.identity())
        .await?
        .ok_or_else(|| phase1::invalid("Abandonment intent missing"))?;
    match finish_transition(env, db, lock, &pending).await? {
        Some(v) => json_response(&v, 200),
        None => error_response(
            "fence_transition_pending",
            "Abandonment intent preserved; retry exact operation or status:reconcile",
            409,
        ),
    }
}

pub(crate) async fn rearm(
    request: &mut Request,
    env: &Env,
    db: &D1Database,
    now: u64,
) -> Result<Response> {
    let (m, input) = match Mutation::read::<Rearm>(request, "v2:retirement:rearm", 4096).await? {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    if !valid_audit_reason(&input.audit_reason) || allowlist(env) != Some(Vec::new()) {
        return error_response(
            "fence_rearm_conflict",
            "Rearm requires disabled datasets and explicit audit reason",
            409,
        );
    }
    let existing = find_transition(db, &m.identity()).await?;
    if existing.is_none() && lock_row(db).await?.free_for_ms(now) < LOCK_MS {
        return error_response(
            "fence_rearm_conflict",
            "Executor lock must be free for at least 120 seconds",
            409,
        );
    }
    let Some(lock) =
        Lock::acquire_after_free(db, now, if existing.is_some() { 0 } else { LOCK_MS }).await?
    else {
        return error_response(
            "retirement_lock_busy",
            "Retirement executor lock is active",
            409,
        );
    };
    let result = async {
        if let Some(response) = resume_request(env, db, &lock, &m, "rearm").await? {
            return Ok(response);
        }
        let (Some(config), Some(old), Some(live)) = (
            configured_epoch_nonce(env),
            authority(db).await?,
            read_fence(env).await?,
        ) else {
            return error_response(
                "fence_rearm_conflict",
                "Disarmed fence and new exact epoch/nonce required",
                409,
            );
        };
        if old.epoch != input.previous_epoch
            || config.epoch != input.epoch
            || config.epoch <= old.epoch
            || config.nonce_sha256_hex == old.nonce_sha256_hex
            || live.contents.state != "disarmed"
            || live.contents.epoch != old.epoch
            || live.contents.fence_seq != input.expected_fence_seq
            || live.contents.chain_hash != input.expected_chain_hash
        {
            return error_response(
                "fence_rearm_conflict",
                "Rearm requires the current disarmed head and a new epoch/nonce",
                409,
            );
        }
        let Some(disarmed) = reconcile_disarmed(env, db, &lock, live).await? else {
            return error_response(
                "fence_rearm_conflict",
                "Disarmed log has an unsafe discrepancy",
                409,
            );
        };
        // The irreversible started rows survive the transition. Only forward
        // recovery is permitted, and every eventual physical DELETE will
        // recheck current proof, scrubs, holds, pins and exact identity.
        let target = Fence {
            state: "armed".into(),
            epoch: config.epoch,
            ..disarmed.contents.clone()
        };
        let transition = persist_transition(
            db,
            &m,
            &lock,
            "rearm",
            &disarmed,
            &target,
            &config,
            &input.audit_reason,
            now,
        )
        .await?;
        match finish_transition(env, db, &lock, &transition).await? {
            Some(v) => json_response(&v, 200),
            None => error_response(
                "fence_transition_pending",
                "Rearm intent preserved; retry exact transition or status:reconcile",
                409,
            ),
        }
    }
    .await;
    lock.release(db).await?;
    result
}

pub(crate) async fn resolve_quarantine(
    request: &mut Request,
    env: &Env,
    db: &D1Database,
    attempt: &str,
    now: u64,
) -> Result<Response> {
    let (m, input) = match Mutation::read::<Unretire>(
        request,
        &format!("v2:retirement:resolve-quarantine:{attempt}"),
        4096,
    )
    .await?
    {
        Ok(v) => v,
        Err(r) => return Ok(r),
    };
    if !valid_audit_reason(&input.audit_reason)
        || !phase1::digest(&input.expected_decision_digest_hex)
    {
        return error_response(
            "invalid_fence_request",
            "Exact quarantined decision and audit reason required",
            400,
        );
    }
    if let Some(r) = m.replay(db).await? {
        return Ok(r);
    }
    let Some(lock) = Lock::acquire(db, now).await? else {
        return error_response(
            "retirement_lock_busy",
            "Wait for retirement executor lock",
            409,
        );
    };
    let result=async{
        let live=read_fence(env).await?;
        if live.as_ref().is_none_or(|f|f.contents.state!="disarmed")||pending_transition(db).await?.is_some(){
            return error_response("quarantine_resolution_conflict","Disarmed fence required for nondestructive resolution",409);
        }
        let Some(row)=db.prepare("SELECT r.*,a.late_write_window_ends_at_ms FROM v2_temp_copy_retirements r JOIN v2_write_attempts a USING(attempt_id)
            WHERE r.attempt_id=?1 AND r.state='quarantined' AND r.decision_digest_hex=?2")
            .bind(&[value_string(attempt),value_string(&input.expected_decision_digest_hex)])?.first::<Retirement>(None).await? else{
                return error_response("quarantine_resolution_conflict","Exact quarantined decision missing",409);
        };
        let head=head_payload(env,&row).await?;
        if !identity_matches(&row,head.as_ref())||!lock.held(db).await?{
            return error_response("quarantine_identity_mismatch","Unknown or changed object must be retained",409);
        }
        let hash=sha256_hex(serde_json::to_vec(&json!({"attempt":attempt,"key":row.physical_key,"incarnation":row.incarnation_id,"head":head}))?);
        let resolution=db.prepare("INSERT INTO v2_temp_quarantine_resolutions(resolution_id,attempt_id,decision_digest_hex,exact_identity_sha256_hex,observed_at_ms,audit_reason)
            VALUES(?1,?2,?3,?4,?5,?6)").bind(&[value_string(&m.identity()),value_string(attempt),value_string(&input.expected_decision_digest_hex),
                value_string(&hash),value_u64(now)?,value_string(&input.audit_reason)])?;
        let reset=db.prepare("UPDATE v2_temp_copy_retirements SET state=CASE WHEN state='quarantined' AND decision_digest_hex=?2 THEN 'candidate' ELSE 'conflict' END,
            decision_digest_hex=NULL,hold_epoch=NULL,policy_epoch=NULL,retire_committed_at_ms=NULL,
            token_grant_revision=NULL,token_expires_at_ms=NULL,token_observed_at_ms=NULL WHERE attempt_id=?1")
            .bind(&[value_string(attempt),value_string(&input.expected_decision_digest_hex)])?;
        m.complete(db,vec![resolution,reset],"v2_temp_quarantine_resolved",attempt,&input.audit_reason,now,&json!({"attempt_id":attempt,"state":"candidate","deleted":0})).await
    }.await;
    lock.release(db).await?;
    result
}

pub(crate) async fn fence_clearable(env: &Env, db: &D1Database) -> Result<bool> {
    let (Some(live), Some(auth)) = (read_fence(env).await?, authority(db).await?) else {
        return Ok(false);
    };
    if live.contents.epoch != auth.epoch
        || log_reconciliation(db, &live.contents).await?.1 != Reconciliation::Exact
        || pending_transition(db).await?.is_some()
        || !retirement_rows(db, "quarantined", 1).await?.is_empty()
    {
        return Ok(false);
    }
    // Started rows are not silently abandoned and need not be gone before
    // forward rearm. An unknown present identity still forbids clearing.
    let count = db
        .prepare(
            "SELECT COUNT(*) AS count FROM v2_temp_copy_retirements WHERE state='delete_started'",
        )
        .first::<u64>(Some("count"))
        .await?
        .unwrap_or(u64::MAX);
    if count > 48 {
        return Ok(false);
    }
    for row in retirement_rows(db, "delete_started", 49).await? {
        let head = head_payload(env, &row).await?;
        if head.is_some() && !identity_matches(&row, head.as_ref()) {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retirement_requires_a_full_verified_wave_token_reserve() {
        let now = 1_000_000;
        let mut ready = TokenReadiness {
            account_id: phase1::ACCOUNT_ID.into(),
            sink_id: phase1::SINK_ID.into(),
            grant_id: phase1::GRANT_ID.into(),
            endpoint_generation: phase1::ENDPOINT.into(),
            drive_id: "my_drive".into(),
            root_folder_id: "root".into(),
            grant_revision: 1,
            access_expires_at_ms: now + MIN_WAVE_TOKEN_MS,
            observed_at_ms: now,
            has_access_token: true,
            activity_busy: false,
        };
        assert!(ready.ready(now));
        ready.access_expires_at_ms -= 1;
        assert!(!ready.ready(now));
        ready.access_expires_at_ms += 1;
        ready.activity_busy = true;
        assert!(!ready.ready(now));
        ready.activity_busy = false;
        ready.observed_at_ms = now - 15_001;
        assert!(!ready.ready(now));
        // Maximum single-lane post-drain lookups fit inside the freshness
        // window and the 50m reservation including the DO 10m floor.
        // The SQL freeze-count regression independently enforces the 24-object ceiling.
    }

    #[test]
    fn draining_rows_do_not_consume_actionable_slots_and_work_rotates() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE v2_temp_copy_retirements(attempt_id,state,retire_committed_at_ms,hold_epoch,policy_epoch,created_at_ms);
            CREATE TABLE v2_write_attempts(attempt_id,late_write_window_ends_at_ms);
            CREATE TABLE v2_temp_retirement_inspections(attempt_id,inspected_at_ms);
            CREATE TABLE control_hold_state(singleton,hold_epoch,policy_epoch);
            INSERT INTO control_hold_state VALUES(1,1,1);").unwrap();
        for i in 0..6 {
            db.execute("INSERT INTO v2_write_attempts VALUES(?1,0)", [i])
                .unwrap();
            db.execute(
                "INSERT INTO v2_temp_copy_retirements VALUES(?1,'retire_committed',?2,1,1,?1)",
                [i, if i < 4 { 1_000_000 } else { 0 }],
            )
            .unwrap();
        }
        let next = || {
            db.prepare(ACTIONABLE_RETIREMENTS_SQL)
                .unwrap()
                .query_map([1_000_000, 1], |r| r.get::<_, i64>(0))
                .unwrap()
                .collect::<std::result::Result<Vec<_>, _>>()
                .unwrap()
        };
        assert_eq!(next(), [4]);
        // A stuck started row may initially be the oldest actionable
        // entry. Even with a single action slot, inspecting it rotates it
        // behind a drained committed decision rather than pinning the lane.
        db.execute(
            "UPDATE v2_temp_copy_retirements SET state='delete_started' WHERE attempt_id=0",
            [],
        )
        .unwrap();
        assert_eq!(next(), [0]);
        db.execute(
            "INSERT INTO v2_temp_retirement_inspections VALUES(0,1000000)",
            [],
        )
        .unwrap();
        assert_eq!(next(), [4]);
        db.execute(
            "INSERT INTO v2_temp_retirement_inspections VALUES(4,1000000)",
            [],
        )
        .unwrap();
        assert_eq!(next(), [5]);
        db.execute(
            "INSERT INTO v2_temp_retirement_inspections VALUES(5,1000001)",
            [],
        )
        .unwrap();
        assert_eq!(next(), [0]);
    }

    #[test]
    fn pending_append_is_exactly_one_valid_chain_extension() {
        let fence = Fence {
            state: "armed".into(),
            epoch: 1,
            fence_seq: 0,
            chain_hash: ZERO.into(),
        };
        let digest = "ab".repeat(32);
        let head = LogHead {
            fence_seq: 1,
            chain_hash: chain_hash(ZERO, &digest).unwrap(),
            prev_chain: ZERO.into(),
            decision_digest_hex: digest,
            event_kind: "delete_start".into(),
        };
        assert_eq!(
            reconciliation(&fence, &head, Some(ZERO)),
            Reconciliation::PendingAppend
        );
        assert_eq!(
            reconciliation(
                &fence,
                &LogHead {
                    fence_seq: 2,
                    ..head.clone()
                },
                Some(ZERO)
            ),
            Reconciliation::Conflict
        );
        assert_eq!(
            reconciliation(&fence, &head, Some(&"12".repeat(32))),
            Reconciliation::Conflict
        );
        let advanced = Fence {
            fence_seq: 1,
            chain_hash: head.chain_hash.clone(),
            ..fence
        };
        assert_eq!(
            reconciliation(&advanced, &LogHead::default(), None),
            Reconciliation::Conflict
        );
        assert_eq!(
            reconciliation(&advanced, &head, Some(&head.chain_hash)),
            Reconciliation::Exact
        );
    }
    #[test]
    fn early_retirement_needs_an_immutable_source_pin() {
        let plan = phase1::ObjectPlanRow {
            ordinal: "D0".into(),
            role: "data".into(),
            plaintext_sha256_hex: "ab".repeat(32),
            plaintext_bytes: 16_384,
            ciphertext_bytes: 16_464,
            wire_version: 4,
            frozen_manifest_sha256_hex: "cd".repeat(32),
            member_range_digest_hex: Some("ef".repeat(32)),
            frame_manifest_digest_hex: "12".repeat(32),
            plan_binding_digest_hex: "34".repeat(32),
        };
        let mut pin = ImmutableSourcePin {
            plan_binding_digest_hex: plan.plan_binding_digest_hex.clone(),
            plaintext_sha256_hex: plan.plaintext_sha256_hex.clone(),
            plaintext_bytes: plan.plaintext_bytes,
            immutable_locator_digest_hex: "56".repeat(32),
            retained_until_commit_and_drills: true,
        };
        assert!(!after_sink_copy_verified(true, true, &plan, None));
        assert!(!after_sink_copy_verified(false, true, &plan, Some(&pin)));
        assert!(after_sink_copy_verified(true, true, &plan, Some(&pin)));
        pin.plaintext_bytes += 1;
        assert!(!after_sink_copy_verified(true, true, &plan, Some(&pin)));
    }
    #[test]
    fn multipart_absence_requires_exact_nontruncated_empty_response() {
        let empty = "<ListMultipartUploadsResult><Prefix>exact</Prefix><IsTruncated>false</IsTruncated></ListMultipartUploadsResult>";
        assert!(empty_multipart_inventory(empty, "exact"));
        assert!(!empty_multipart_inventory(empty, "other"));
        assert!(!empty_multipart_inventory(
            &empty.replace("false", "true"),
            "exact"
        ));
        assert!(!empty_multipart_inventory(
            &empty.replace(
                "</ListMultipartUploadsResult>",
                "<Upload><Key>exact</Key></Upload></ListMultipartUploadsResult>"
            ),
            "exact"
        ));
    }
}

/// Target-scoped drill batching. A batch is a durable snapshot/freeze,
/// not a restore authority or an instruction for a runner to discover
/// newer generations. P2-08 consumes these internal functions.
#[allow(dead_code, reason = "P2-08 consumes bounded shadow drill batches")]
pub(crate) mod shadow_batch {
    use super::{DAY_MS, phase1};
    use crate::{
        cf_v2_early_retirement::RepairCapability,
        cf_v2_phase1_common::shadow::{Operation, canonical_digest, require},
        cf_v2_phase1_drill::shadow::{DrillTarget, target_set_digest},
        cf_v2_rollout_budget::shadow::{CapacitySnapshot, GenerationPlan},
        dataset_policy_support::{value_string, value_u64},
    };
    use serde::{Deserialize, Serialize};
    use serde_json::json;
    use worker::{Result, d1::D1Database};

    #[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[serde(rename_all = "snake_case")]
    pub(crate) enum Reason {
        Initial,
        TwoWindows,
        Age,
        Capacity,
        Quarterly,
    }

    impl Reason {
        const fn as_str(self) -> &'static str {
            match self {
                Self::Initial => "initial",
                Self::TwoWindows => "two_windows",
                Self::Age => "age",
                Self::Capacity => "capacity",
                Self::Quarterly => "quarterly",
            }
        }
    }

    #[derive(Clone, Copy, Debug)]
    pub(crate) struct BatchPressure {
        pub(crate) initial: bool,
        pub(crate) newly_unqualified: u64,
        pub(crate) first_unqualified_commit_ms: u64,
        pub(crate) next_fits: bool,
        pub(crate) quarterly_due: bool,
    }

    pub(crate) fn reason(p: BatchPressure, now: u64) -> Option<Reason> {
        if p.newly_unqualified == 0 {
            return p.quarterly_due.then_some(Reason::Quarterly);
        }
        if p.initial {
            Some(Reason::Initial)
        } else if p.newly_unqualified >= 2 {
            Some(Reason::TwoWindows)
        } else if now.saturating_sub(p.first_unqualified_commit_ms) >= DAY_MS {
            Some(Reason::Age)
        } else if !p.next_fits {
            Some(Reason::Capacity)
        } else {
            p.quarterly_due.then_some(Reason::Quarterly)
        }
    }

    /// The head-freeze exception is capacity/repair preflight only. It
    /// never changes a D1 head, clears a hold, assumes a pending release
    /// or dispatches repair (P2-09 owns those operations).
    #[derive(Clone, Copy, Debug, Default)]
    #[expect(
        clippy::struct_excessive_bools,
        reason = "independent repair/admission predicates"
    )]
    pub(crate) struct FreezeGate {
        pub(crate) open_confirmed_loss: bool,
        pub(crate) drill_frozen: bool,
        pub(crate) drill_failed: bool,
        pub(crate) exact_unchanged_head: bool,
        pub(crate) live_ordinary_reservation: bool,
        pub(crate) verified_repair_source: bool,
        pub(crate) eligible_successor_incident: bool,
        pub(crate) no_other_holds: bool,
        pub(crate) capacity_fits: bool,
    }

    pub(crate) fn ordinary_allowed(g: FreezeGate) -> bool {
        !g.open_confirmed_loss
            && !g.drill_frozen
            && !g.drill_failed
            && g.exact_unchanged_head
            && !g.live_ordinary_reservation
            && g.no_other_holds
            && g.capacity_fits
    }

    pub(crate) fn repair_only_allowed(g: FreezeGate, capability: RepairCapability) -> bool {
        capability.enabled()
            && (g.open_confirmed_loss || g.drill_failed)
            && g.eligible_successor_incident
            && g.verified_repair_source
            && g.exact_unchanged_head
            && !g.live_ordinary_reservation
            && g.no_other_holds
            && g.capacity_fits
    }

    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[expect(clippy::struct_field_names, reason = "durable batch wire identity")]
    pub(crate) struct Batch {
        pub(crate) batch_id: String,
        pub(crate) enrollment_id: String,
        pub(crate) anchor_revision: u64,
        pub(crate) anchor_sha256_hex: String,
        pub(crate) head_reservation_id: String,
        pub(crate) head_generation_seq: u64,
        pub(crate) target_set_sha256_hex: String,
        pub(crate) captured_at_ms: u64,
        pub(crate) reason: Reason,
        pub(crate) targets: Vec<DrillTarget>,
    }

    #[derive(Debug, Deserialize)]
    struct Head {
        enrollment_id: String,
        archive_id: String,
        anchor_revision: u64,
        anchor_sha256_hex: String,
        reservation_id: String,
        generation_seq: u64,
    }

    #[derive(Debug, Deserialize)]
    struct Target {
        reservation_id: String,
        proof_id: String,
        terminal_at_ms: u64,
        previously_qualified: u8,
    }

    // A historical dual-mode result is only useful for distinguishing a
    // renewal from a newly committed window. Eligibility always uses the
    // live per-generation qualification view, never this historical bit.
    const TARGETS_SQL:&str="SELECT g.reservation_id,p.proof_id,g.terminal_at_ms,
      EXISTS(SELECT 1 FROM v2_shadow_drill_mode_evidence a JOIN v2_shadow_drill_mode_evidence b USING(reservation_id,proof_id,batch_id)
        WHERE a.reservation_id=g.reservation_id AND a.proof_id=p.proof_id
          AND a.mode='api_clean_restore' AND b.mode='local_dir_restore'
          AND a.custody_domain!=b.custody_domain AND a.disposition='qualified' AND b.disposition='qualified') AS previously_qualified
      FROM v2_shadow_generations g JOIN v2_shadow_proofs p USING(reservation_id)
      WHERE g.enrollment_id=?1 AND g.generation_seq<=?2 AND g.state='committed'
        AND NOT EXISTS(SELECT 1 FROM v2_shadow_drill_qualification q WHERE q.reservation_id=g.reservation_id AND q.proof_id=p.proof_id)
        AND NOT EXISTS(SELECT 1 FROM v2_shadow_loss_incidents i WHERE i.affected_reservation_id=g.reservation_id AND i.kind='committed_loss')
        AND NOT EXISTS(SELECT 1 FROM v2_shadow_supersession_links l JOIN v2_shadow_generations successor
          ON successor.reservation_id=l.successor_reservation_id WHERE l.affected_reservation_id=g.reservation_id AND successor.state='committed')
      ORDER BY previously_qualified,g.terminal_at_ms,g.generation_seq LIMIT 3";

    // One active batch per enrollment, except for a loss confirmed after
    // the old snapshot. In that case a new healthy-target batch can
    // qualify remaining members; the old batch still cannot complete
    // until all its own targets have a positive result or confirmed loss.
    const OPEN_BATCH_SQL:&str="SELECT 1 AS allowed FROM v2_shadow_drill_batches b JOIN v2_shadow_drill_batch_seals z USING(batch_id)
      WHERE b.enrollment_id=?1 AND NOT EXISTS(SELECT 1 FROM v2_shadow_drill_batch_completions c WHERE c.batch_id=b.batch_id)
        AND NOT EXISTS(SELECT 1 FROM v2_shadow_drill_targets t JOIN v2_shadow_loss_incidents i ON i.affected_reservation_id=t.reservation_id
          AND i.affected_proof_id=t.proof_id WHERE t.batch_id=b.batch_id AND i.kind='committed_loss' AND i.confirmed_at_ms>b.captured_at_ms)";

    const HEADS_SQL:&str="SELECT a.enrollment_id,e.archive_id,a.anchor_revision,a.anchor_sha256_hex,a.reservation_id,a.generation_seq
      FROM v2_shadow_anchored_heads a JOIN v2_shadow_enrollments e USING(enrollment_id)
      JOIN v2_shadow_heads h ON h.archive_id=e.archive_id AND h.reservation_id=a.reservation_id
      WHERE a.anchor_revision=(SELECT MAX(x.anchor_revision) FROM v2_shadow_anchored_heads x WHERE x.enrollment_id=a.enrollment_id)
        AND NOT EXISTS(SELECT 1 FROM v2_shadow_drill_batches b JOIN v2_shadow_drill_batch_seals z USING(batch_id)
          WHERE b.enrollment_id=a.enrollment_id
            AND NOT EXISTS(SELECT 1 FROM v2_shadow_drill_batch_completions c WHERE c.batch_id=b.batch_id)
            AND NOT EXISTS(SELECT 1 FROM v2_shadow_drill_targets t JOIN v2_shadow_loss_incidents i
              ON i.affected_reservation_id=t.reservation_id AND i.affected_proof_id=t.proof_id
              WHERE t.batch_id=b.batch_id AND i.kind='committed_loss' AND i.confirmed_at_ms>b.captured_at_ms))
        AND EXISTS(SELECT 1 FROM v2_shadow_generations g JOIN v2_shadow_proofs p USING(reservation_id)
          WHERE g.enrollment_id=a.enrollment_id AND g.state='committed'
           AND NOT EXISTS(SELECT 1 FROM v2_shadow_drill_qualification q WHERE q.reservation_id=g.reservation_id)
           AND NOT EXISTS(SELECT 1 FROM v2_shadow_loss_incidents i WHERE i.affected_reservation_id=g.reservation_id AND i.kind='committed_loss'))
      ORDER BY (SELECT MIN(g.terminal_at_ms) FROM v2_shadow_generations g WHERE g.enrollment_id=a.enrollment_id AND g.state='committed'
          AND NOT EXISTS(SELECT 1 FROM v2_shadow_drill_qualification q WHERE q.reservation_id=g.reservation_id)
          AND NOT EXISTS(SELECT 1 FROM v2_shadow_loss_incidents i WHERE i.affected_reservation_id=g.reservation_id AND i.kind='committed_loss')),
        a.enrollment_id LIMIT 24";

    /// Exact proposed ordinary windows supplied by Control planning. An
    /// insufficient footprint anywhere at the shared cap flushes the
    /// oldest due healthy batch, not just the requesting enrollment.
    pub(crate) struct NextWindow<'a> {
        pub(crate) archive_id: &'a str,
        pub(crate) generation_seq: u64,
        pub(crate) plan: &'a GenerationPlan,
    }

    pub(crate) async fn next_fits(db: &D1Database, next: &NextWindow<'_>) -> Result<bool> {
        let snapshot = CapacitySnapshot::load(db, next.archive_id, next.generation_seq).await?;
        Ok(snapshot.ordinary(next.plan).is_ok())
    }

    /// Bounded page, oldest first. Scope loss and failed drills do not
    /// suppress integrity work in another enrollment. The returned batches
    /// are already durable, and their seal has frozen ordinary D1 work.
    pub(crate) async fn freeze_due(
        db: &D1Database,
        proposed: &[NextWindow<'_>],
        now: u64,
    ) -> Result<Vec<Batch>> {
        require(
            proposed.len() <= 24,
            "Bounded exact shadow pressure preflight required",
        )?;
        let protected = db
            .prepare("SELECT protected_total_bytes FROM v2_shadow_shared_capacity")
            .first::<u64>(Some("protected_total_bytes"))
            .await?
            .ok_or_else(|| phase1::invalid("Missing exact shared capacity ledger"))?;
        // At the hard protected ceiling no positive next ordinary plan
        // fits, even if that enrollment cannot propose another window
        // while held by a confirmed loss.
        let mut capacity_pressure =
            protected >= carrack_backup_contract::dataset_policy::SHADOW_CAPACITY_BYTES;
        for next in proposed {
            capacity_pressure |= !next_fits(db, next).await?;
        }
        let heads = db.prepare(HEADS_SQL).all().await?.results::<Head>()?;
        let mut batches = Vec::new();
        for head in heads {
            if db
                .prepare(OPEN_BATCH_SQL)
                .bind(&[value_string(&head.enrollment_id)])?
                .first::<phase1::Presence>(None)
                .await?
                .is_some()
            {
                continue;
            }
            let mut targets = db
                .prepare(TARGETS_SQL)
                .bind(&[
                    value_string(&head.enrollment_id),
                    value_u64(head.generation_seq)?,
                ])?
                .all()
                .await?
                .results::<Target>()?;
            let newly_unqualified = targets
                .iter()
                .filter(|t| t.previously_qualified == 0)
                .count() as u64;
            let Some(first) = targets.first() else {
                continue;
            };
            let Some(reason) = reason(
                BatchPressure {
                    initial: head.generation_seq == 1 && newly_unqualified == 1,
                    newly_unqualified,
                    first_unqualified_commit_ms: first.terminal_at_ms,
                    next_fits: !capacity_pressure,
                    quarterly_due: targets.iter().any(|t| t.previously_qualified != 0),
                },
                now,
            ) else {
                continue;
            };
            targets.truncate(if reason == Reason::Initial { 1 } else { 2 });
            let mut targets: Vec<_> = targets
                .into_iter()
                .map(|t| DrillTarget {
                    reservation_id: t.reservation_id,
                    proof_id: t.proof_id,
                })
                .collect();
            targets.sort_by(|a, b| a.reservation_id.cmp(&b.reservation_id));
            let target_set_sha256_hex = target_set_digest(&targets)?;
            let key = phase1::random_operation_id("shadow-drill-batch")?;
            let batch = Batch {
                batch_id: key.replace(':', "-"),
                enrollment_id: head.enrollment_id,
                anchor_revision: head.anchor_revision,
                anchor_sha256_hex: head.anchor_sha256_hex,
                head_reservation_id: head.reservation_id,
                head_generation_seq: head.generation_seq,
                target_set_sha256_hex,
                captured_at_ms: now,
                reason,
                targets,
            };
            // Do not let a raced batch or head abort the other enrollment's
            // progress. The transaction itself fails closed.
            if seal(db, &key, &batch, &head.archive_id).await.is_ok() {
                batches.push(batch);
            }
        }
        Ok(batches)
    }

    async fn seal(db: &D1Database, key: &str, b: &Batch, archive_id: &str) -> Result<()> {
        let op = Operation::new("drill-batch:seal", key, b)?;
        if op.replay(db).await?.is_some() {
            return Ok(());
        }
        require(
            target_set_digest(&b.targets)? == b.target_set_sha256_hex,
            "Exact canonical batch target set required",
        )?;
        let sql=format!("INSERT INTO v2_shadow_drill_batches
          VALUES(CASE WHEN EXISTS(SELECT 1 FROM v2_shadow_anchored_heads a JOIN v2_shadow_heads h ON h.archive_id=?8
              WHERE a.enrollment_id=?2 AND a.anchor_revision=?3 AND a.anchor_sha256_hex=?9
                AND a.reservation_id=h.reservation_id AND h.generation_seq=?10
                AND h.reservation_id=?11 AND h.checkpoint_sha256=a.checkpoint_sha256_hex)
             AND NOT EXISTS({}) THEN ?1 ELSE NULL END,?2,?3,?4,?5,?6,?7)",
             OPEN_BATCH_SQL.replace("?1","?2"));
        let mut writes = vec![db.prepare(sql).bind(&[
            value_string(&b.batch_id),
            value_string(&b.enrollment_id),
            value_u64(b.anchor_revision)?,
            value_u64(b.targets.len() as u64)?,
            value_string(&b.target_set_sha256_hex),
            value_u64(b.captured_at_ms)?,
            value_string(b.reason.as_str()),
            value_string(archive_id),
            value_string(&b.anchor_sha256_hex),
            value_u64(b.head_generation_seq)?,
            value_string(&b.head_reservation_id),
        ])?];
        for target in &b.targets {
            writes.push(
                db.prepare("INSERT INTO v2_shadow_drill_targets VALUES(?1,?2,?3)")
                    .bind(&[
                        value_string(&b.batch_id),
                        value_string(&target.reservation_id),
                        value_string(&target.proof_id),
                    ])?,
            );
        }
        writes.push(
            db.prepare("INSERT INTO v2_shadow_drill_batch_seals VALUES(?1,?2)")
                .bind(&[value_string(&b.batch_id), value_u64(b.captured_at_ms)?])?,
        );
        op.complete_checked(
            db,
            &mut writes,
            "shadow_drill_batch_sealed",
            &b.batch_id,
            "Freeze exact anchored target batch",
            b.captured_at_ms,
            json!({"batch_id":b.batch_id,"target_set_sha256_hex":b.target_set_sha256_hex}),
            Some(1),
        )
        .await?;
        Ok(())
    }

    #[derive(Deserialize)]
    struct PendingBatch {
        batch_id: String,
        enrollment_id: String,
        anchor_revision: u64,
        anchor_sha256_hex: String,
        head_reservation_id: String,
        head_generation_seq: u64,
        target_set_sha256_hex: String,
        captured_at_ms: u64,
        reason: Reason,
        target_count: u64,
    }

    /// Recover immutable sealed work after an ambiguous scheduling
    /// response. The runner consumes this exact snapshot rather than
    /// discovering the current head or choosing its target generations.
    pub(crate) async fn pending_batches(db: &D1Database) -> Result<Vec<Batch>> {
        let rows=db.prepare("SELECT b.batch_id,b.enrollment_id,b.anchor_revision,a.anchor_sha256_hex,
            a.reservation_id AS head_reservation_id,a.generation_seq AS head_generation_seq,
            b.target_set_sha256_hex,b.captured_at_ms,b.reason,b.target_count
          FROM v2_shadow_drill_batches b JOIN v2_shadow_drill_batch_seals z USING(batch_id)
          JOIN v2_shadow_anchored_heads a USING(enrollment_id,anchor_revision)
          WHERE NOT EXISTS(SELECT 1 FROM v2_shadow_drill_batch_completions c WHERE c.batch_id=b.batch_id)
            AND NOT EXISTS(SELECT 1 FROM v2_shadow_drill_targets t JOIN v2_shadow_loss_incidents i
              ON i.affected_reservation_id=t.reservation_id AND i.affected_proof_id=t.proof_id
              WHERE t.batch_id=b.batch_id AND i.kind='committed_loss' AND i.confirmed_at_ms>b.captured_at_ms)
          ORDER BY b.captured_at_ms,b.enrollment_id,b.batch_id LIMIT 24")
          .all().await?.results::<PendingBatch>()?;
        let mut batches = Vec::new();
        for row in rows {
            let targets=db.prepare("SELECT reservation_id,proof_id FROM v2_shadow_drill_targets WHERE batch_id=?1 ORDER BY reservation_id LIMIT 3")
                .bind(&[value_string(&row.batch_id)])?.all().await?.results::<DrillTarget>()?;
            require(
                targets.len() as u64 == row.target_count
                    && target_set_digest(&targets)? == row.target_set_sha256_hex,
                "Immutable sealed shadow target set drifted",
            )?;
            batches.push(Batch {
                batch_id: row.batch_id,
                enrollment_id: row.enrollment_id,
                anchor_revision: row.anchor_revision,
                anchor_sha256_hex: row.anchor_sha256_hex,
                head_reservation_id: row.head_reservation_id,
                head_generation_seq: row.head_generation_seq,
                target_set_sha256_hex: row.target_set_sha256_hex,
                captured_at_ms: row.captured_at_ms,
                reason: row.reason,
                targets,
            });
        }
        Ok(batches)
    }

    #[derive(Debug, Deserialize, Serialize)]
    pub(crate) struct Excluded {
        pub(crate) reservation_id: String,
        pub(crate) generation_seq: u64,
        pub(crate) proof_id: String,
        pub(crate) incident_id: String,
    }

    /// Only exact losses confirmed and open at the pinned snapshot. This
    /// is additional metadata for the signed whole-chain drill; the receipt
    /// owner independently checks every proof/root, disposition, and seal.
    pub(crate) async fn exclusions(db: &D1Database, batch_id: &str) -> Result<Vec<Excluded>> {
        db.prepare("SELECT g.reservation_id,g.generation_seq,p.proof_id,i.incident_id
          FROM v2_shadow_drill_batches b JOIN v2_shadow_anchored_heads a USING(enrollment_id,anchor_revision)
          JOIN v2_shadow_generations g ON g.enrollment_id=b.enrollment_id AND g.generation_seq<=a.generation_seq AND g.state='committed'
          JOIN v2_shadow_proofs p ON p.reservation_id=g.reservation_id
          JOIN v2_shadow_loss_incidents i ON i.affected_reservation_id=g.reservation_id AND i.affected_proof_id=p.proof_id
          WHERE b.batch_id=?1 AND i.kind='committed_loss' AND i.confirmed_at_ms<=b.captured_at_ms
            AND NOT EXISTS(SELECT 1 FROM v2_shadow_incident_resolutions r WHERE r.incident_id=i.incident_id AND r.resolved_at_ms<=b.captured_at_ms)
          ORDER BY g.generation_seq LIMIT 4097")
          .bind(&[value_string(batch_id)])?.all().await?.results()
    }

    const COMPLETABLE_SQL:&str="SELECT 1 AS allowed FROM v2_shadow_drill_batches b JOIN v2_shadow_drill_batch_seals z USING(batch_id)
      WHERE b.batch_id=?1 AND NOT EXISTS(SELECT 1 FROM v2_shadow_drill_batch_completions c WHERE c.batch_id=b.batch_id)
       AND NOT EXISTS(SELECT 1 FROM v2_shadow_drill_targets t WHERE t.batch_id=b.batch_id
         AND NOT EXISTS(SELECT 1 FROM v2_shadow_loss_incidents i WHERE i.affected_reservation_id=t.reservation_id AND i.affected_proof_id=t.proof_id
           AND i.kind='committed_loss')
         AND (NOT EXISTS(SELECT 1 FROM v2_shadow_drill_qualification q WHERE q.reservation_id=t.reservation_id AND q.proof_id=t.proof_id)
           OR NOT EXISTS(SELECT 1 FROM v2_shadow_full_scrub_qualified s WHERE s.reservation_id=t.reservation_id)
           OR (b.reason='initial' AND EXISTS(SELECT 1 FROM v2_shadow_occupancy o WHERE o.reservation_id=t.reservation_id AND o.released_at_ms IS NULL))))";

    pub(crate) async fn complete(db: &D1Database, batch_id: &str, now: u64) -> Result<bool> {
        if db
            .prepare(COMPLETABLE_SQL)
            .bind(&[value_string(batch_id)])?
            .first::<phase1::Presence>(None)
            .await?
            .is_none()
        {
            return Ok(false);
        }
        let evidence =
            canonical_digest(&("carrack-v2-shadow-drill-batch-completion/v1", batch_id, now))?;
        let sql=format!("INSERT INTO v2_shadow_drill_batch_completions
           VALUES(CASE WHEN EXISTS({COMPLETABLE_SQL}) THEN ?1 ELSE NULL END,?2,?3,'Exact healthy targets qualified and scrubbed; loss holds remain')");
        crate::d1_compat::batch_changes(
            db,
            vec![db.prepare(sql).bind(&[
                value_string(batch_id),
                value_u64(now)?,
                value_string(&evidence),
            ])?],
        )
        .await?;
        Ok(true)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use carrack_backup_contract::dataset_policy::shadow_shared_capacity_fits;
        const GIB: u64 = 1 << 30;

        #[test]
        fn batch_bounds_and_shared_pressure_do_not_assume_future_release() {
            let p = BatchPressure {
                initial: false,
                newly_unqualified: 1,
                first_unqualified_commit_ms: 10,
                next_fits: true,
                quarterly_due: false,
            };
            assert_eq!(reason(p, 10 + DAY_MS - 1), None);
            assert_eq!(reason(p, 10 + DAY_MS), Some(Reason::Age));
            assert_eq!(
                reason(BatchPressure { initial: true, ..p }, 10),
                Some(Reason::Initial)
            );
            assert_eq!(
                reason(
                    BatchPressure {
                        newly_unqualified: 2,
                        ..p
                    },
                    10
                ),
                Some(Reason::TwoWindows)
            );
            assert!(!shadow_shared_capacity_fits(5 * GIB + 1, 3 * GIB, 0));
            assert_eq!(
                reason(
                    BatchPressure {
                        next_fits: false,
                        ..p
                    },
                    10
                ),
                Some(Reason::Capacity)
            );
            assert!(shadow_shared_capacity_fits(5 * GIB, 3 * GIB, 0));
            assert!(shadow_shared_capacity_fits(8 * GIB, 3 * GIB, 3 * GIB));
            assert!(!shadow_shared_capacity_fits(8 * GIB + 1, 3 * GIB, 3 * GIB));
        }

        #[test]
        fn repair_only_freeze_exception_requires_wave_two_exact_head_and_capacity() {
            let g = FreezeGate {
                open_confirmed_loss: true,
                drill_frozen: true,
                drill_failed: true,
                exact_unchanged_head: true,
                verified_repair_source: true,
                eligible_successor_incident: true,
                no_other_holds: true,
                capacity_fits: shadow_shared_capacity_fits(8 * GIB, 3 * GIB, 3 * GIB),
                ..Default::default()
            };
            let cap = RepairCapability {
                wave: 2,
                repair_enabled: true,
                switch_enabled: true,
            };
            assert!(!ordinary_allowed(g));
            assert!(!repair_only_allowed(g, RepairCapability::default()));
            assert!(repair_only_allowed(g, cap));
            assert!(!repair_only_allowed(
                FreezeGate {
                    live_ordinary_reservation: true,
                    ..g
                },
                cap
            ));
            assert!(!repair_only_allowed(
                FreezeGate {
                    exact_unchanged_head: false,
                    ..g
                },
                cap
            ));
            assert!(!repair_only_allowed(
                FreezeGate {
                    capacity_fits: false,
                    ..g
                },
                cap
            ));
            assert!(!repair_only_allowed(
                FreezeGate {
                    verified_repair_source: false,
                    ..g
                },
                cap
            ));
            assert!(!repair_only_allowed(
                FreezeGate {
                    eligible_successor_incident: false,
                    ..g
                },
                cap
            ));
            assert!(!repair_only_allowed(
                FreezeGate {
                    no_other_holds: false,
                    ..g
                },
                cap
            ));
            // The unrelated enrollment's ordinary lane is independently
            // eligible only after actual occupancy drains.
            assert!(ordinary_allowed(FreezeGate {
                open_confirmed_loss: false,
                drill_frozen: false,
                drill_failed: false,
                ..g
            }));
        }
    }
}

/// Independent shadow temporary-copy fence, scheduled after canary work.
pub(crate) mod shadow {
    use super::{
        Buckets, DAY_MS, DRAIN_MS, LOCK_LEASE_MS, MAX_WAVE_COPIES, MIN_WAVE_TOKEN_MS, R2Identity,
        ZERO, bounded, chain_hash, empty_multipart_inventory, payload_bucket, phase1,
    };
    use crate::{
        cf_v2_phase1_common::shadow::{self as common, ReservationRef, canonical_digest, require},
        cf_v2_phase1_scrub::shadow as scrub,
        cf_v2_rollout_budget::{Charge, RolloutMeters, shadow::CampaignBudget},
        d1_compat::{batch_changes, run_changes},
        dataset_policy_support::{value_opt_string, value_string, value_u64},
        v2_committed_r2_delete::exact_attempt_key,
    };
    use carrack_cf_data_plane::sink_scrub_receipt::SignedShadowVerificationReceipt;
    use futures_util::StreamExt as _;
    use serde::{Deserialize, Serialize};
    use serde_json::json;
    use std::collections::{BTreeMap, btree_map::Entry};
    use worker::{
        Conditional, Env, Fetch, Headers, Method, Request, RequestInit, RequestRedirect, Result,
        d1::{D1Database, D1PreparedStatement},
    };

    const FENCE_KEY: &str = "control/v2-shadow-fence.json";
    const LOOKUP_AGE_MS: u64 = 1_800_000;
    const LOOKUP_TOKEN_MS: u64 = 600_000;
    const DELETE_TOKEN_MS: u64 = 60_000;
    const PAGE: usize = 24;

    fn enabled(env: &Env) -> bool {
        super::legacy_gc_disabled(env) && env.var("CARRACK_V2_COMMITTED_R2_DELETE_PERMIT").is_err()
    }

    #[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[serde(rename_all = "snake_case")]
    enum Class {
        RecoveryProven,
        Early,
        Abandoned,
        DeadOrphan,
        SupersededRevision,
        IncidentSuperseded,
    }

    impl Class {
        const fn as_str(self) -> &'static str {
            match self {
                Self::Early => "early",
                Self::RecoveryProven => "recovery_proven",
                Self::Abandoned => "abandoned",
                Self::DeadOrphan => "dead_orphan",
                Self::SupersededRevision => "superseded_revision",
                Self::IncidentSuperseded => "incident_superseded",
            }
        }

        const fn requires_lookup(self) -> bool {
            matches!(
                self,
                Self::Early | Self::RecoveryProven | Self::IncidentSuperseded
            )
        }
    }

    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    struct Scope {
        enrollment_id: String,
        reservation_id: String,
        generation_seq: u64,
        activation_seq: u64,
        archive_id: String,
        physical_root_slug: String,
    }

    impl Scope {
        fn reservation(&self) -> ReservationRef {
            ReservationRef {
                enrollment_id: self.enrollment_id.clone(),
                reservation_id: self.reservation_id.clone(),
                generation_seq: self.generation_seq,
            }
        }
    }

    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    struct Copy {
        #[serde(flatten)]
        scope: Scope,
        attempt_id: String,
        class: Class,
        #[serde(skip_serializing_if = "Option::is_none")]
        incident_id: Option<String>,
        bucket: String,
        physical_key: String,
        incarnation_id: String,
        r2_etag: Option<String>,
        encoded_bytes: u64,
        ordinal: String,
        attempt_set_revision: u64,
        late_write_ends_at_ms: u64,
        drain_ends_at_ms: u64,
        kind: String,
    }

    impl Copy {
        fn canonical(&self, buckets: &Buckets) -> bool {
            self.scope.reservation().valid()
                && common::safe_id(&self.incarnation_id)
                && self.attempt_set_revision > 0
                && (self.class == Class::IncidentSuperseded) == self.incident_id.is_some()
                && self.scope.archive_id != super::CANARY_ID
                && carrack_backup_pack::canonical_physical_root_slug(&self.scope.archive_id)
                    .ok()
                    .as_ref()
                    == Some(&self.scope.physical_root_slug)
                && match self.kind.as_str() {
                    "staging" | "marker_stage" => self.bucket == buckets.staging,
                    "seal" | "marker_seal" => self.bucket == buckets.ciphertext,
                    _ => false,
                }
                && exact_attempt_key(
                    buckets,
                    &self.bucket,
                    &self.scope.physical_root_slug,
                    &self.attempt_id,
                    &self.physical_key,
                )
        }

        fn matches(&self, head: Option<&R2Identity>) -> bool {
            match (&self.r2_etag, head) {
                (Some(etag), Some(observed)) => {
                    etag == &observed.etag && self.encoded_bytes == observed.bytes
                }
                (None, None) => self.class == Class::DeadOrphan && self.encoded_bytes == 0,
                _ => false,
            }
        }
    }

    // Migration 0127 fixes each occupancy lane by attempt kind. Order by that
    // lane, then require the configured bucket in Copy::canonical before I/O.
    // ?2 is the deployment ceiling. Recheck enrolled policy at every fence.
    const CLASS_GATES:&str="
      AND ((cap.wave=1 AND o.attempt_set_revision=1) OR (cap.wave=2 AND o.attempt_set_revision>=1))
      AND (c.class IN ('recovery_proven','abandoned','dead_orphan')
        OR (c.class IN ('superseded_revision','incident_superseded') AND cap.wave=2 AND cap.repair_enabled=1 AND ?2 IN (1,2))
        OR (c.class='early' AND ?2=2 AND cap.wave=2 AND cap.repair_enabled=1 AND cap.early_retirement_enabled=1
          AND g.kind='ordinary' AND g.activation_seq=cap.activation_seq
          AND EXISTS(SELECT 1 FROM v2_shadow_wave2_acceptances w WHERE w.enrollment_id=g.enrollment_id AND w.accepted_at_ms<=?1)
          AND NOT EXISTS(SELECT 1 FROM v2_shadow_open_holds h WHERE h.kind IN ('source','integrity')
            AND (h.enrollment_id IS NULL OR h.enrollment_id=g.enrollment_id))
          AND NOT EXISTS(SELECT 1 FROM v2_shadow_precommit_executions x WHERE x.reservation_id=g.reservation_id
            AND x.ordinal=o.ordinal AND x.revision=o.attempt_set_revision
            AND NOT EXISTS(SELECT 1 FROM v2_shadow_precommit_verifications v WHERE v.verification_id=x.verification_id))
          AND (a.kind!='seal' OR NOT EXISTS(SELECT 1 FROM v2_shadow_occupancy stage JOIN v2_shadow_attempts sa ON sa.attempt_id=stage.attempt_id WHERE stage.reservation_id=o.reservation_id
            AND stage.ordinal=o.ordinal AND sa.kind IN ('staging','marker_stage') AND stage.released_at_ms IS NULL))))";

    // Reuse the normative D1 live view during decision/start, with a few
    // additional explicit checks for old upstream hold and lease surfaces.
    // Ordinary-admission-only budget/integrity holds are intentionally not
    // blanket retirement holds: a different healthy target must drain.
    const EXTRA_GATES:&str="
      AND NOT EXISTS(SELECT 1 FROM v2_shadow_task_specs s JOIN task_attempts t USING(task_id)
        WHERE s.reservation_id=g.reservation_id AND t.finished_at_ms IS NULL
          AND (c.class!='early' OR s.ordinal IS NULL OR s.ordinal=o.ordinal OR json_extract(s.side_spec_json,'$.stage_binding.attempt_id')=o.attempt_id)
          AND (c.class!='superseded_revision' OR (s.ordinal=o.ordinal AND s.attempt_set_revision<=o.attempt_set_revision)
            OR json_extract(s.side_spec_json,'$.stage_binding.attempt_id')=o.attempt_id))
      AND NOT EXISTS(SELECT 1 FROM v2_shadow_attempts x WHERE x.reservation_id=g.reservation_id AND x.state='live'
          AND (c.class NOT IN ('early','dead_orphan') OR x.ordinal=o.ordinal)
          AND (c.class!='superseded_revision' OR x.attempt_id=o.attempt_id
            OR (x.ordinal=o.ordinal AND x.attempt_set_revision<=o.attempt_set_revision)))
      AND NOT EXISTS(SELECT 1 FROM v2_shadow_attempt_grants ag JOIN v2_shadow_attempts x USING(attempt_id)
        WHERE ag.reservation_id=g.reservation_id AND (c.class NOT IN ('early','dead_orphan') OR x.ordinal=o.ordinal)
          AND (c.class!='superseded_revision' OR ag.attempt_id=o.attempt_id
            OR (x.ordinal=o.ordinal AND ag.attempt_set_revision<=o.attempt_set_revision))
          AND (ag.expires_at_ms+660000>?1 OR NOT EXISTS(SELECT 1 FROM v2_shadow_grant_reconciliations r WHERE r.grant_id=ag.grant_id)))
      AND NOT EXISTS(SELECT 1 FROM v2_copy_active_references r WHERE r.physical_key=o.physical_key AND r.released_at_ms IS NULL)
      AND NOT EXISTS(SELECT 1 FROM artifact_copies ac WHERE ac.object_key=o.physical_key AND ac.verification_state!='retired')
      AND NOT EXISTS(SELECT 1 FROM retention_holds rh WHERE rh.released_at_ms IS NULL AND (rh.expires_at_ms IS NULL OR rh.expires_at_ms>?1)
        AND (rh.scope_kind='global' OR (rh.scope_kind='dataset' AND rh.scope_id IN(en.dataset_id,en.source_dataset_id))
          OR (rh.scope_kind='task' AND (
            EXISTS(SELECT 1 FROM v2_shadow_task_specs spec WHERE spec.reservation_id=g.reservation_id AND spec.task_id=rh.scope_id)
            OR EXISTS(SELECT 1 FROM v2_shadow_window_members m JOIN v2_shadow_intake i USING(intake_seq)
               WHERE m.reservation_id=g.reservation_id AND i.batch_task_id=rh.scope_id)) )
          OR (rh.scope_kind='artifact_copy' AND EXISTS(SELECT 1 FROM artifact_copies ac WHERE ac.artifact_copy_id=rh.scope_id AND ac.object_key=o.physical_key))
          OR (rh.scope_kind='artifact' AND EXISTS(SELECT 1 FROM artifact_copies ac WHERE ac.artifact_id=rh.scope_id AND ac.object_key=o.physical_key))))
      AND NOT EXISTS(SELECT 1 FROM v2_extended_holds eh WHERE eh.released_at_ms IS NULL AND (eh.expires_at_ms IS NULL OR eh.expires_at_ms>?1)
        AND (eh.dataset_id IN (en.dataset_id,en.source_dataset_id) OR eh.target_physical_key=o.physical_key
          OR (eh.scope_kind='sink' AND eh.scope_id IN (birth.sink_id,current.sink_id))
          OR (eh.scope_kind='consumer_lease' AND eh.dataset_id IS NULL AND eh.target_physical_key IS NULL)))
      AND NOT EXISTS(SELECT 1 FROM v2_admission_holds h WHERE h.cleared_at_ms IS NULL
        AND h.kind NOT IN ('budget','scrub_failure') AND (h.scope='global' OR h.dataset_id IN (en.dataset_id,en.source_dataset_id)))
      AND NOT EXISTS(SELECT 1 FROM v2_shadow_copy_references ref WHERE ref.attempt_id=o.attempt_id
        AND (ref.released_at_ms IS NULL OR ref.released_at_ms+660000>?1))
      AND NOT EXISTS(SELECT 1 FROM v2_shadow_attempt_sets sets JOIN v2_shadow_generations holder USING(reservation_id)
        WHERE sets.retained_cipher_attempt_id=o.attempt_id AND holder.state='reserved'
          AND (c.class!='superseded_revision' OR EXISTS(SELECT 1 FROM v2_shadow_current_attempt_slots slot
            WHERE slot.reservation_id=sets.reservation_id AND slot.ordinal=sets.ordinal AND slot.revision=sets.revision)))
      AND NOT EXISTS(SELECT 1 FROM v2_shadow_sink_evidence e JOIN v2_shadow_generations other USING(reservation_id)
        WHERE e.source_cipher_attempt_id=o.attempt_id AND other.state='committed' AND other.reservation_id!=g.reservation_id)
      AND (c.class!='superseded_revision' OR NOT EXISTS(SELECT 1 FROM v2_shadow_abandonment_intents b WHERE b.reservation_id=g.reservation_id))
      AND (c.class!='recovery_proven' OR NOT EXISTS(SELECT 1 FROM v2_shadow_scrub_executions x
          WHERE x.reservation_id=g.reservation_id AND x.expires_at_ms<=?1
          AND NOT EXISTS(SELECT 1 FROM v2_shadow_scrub_results r WHERE r.scrub_id=x.scrub_id)))
      AND (c.class!='abandoned' OR NOT EXISTS(SELECT 1 FROM v2_shadow_commit_attestations at WHERE at.reservation_id=g.reservation_id))
      AND (c.class!='dead_orphan' OR a.late_write_ends_at_ms+86400000<=?1)";

    const COPY_FIELDS:&str="g.enrollment_id,g.reservation_id,g.generation_seq,g.activation_seq,
      g.archive_id,en.physical_root_slug,o.attempt_id,c.class,o.bucket,o.physical_key,o.incarnation_id,c.incident_id,
      e.r2_etag,COALESCE(e.encoded_bytes,0) AS encoded_bytes,o.ordinal,o.attempt_set_revision,a.kind,a.late_write_ends_at_ms,
      MAX(a.late_write_ends_at_ms+660000,COALESCE((SELECT MAX(released_at_ms+660000) FROM v2_shadow_copy_references ref WHERE ref.attempt_id=o.attempt_id),0),
       COALESCE((SELECT MAX(ag.expires_at_ms+660000) FROM v2_shadow_attempt_grants ag JOIN v2_shadow_attempts x USING(attempt_id)
        WHERE ag.reservation_id=g.reservation_id AND (c.class!='early' OR x.ordinal=o.ordinal) AND (c.class!='superseded_revision' OR ag.attempt_id=o.attempt_id
          OR (x.ordinal=o.ordinal AND ag.attempt_set_revision<=o.attempt_set_revision))),0)) AS drain_ends_at_ms";

    const COPY_JOINS:&str="
      JOIN v2_shadow_occupancy o ON o.attempt_id=c.attempt_id
      JOIN v2_shadow_attempts a ON a.attempt_id=o.attempt_id
      JOIN v2_shadow_generations g ON g.reservation_id=o.reservation_id
      JOIN v2_shadow_enrollments en USING(enrollment_id)
      JOIN v2_shadow_policy_activations birth ON birth.enrollment_id=g.enrollment_id AND birth.activation_seq=g.activation_seq
      JOIN v2_shadow_current_policies cp ON cp.enrollment_id=g.enrollment_id
      JOIN v2_shadow_policy_activations current ON current.enrollment_id=cp.enrollment_id AND current.activation_seq=cp.activation_seq
      JOIN v2_shadow_capabilities cap ON cap.enrollment_id=cp.enrollment_id AND cap.activation_seq=cp.activation_seq
      LEFT JOIN v2_shadow_r2_evidence e ON e.attempt_id=o.attempt_id";

    fn candidates_sql() -> String {
        // Early inspection can issue a missing full read. Only the D1 live
        // view plus the exact post-drain receipt can authorize a start.
        format!("WITH inspect AS (
          SELECT * FROM v2_shadow_retirement_class_candidates WHERE class!='early'
          UNION ALL
          SELECT o.attempt_id,'early',NULL FROM v2_shadow_occupancy o
          JOIN v2_shadow_live_reservations g USING(reservation_id)
          JOIN v2_shadow_current_sink_winners w USING(reservation_id,ordinal)
          WHERE ?2=2 AND o.released_at_ms IS NULL AND w.revision=o.attempt_set_revision
            AND EXISTS(SELECT 1 FROM v2_shadow_ordinal_source_pins p JOIN v2_shadow_windows win USING(reservation_id)
              WHERE p.reservation_id=o.reservation_id AND p.ordinal=o.ordinal AND p.retained_until_ms=win.retained_until_ms
              AND p.retained_until_ms>?1+90000)
        ), eligible AS (
          SELECT {COPY_FIELDS},a.terminal_at_ms,
           COALESCE(cur.last_inspected_at_ms,0) AS last_inspected_at_ms
          FROM inspect c {COPY_JOINS}
          LEFT JOIN v2_shadow_retirement_cursors cur USING(attempt_id)
          JOIN v2_shadow_retirement_authority f ON f.singleton=1
          JOIN v2_shadow_retirement_allowlist allow ON allow.enrollment_id=g.enrollment_id AND allow.epoch=f.epoch
            AND allow.nonce_sha256_hex=f.nonce_sha256_hex AND allow.capability_revision=cap.revision
          WHERE f.state='armed' AND o.released_at_ms IS NULL {CLASS_GATES}
            AND NOT EXISTS(SELECT 1 FROM v2_shadow_started_retirements d WHERE d.attempt_id=o.attempt_id)
            AND ((a.state='verified' AND e.r2_etag IS NOT NULL AND c.class!='dead_orphan')
              OR (a.state='dead' AND c.class='dead_orphan'))
            AND a.late_write_ends_at_ms+660000<=?1
            AND COALESCE(a.terminal_at_ms,a.created_at_ms)+60000<=?1
            AND NOT EXISTS(SELECT 1 FROM v2_shadow_policy_activations gov WHERE gov.enrollment_id=g.enrollment_id
              AND gov.activation_seq BETWEEN g.activation_seq AND cp.activation_seq
              AND (COALESCE(json_extract(gov.compiled_policy_json,'$.spec.retention.deletion_protection'),1)!=0
                OR COALESCE(a.terminal_at_ms,a.created_at_ms)+MAX(60000,COALESCE(json_extract(gov.compiled_policy_json,'$.spec.retention.safety_delay_ms'),60000))>?1))
            AND NOT EXISTS(SELECT 1 FROM v2_shadow_open_holds h WHERE h.kind IN ('retirement','health') AND (h.enrollment_id IS NULL OR h.enrollment_id=g.enrollment_id))
            AND NOT EXISTS(SELECT 1 FROM credential_refresh_interlocks i WHERE i.account_id=birth.account_id AND i.phase NOT IN ('cleared','fenced_aborted'))
            AND (a.kind NOT IN ('seal','marker_seal') OR NOT EXISTS(SELECT 1 FROM v2_shadow_occupancy stage JOIN v2_shadow_attempts sa ON sa.attempt_id=stage.attempt_id
              WHERE stage.reservation_id=o.reservation_id AND sa.kind IN ('staging','marker_stage') AND stage.released_at_ms IS NULL
                AND (c.class IN ('recovery_proven','abandoned','incident_superseded')
                  OR (stage.ordinal=o.ordinal AND stage.attempt_set_revision=o.attempt_set_revision))))
            AND (c.class!='early' OR (
              EXISTS(SELECT 1 FROM v2_shadow_fresh_keyring k WHERE k.enrollment_id=g.enrollment_id)
              AND EXISTS(SELECT 1 FROM v2_shadow_fresh_sink f WHERE f.enrollment_id=g.enrollment_id AND f.activation_seq=g.activation_seq)))
            AND (c.class!='recovery_proven' OR (
              EXISTS(SELECT 1 FROM v2_shadow_drill_qualification q WHERE q.reservation_id=g.reservation_id AND q.qualified_at_ms+60000<=?1)
              AND NOT EXISTS(SELECT 1 FROM v2_shadow_scrub_schedule s WHERE s.reservation_id=g.reservation_id AND s.last_full_at_ms+60000>?1)
              AND EXISTS(SELECT 1 FROM v2_shadow_anchored_heads h WHERE h.enrollment_id=g.enrollment_id AND h.generation_seq>=g.generation_seq)
              AND EXISTS(SELECT 1 FROM v2_shadow_fresh_keyring k WHERE k.enrollment_id=g.enrollment_id)
              AND EXISTS(SELECT 1 FROM v2_shadow_fresh_sink f WHERE f.enrollment_id=g.enrollment_id AND f.activation_seq=g.activation_seq)))
            AND (c.class!='incident_superseded' OR (
              EXISTS(SELECT 1 FROM v2_shadow_incident_resolutions r
                JOIN v2_shadow_generations successor ON successor.reservation_id=r.replacement_reservation_id
                JOIN v2_shadow_fresh_sink f ON f.enrollment_id=successor.enrollment_id AND f.activation_seq=successor.activation_seq
                WHERE r.incident_id=c.incident_id AND r.resolved_at_ms+60000<=?1 AND successor.state='committed'
                  AND EXISTS(SELECT 1 FROM v2_shadow_drill_qualification q
                    WHERE q.reservation_id=successor.reservation_id AND q.qualified_at_ms+60000<=?1))
              AND EXISTS(SELECT 1 FROM v2_shadow_fresh_keyring k WHERE k.enrollment_id=g.enrollment_id)))
            {EXTRA_GATES}
        ), ranked AS (
          SELECT eligible.*,ROW_NUMBER() OVER(PARTITION BY enrollment_id ORDER BY last_inspected_at_ms,terminal_at_ms,reservation_id,ordinal,attempt_id) AS lane_rank
          FROM eligible WHERE drain_ends_at_ms<=?1
        )
        SELECT * FROM ranked ORDER BY lane_rank,last_inspected_at_ms,terminal_at_ms,enrollment_id,attempt_id LIMIT {PAGE}")
    }

    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    struct Allow {
        enrollment_id: String,
        capability_revision: u64,
    }

    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    struct Header {
        state: String,
        epoch: u64,
        nonce_sha256_hex: String,
        allowlist_sha256_hex: String,
    }

    // The authority hash binds the epoch header. The append-only D1 log
    // independently binds every changing external chain head; advancing
    // that chain must not rewrite the epoch or old decision history.
    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[serde(deny_unknown_fields)]
    struct ExternalFence {
        schema: String,
        header: Header,
        fence_seq: u64,
        chain_sha256_hex: String,
    }

    impl ExternalFence {
        fn valid(&self) -> bool {
            self.schema == "carrack-v2-shadow-retirement-fence/v1"
                && self.header.epoch > 0
                && matches!(self.header.state.as_str(), "armed" | "disarmed")
                && phase1::digest(&self.header.nonce_sha256_hex)
                && phase1::digest(&self.header.allowlist_sha256_hex)
                && phase1::digest(&self.chain_sha256_hex)
                && (self.fence_seq != 0 || self.chain_sha256_hex == ZERO)
        }

        fn extends(&self, head: &LogHead) -> bool {
            head.fence_seq.checked_sub(1) == Some(self.fence_seq)
                && head.previous_chain_sha256_hex == self.chain_sha256_hex
                && chain_hash(&head.previous_chain_sha256_hex, &head.decision_sha256_hex)
                    .ok()
                    .as_ref()
                    == Some(&head.chain_sha256_hex)
        }

        fn at_head(&self, head: &LogHead) -> bool {
            self.fence_seq == head.fence_seq && self.chain_sha256_hex == head.chain_sha256_hex
        }
    }

    #[derive(Deserialize)]
    struct Authority {
        state: String,
        epoch: u64,
        nonce_sha256_hex: String,
        external_fence_sha256_hex: String,
    }

    async fn authority(db: &D1Database) -> Result<Option<Header>> {
        let a=bounded(db.prepare("SELECT state,epoch,nonce_sha256_hex,external_fence_sha256_hex FROM v2_shadow_retirement_authority
            WHERE singleton=1 AND NOT EXISTS(SELECT 1 FROM v2_shadow_pending_fence_transitions)")
            .first::<Authority>(None)).await?;
        let Some(a) = a else {
            return Ok(None);
        };
        if a.epoch == 0 {
            return Ok(None);
        }
        let allow = bounded(async {
            db.prepare(
                "SELECT enrollment_id,capability_revision FROM v2_shadow_retirement_allowlist
            WHERE epoch=?1 AND nonce_sha256_hex=?2 ORDER BY enrollment_id LIMIT 25",
            )
            .bind(&[value_u64(a.epoch)?, value_string(&a.nonce_sha256_hex)])?
            .all()
            .await?
            .results::<Allow>()
        })
        .await?;
        if allow.len() > PAGE || (a.state == "armed") == allow.is_empty() {
            return Ok(None);
        }
        let header = Header {
            state: a.state,
            epoch: a.epoch,
            nonce_sha256_hex: a.nonce_sha256_hex,
            allowlist_sha256_hex: canonical_digest(&allow)?,
        };
        Ok((canonical_digest(&header)? == a.external_fence_sha256_hex).then_some(header))
    }

    #[derive(Deserialize)]
    struct LogHead {
        fence_seq: u64,
        previous_chain_sha256_hex: String,
        chain_sha256_hex: String,
        decision_sha256_hex: String,
    }

    async fn log(db: &D1Database) -> Result<LogHead> {
        Ok(bounded(db.prepare("SELECT l.fence_seq,l.previous_chain_sha256_hex,l.chain_sha256_hex,d.decision_sha256_hex
            FROM v2_shadow_retirement_fence_log l JOIN v2_shadow_retirement_decisions d USING(decision_id)
            ORDER BY l.fence_seq DESC LIMIT 1").first(None)).await?.unwrap_or(LogHead{
            fence_seq:0,previous_chain_sha256_hex:ZERO.into(),chain_sha256_hex:ZERO.into(),decision_sha256_hex:ZERO.into()}))
    }

    #[derive(Clone)]
    struct LiveFence {
        document: ExternalFence,
        etag: String,
    }

    async fn external_read(env: &Env) -> Result<Option<LiveFence>> {
        let bucket = super::ciphertext_bucket(env)?;
        bounded(async {
            let Some(object) = bucket.get(FENCE_KEY).execute().await? else {
                return Ok(None);
            };
            require(object.size() <= 4096, "Shadow fence document exceeds bound")?;
            let etag = object.etag();
            let document: ExternalFence = serde_json::from_slice(
                &object
                    .body()
                    .ok_or_else(|| phase1::invalid("Shadow fence body unavailable"))?
                    .bytes()
                    .await?,
            )?;
            require(
                document.valid() && !etag.is_empty(),
                "Invalid shadow fence document",
            )?;
            Ok(Some(LiveFence { document, etag }))
        })
        .await
    }

    async fn external_put(
        env: &Env,
        next: &ExternalFence,
        prior: Option<&str>,
    ) -> Result<Option<LiveFence>> {
        require(next.valid(), "Invalid target shadow fence")?;
        let condition = if let Some(etag) = prior {
            Conditional {
                etag_matches: Some(etag.to_owned()),
                ..Default::default()
            }
        } else {
            Conditional {
                etag_does_not_match: Some("*".into()),
                ..Default::default()
            }
        };
        let bucket = super::ciphertext_bucket(env)?;
        Ok(bounded(
            bucket
                .put(FENCE_KEY, serde_json::to_vec(next)?)
                .only_if(condition)
                .execute(),
        )
        .await?
        .map(|obj| LiveFence {
            document: next.clone(),
            etag: obj.etag(),
        }))
    }

    struct Lease {
        id: String,
        expires: u64,
    }

    const RECLAIM_EXPIRED_LEASE_SQL:&str="UPDATE v2_shadow_retirement_lock
        SET lease_id=NULL,lease_expires_at_ms=0,free_since_ms=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
        WHERE singleton=1 AND lease_id IS NOT NULL AND lease_expires_at_ms<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
          AND NOT EXISTS(SELECT 1 FROM v2_shadow_pending_fence_transitions)";

    /// A crashed lease must not wedge a subsequent disarm, even when
    /// deletion is disabled. Start the full free-lock drain at the actual
    /// D1 CAS, not at the former expiry. Older migration graphs have no
    /// shadow lock to reclaim; a pending transition is never disturbed.
    async fn reclaim_expired_lease(db: &D1Database) -> Result<()> {
        let migrated = bounded(db.prepare("SELECT 1 AS allowed FROM sqlite_master WHERE type='table' AND name='v2_shadow_retirement_lock'")
            .first::<phase1::Presence>(None)).await?.is_some();
        if migrated {
            bounded(run_changes(&db.prepare(RECLAIM_EXPIRED_LEASE_SQL))).await?;
        }
        Ok(())
    }

    impl Lease {
        async fn acquire(db: &D1Database) -> Result<Option<Self>> {
            let now = common::now(db).await?;
            let id = phase1::random_operation_id("shadow-retire-lock")?;
            let expires = now + LOCK_LEASE_MS;
            let stmt=db.prepare("UPDATE v2_shadow_retirement_lock SET lease_id=?1,lease_expires_at_ms=?2,free_since_ms=0
                WHERE singleton=1 AND (lease_id IS NULL OR lease_expires_at_ms<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))
                AND NOT EXISTS(SELECT 1 FROM v2_shadow_pending_fence_transitions)")
                .bind(&[value_string(&id),value_u64(expires)?])?;
            Ok((bounded(run_changes(&stmt)).await? == 1).then_some(Self { id, expires }))
        }

        async fn held(&self, db: &D1Database) -> Result<bool> {
            Ok(bounded(db.prepare("SELECT 1 AS allowed FROM v2_shadow_retirement_lock WHERE singleton=1
                AND lease_id=?1 AND lease_expires_at_ms=?2 AND lease_expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)+5000")
                .bind(&[value_string(&self.id),value_u64(self.expires)?])?.first::<phase1::Presence>(None)).await?.is_some())
        }

        async fn release(self, db: &D1Database) -> Result<()> {
            let now = common::now(db).await?;
            bounded(run_changes(&db.prepare("UPDATE v2_shadow_retirement_lock
                SET lease_id=NULL,lease_expires_at_ms=0,free_since_ms=?2 WHERE singleton=1 AND lease_id=?1")
                .bind(&[value_string(&self.id),value_u64(now)?])?)).await?;
            Ok(())
        }
    }

    async fn reconcile_fence(
        env: &Env,
        db: &D1Database,
        lease: &Lease,
    ) -> Result<Option<LiveFence>> {
        let Some(header) = authority(db).await? else {
            return Ok(None);
        };
        let Some(live) = external_read(env).await? else {
            return Ok(None);
        };
        if live.document.header != header {
            return Ok(None);
        }
        let head = log(db).await?;
        if live.document.at_head(&head) {
            return Ok(Some(live));
        }
        // The only admissible external advance replays one durable D1
        // append. It is still not a delete acknowledgement; that requires
        // the independent current live-decision guard below.
        if header.state != "armed" || !live.document.extends(&head) || !lease.held(db).await? {
            return Ok(None);
        }
        let next = ExternalFence {
            fence_seq: head.fence_seq,
            chain_sha256_hex: head.chain_sha256_hex,
            ..live.document
        };
        external_put(env, &next, Some(&live.etag)).await
    }

    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[expect(
        clippy::struct_field_names,
        reason = "existing metadata-only account status wire fields"
    )]
    struct Token {
        account_id: String,
        sink_id: String,
        grant_id: String,
        endpoint_generation: String,
        drive_id: String,
        root_folder_id: String,
        grant_revision: u64,
        access_expires_at_ms: u64,
        observed_at_ms: u64,
        has_access_token: bool,
        activity_busy: bool,
    }

    impl Token {
        fn live(&self, now: u64, minimum: u64) -> bool {
            self.has_access_token
                && !self.activity_busy
                && self.grant_revision > 0
                && self.observed_at_ms <= now
                && now - self.observed_at_ms <= 15_000
                && self
                    .access_expires_at_ms
                    .checked_sub(now)
                    .is_some_and(|remaining| {
                        if minimum == MIN_WAVE_TOKEN_MS {
                            remaining >= minimum
                        } else {
                            remaining > minimum
                        }
                    })
        }
    }

    #[derive(Deserialize)]
    struct Destination {
        account_id: String,
        sink_id: String,
        grant_id: String,
        endpoint_generation: String,
        drive_id: String,
        root_folder_id: String,
        grant_revision: u64,
    }

    impl Destination {
        fn matches(&self, t: &Token) -> bool {
            self.account_id == t.account_id
                && self.sink_id == t.sink_id
                && self.grant_id == t.grant_id
                && self.endpoint_generation == t.endpoint_generation
                && self.drive_id == t.drive_id
                && self.root_folder_id == t.root_folder_id
                && self.grant_revision == t.grant_revision
        }
    }

    const INCIDENT_LOOKUP_SCOPE_SQL:&str="SELECT g.enrollment_id,g.reservation_id,g.generation_seq,g.activation_seq,
        g.archive_id,en.physical_root_slug
      FROM v2_shadow_loss_incidents i JOIN v2_shadow_incident_resolutions r USING(incident_id)
      JOIN v2_shadow_supersession_links l USING(incident_id)
      JOIN v2_shadow_generations g ON g.reservation_id=r.replacement_reservation_id
      JOIN v2_shadow_enrollments en ON en.enrollment_id=g.enrollment_id
      WHERE i.incident_id=?1 AND i.affected_reservation_id=?2 AND i.enrollment_id=?3 AND i.kind='committed_loss'
        AND l.affected_reservation_id=i.affected_reservation_id AND l.affected_proof_id=i.affected_proof_id
        AND l.successor_reservation_id=g.reservation_id AND g.enrollment_id=i.enrollment_id
        AND g.kind='successor_repair' AND g.state='committed'";

    async fn lookup_scope(db: &D1Database, copy: &Copy) -> Result<Option<Scope>> {
        match copy.class {
            Class::Early | Class::RecoveryProven => Ok(Some(copy.scope.clone())),
            Class::IncidentSuperseded => {
                bounded(
                    db.prepare(INCIDENT_LOOKUP_SCOPE_SQL)
                        .bind(&[
                            value_opt_string(copy.incident_id.as_deref()),
                            value_string(&copy.scope.reservation_id),
                            value_string(&copy.scope.enrollment_id),
                        ])?
                        .first(None),
                )
                .await
            }
            _ => Ok(None),
        }
    }

    /// Only mandatory operation estimates use this tick-local cache.
    /// Enrollment/campaign bindings and the baseline are immutable, and
    /// `mandatory_statement` does not depend on a ledger watermark or on
    /// discretionary headroom. D1 still checks the exact enrollment and
    /// baseline on every insert. Never use these snapshots for admission.
    #[derive(Default)]
    struct MandatoryCharges {
        scopes: BTreeMap<(String, String), CampaignBudget>,
    }

    impl MandatoryCharges {
        async fn statement(
            &mut self,
            db: &D1Database,
            copy: &Copy,
            meters: RolloutMeters,
            operation: &str,
            now: u64,
        ) -> Result<D1PreparedStatement> {
            let scope = &copy.scope;
            let budget = match self
                .scopes
                .entry((scope.enrollment_id.clone(), scope.reservation_id.clone()))
            {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => entry.insert(
                    CampaignBudget::load(db, &scope.enrollment_id, Some(&scope.reservation_id))
                        .await?,
                ),
            };
            budget.mandatory_statement(
                db,
                Some(&scope.reservation_id),
                operation,
                &Charge::operation(meters)?,
                now,
            )
        }
    }

    async fn token_status(
        env: &Env,
        db: &D1Database,
        charges: &mut MandatoryCharges,
        copy: &Copy,
        target: &Scope,
    ) -> Result<Option<Token>> {
        let Some(d)=bounded(db.prepare("SELECT a.account_id,a.sink_id,a.grant_id,a.endpoint_generation,a.drive_id,a.root_folder_id,s.grant_revision
            FROM v2_shadow_policy_activations a JOIN v2_shadow_fresh_sink s USING(enrollment_id,activation_seq)
            WHERE a.enrollment_id=?1 AND a.activation_seq=?2")
            .bind(&[value_string(&target.enrollment_id),value_u64(target.activation_seq)?])?.first::<Destination>(None)).await? else{return Ok(None);};
        if !common::safe_id(&d.account_id) || !common::safe_id(&d.grant_id) {
            return Ok(None);
        }
        // The existing metadata-only account status interface supports an
        // exact shadow credential. No refresh or credential export occurs.
        let (Ok(bearer), Ok(service)) = (
            env.secret("BYTE_MOVER_ADMIN_TOKEN"),
            env.service("V2_BYTE_MOVER"),
        ) else {
            return Ok(None);
        };
        let now = common::now(db).await?;
        let stmt = charges
            .statement(
                db,
                copy,
                RolloutMeters {
                    worker_requests: 1,
                    do_requests: 1,
                    do_rows_read: 4,
                    ..Default::default()
                },
                &phase1::random_operation_id("shadow-token-read")?,
                now,
            )
            .await?;
        bounded(run_changes(&stmt)).await?;
        let headers = Headers::new();
        headers.set("authorization", &format!("Bearer {bearer}"))?;
        let mut init = RequestInit::new();
        init.with_method(Method::Get).with_headers(headers);
        let req = Request::new_with_init(
            &format!(
                "https://byte-mover.internal/api/v1/sink-accounts/google_drive/{}?credential_grant_id={}",
                d.account_id, d.grant_id
            ),
            &init,
        )?;
        let response = bounded(async {
            let mut r = service.fetch_request(req).await?;
            if r.status_code() != 200 {
                return Ok(None);
            }
            Ok(Some(r.json::<Token>().await?))
        })
        .await;
        Ok(response.ok().flatten().filter(|t| d.matches(t)))
    }

    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    struct LookupRow {
        ordinal: String,
        copy_attempt_id: String,
        provider_file_id: String,
        head_revision_id: String,
        encoded_bytes: u64,
        cipher_sha256_hex: String,
        scrub_id: Option<String>,
        receipt_sha256_hex: Option<String>,
        recorded_at_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source_pin: Option<String>,
    }

    // A signed full read includes the exact file/revision lookup. Only a
    // read issued after this copy's drain can serve both purposes. Bind
    // the entire frozen custody horizon, including the immutable locator.
    const EARLY_LOOKUP_SQL:&str="SELECT w.ordinal,w.attempt_id AS copy_attempt_id,w.provider_file_id,w.head_revision_id,
        w.encoded_bytes,w.cipher_sha256_hex,p.pin_sha256_hex AS source_pin,
        v.verification_id AS scrub_id,v.receipt_sha256_hex,v.verified_at_ms AS recorded_at_ms
      FROM v2_shadow_current_sink_winners w
      JOIN v2_shadow_object_plan plan USING(reservation_id,ordinal)
      JOIN v2_shadow_ordinal_source_pins p USING(reservation_id,ordinal)
      JOIN v2_shadow_windows win USING(reservation_id)
      LEFT JOIN v2_shadow_precommit_verifications v ON v.sink_attempt_id=w.attempt_id
        AND v.grant_revision=?2 AND v.source_pin_sha256_hex=p.pin_sha256_hex
        AND v.source_retained_until_ms=win.retained_until_ms AND v.verified_at_ms>?4 AND v.verified_at_ms<=?5
        AND EXISTS(SELECT 1 FROM v2_shadow_precommit_executions x WHERE x.verification_id=v.verification_id AND x.issued_at_ms>=?3)
      WHERE w.reservation_id=?1 AND w.ordinal=?6 AND w.revision=?7
        AND p.plan_binding_digest_hex=plan.plan_binding_digest_hex AND p.plaintext_bytes=plan.plaintext_bytes
        AND p.plaintext_sha256_hex=plan.plaintext_sha256_hex AND p.immutable_locator_digest_hex!=printf('%064d',0)
        AND p.retained_until_ms=win.retained_until_ms AND p.retained_until_ms>?5+90000 AND p.verified_at_ms<=?5
      ORDER BY v.verified_at_ms DESC,v.verification_id,p.pin_sha256_hex LIMIT 1";

    const LOOKUP_SQL:&str="SELECT s.ordinal,s.copy_attempt_id,s.provider_file_id,s.head_revision_id,s.encoded_bytes,s.cipher_sha256_hex,
       x.scrub_id,r.receipt_sha256_hex,r.recorded_at_ms
      FROM v2_shadow_scrub_schedule s
      LEFT JOIN v2_shadow_scrub_executions x ON x.scrub_id=(
        SELECT t.scrub_id FROM v2_shadow_scrub_executions t JOIN v2_shadow_scrub_results res USING(scrub_id)
        WHERE t.reservation_id=s.reservation_id AND t.ordinal=s.ordinal AND t.copy_attempt_id=s.copy_attempt_id
          AND t.provider_file_id=s.provider_file_id AND t.head_revision_id=s.head_revision_id
          AND t.grant_revision=?2 AND t.mode='lookup' AND t.issued_at_ms>=?3 AND res.outcome='verified'
          AND res.recorded_at_ms>?4 AND res.recorded_at_ms<=?5
          AND NOT EXISTS(SELECT 1 FROM v2_shadow_scrub_executions recent JOIN v2_shadow_scrub_results bad USING(scrub_id)
             WHERE recent.reservation_id=t.reservation_id AND recent.ordinal=t.ordinal AND bad.outcome!='verified'
               AND bad.recorded_at_ms>=res.recorded_at_ms)
        ORDER BY res.recorded_at_ms DESC,t.scrub_id LIMIT 1)
      LEFT JOIN v2_shadow_scrub_results r ON r.scrub_id=x.scrub_id
      WHERE s.reservation_id=?1 ORDER BY s.ordinal LIMIT 26";

    async fn lookups(
        db: &D1Database,
        target: &Scope,
        copy: &Copy,
        token_revision: u64,
        now: u64,
        latest_allowed: u64,
    ) -> Result<Vec<LookupRow>> {
        let mut args = vec![
            value_string(&target.reservation_id),
            value_u64(token_revision)?,
            value_u64(copy.drain_ends_at_ms)?,
            value_u64(now.saturating_sub(LOOKUP_AGE_MS).saturating_add(15_000))?,
            value_u64(latest_allowed.min(now))?,
        ];
        let sql = if copy.class == Class::Early {
            args.extend([
                value_string(&copy.ordinal),
                value_u64(copy.attempt_set_revision)?,
            ]);
            EARLY_LOOKUP_SQL
        } else {
            LOOKUP_SQL
        };
        let rows = bounded(async {
            db.prepare(sql)
                .bind(&args)?
                .all()
                .await?
                .results::<LookupRow>()
        })
        .await?;
        if copy.class == Class::Early {
            require(rows.len() == 1, "Missing exact early retirement source")?;
            return Ok(rows);
        }
        let count=bounded(db.prepare("SELECT planned_object_count+1 AS count FROM v2_shadow_generations g
            WHERE g.reservation_id=?1 AND g.state='committed'
             AND g.planned_object_count=(SELECT COUNT(*) FROM v2_shadow_current_sink_winners w WHERE w.reservation_id=g.reservation_id)
             AND EXISTS(SELECT 1 FROM v2_shadow_marker_evidence e WHERE e.reservation_id=g.reservation_id)")
            .bind(&[value_string(&target.reservation_id)])?.first::<u64>(Some("count"))).await?;
        require(
            count == Some(rows.len() as u64)
                && (3..=25).contains(&rows.len())
                && rows.iter().any(|r| r.ordinal == "marker"),
            "Incomplete exact D/R and marker recovery lookup set",
        )?;
        Ok(rows)
    }

    #[derive(Deserialize)]
    struct Reply {
        receipt: SignedShadowVerificationReceipt,
    }

    async fn dispatch_lookup(
        env: &Env,
        db: &D1Database,
        target: &Scope,
        row: &LookupRow,
    ) -> Result<()> {
        let now = common::now(db).await?;
        let reservation = target.reservation();
        let (signed, route) = if let Some(pin) = &row.source_pin {
            let id = phase1::random_operation_id("shadow-precommit")?.replace(':', "-");
            (
                scrub::issue_precommit(db, env, &reservation, &row.ordinal, pin, id, now).await?,
                "precommit-verify",
            )
        } else {
            (
                scrub::issue_lookup(db, env, &reservation, &row.ordinal, now).await?,
                "scrub-verify",
            )
        };
        let Some(signed) = signed else {
            return Ok(());
        };
        let carrack_cf_data_plane::attempt_grant::AttemptGrantPayload::Shadow { grant } =
            &signed.payload
        else {
            return Err(phase1::invalid("Non-shadow lookup grant"));
        };
        let id = &grant.attempt.grant_id;
        let result = bounded(async {
            let service = env.service("V2_BYTE_MOVER")?;
            let headers = Headers::new();
            headers.set(
                "authorization",
                &format!("Bearer {}", env.secret("BYTE_MOVER_API_TOKEN")?),
            )?;
            headers.set("content-type", "application/json")?;
            let mut init = RequestInit::new();
            init.with_method(Method::Post)
                .with_headers(headers)
                .with_body(Some(
                    serde_json::to_string(&json!({"grant":&signed}))?.into(),
                ));
            let req = Request::new_with_init(
                &format!("https://byte-mover.internal/api/v1/byte-mover/{route}"),
                &init,
            )?;
            let mut r = service.fetch_request(req).await?;
            if r.status_code() != 200 {
                return Ok(None);
            }
            Ok(Some(r.json::<Reply>().await?))
        })
        .await;
        if row.source_pin.is_some() {
            // Unanswered executions block retirement and reconcile on expiry.
            if let Ok(Some(reply)) = result {
                scrub::accept_precommit(db, env, &signed, &reply.receipt, common::now(db).await?)
                    .await?;
            }
            return Ok(());
        }
        match result {
            Ok(Some(reply))
                if scrub::accept(db, env, &signed, &reply.receipt, common::now(db).await?)
                    .await?
                    .is_some() =>
            {
                Ok(())
            }
            _ => {
                scrub::record_inconclusive(db, id, common::now(db).await?).await?;
                Ok(())
            }
        }
    }

    fn lookup_digest(rows: &[LookupRow]) -> Result<String> {
        canonical_digest(&("carrack-v2-shadow-retirement-target-lookup/v1", rows))
    }

    #[derive(Clone, Debug, Deserialize, Serialize)]
    struct DecisionEpochs {
        hold_revision: u64,
        control_hold_epoch: u64,
        control_policy_epoch: u64,
        policy_revision: u64,
        capability_revision: u64,
    }

    #[derive(Debug, Deserialize)]
    struct Started {
        decision_id: String,
        decision_sha256_hex: String,
        fence_seq: u64,
        epoch: u64,
        nonce_sha256_hex: String,
        chain_sha256_hex: String,
        token_grant_revision: Option<u64>,
        token_expires_at_ms: Option<u64>,
        lookup_id: Option<String>,
        inspection_id: Option<String>,
        #[serde(flatten)]
        copy: Copy,
    }

    const STARTED_SQL_HEAD:&str="SELECT c.decision_id,c.decision_sha256_hex,c.fence_seq,c.epoch,c.nonce_sha256_hex,l.chain_sha256_hex,
       c.token_grant_revision,c.token_expires_at_ms,c.lookup_id,c.inspection_id";

    async fn started(db: &D1Database) -> Result<Vec<Started>> {
        // The exact decision pins orphan inspections as well as verified
        // copies. Override the generic evidence ETag and bytes explicitly
        // when reading the immutable started row.
        let fields = COPY_FIELDS.replace(
            "e.r2_etag,COALESCE(e.encoded_bytes,0) AS encoded_bytes",
            "c.r2_etag,c.encoded_bytes",
        );
        let sql = format!(
            "{STARTED_SQL_HEAD},{fields}
            FROM v2_shadow_started_retirements c {COPY_JOINS}
            JOIN v2_shadow_retirement_fence_log l ON l.fence_seq=c.fence_seq
            LEFT JOIN v2_shadow_retirement_cursors cur USING(attempt_id)
            WHERE c.class IN ('recovery_proven','abandoned','dead_orphan','superseded_revision','incident_superseded','early')
            ORDER BY COALESCE(cur.last_inspected_at_ms,0),c.fence_seq LIMIT {PAGE}"
        );
        // Started carries its copy ETag/bytes in the flattened copy. D1
        // values are immutable; no current HEAD supplies decision identity.
        // An interrupted start can still be reconciled after repair is disabled.
        bounded(async { db.prepare(sql).all().await?.results::<Started>() }).await
    }

    async fn head(env: &Env, copy: &Copy) -> Result<Option<R2Identity>> {
        require(
            copy.canonical(&Buckets::load(env)?),
            "Noncanonical shadow retirement key",
        )?;
        let bucket = payload_bucket(env, &copy.bucket)?;
        Ok(bounded(bucket.head(&copy.physical_key))
            .await?
            .map(|object| R2Identity {
                etag: object.etag().trim_matches('"').to_owned(),
                bytes: object.size(),
            }))
    }

    async fn staging_empty(env: &Env, db: &D1Database, copy: &Copy) -> Result<bool> {
        let Some(target) = crate::cf_data_plane_gc::shadow::load_cleanup_target(
            &Buckets::load(env)?.staging,
            db,
            &copy.scope.reservation_id,
            &copy.attempt_id,
        )
        .await?
        else {
            return Ok(false);
        };
        if target.physical_key != copy.physical_key
            || target.incarnation_id != copy.incarnation_id
            || target.bucket != copy.bucket
        {
            return Ok(false);
        }
        let issuer =
            crate::r2_temporary_credentials::V2StagingCredentialIssuer::from_env(env, "apac-tokyo")
                .ok_or_else(|| phase1::invalid("Exact staging inventory credential unavailable"))?;
        let signed = issuer
            .list_shadow_multipart_uploads(&target, worker::Date::now().as_millis())
            .map_err(phase1::invalid)?;
        let headers = Headers::new();
        for (key, value) in &signed.headers {
            headers.set(key, value)?;
        }
        let mut init = RequestInit::new();
        init.with_method(Method::Get)
            .with_headers(headers)
            .with_redirect(RequestRedirect::Manual);
        let req = Request::new_with_init(&signed.url, &init)?;
        bounded(async {
            let response = Fetch::Request(req).send().await?;
            if response.status_code() != 200 {
                return Ok(false);
            }
            let mut response = response;
            let mut stream = response.stream()?;
            let mut bytes = Vec::new();
            while let Some(chunk) = stream.next().await {
                let chunk = chunk?;
                if bytes.len().saturating_add(chunk.len()) > 64 * 1024 {
                    return Ok(false);
                }
                bytes.extend_from_slice(&chunk);
            }
            Ok(std::str::from_utf8(&bytes)
                .is_ok_and(|xml| empty_multipart_inventory(xml, &copy.physical_key)))
        })
        .await
    }

    async fn completed_ciphertext(db: &D1Database, copy: &Copy) -> Result<bool> {
        // Only accepted terminal seal evidence (including the exact
        // independently observed R2 incarnation and reconciled signed
        // grant) attests a completed session. Attempt state or a delete
        // response alone is not sufficient.
        Ok(bounded(db.prepare("SELECT 1 AS allowed FROM v2_shadow_attempts a
          JOIN v2_shadow_attempt_reconciliations ar USING(attempt_id)
          JOIN v2_shadow_r2_evidence e USING(attempt_id) JOIN v2_shadow_attempt_winners w USING(attempt_id)
          WHERE a.attempt_id=?1 AND a.kind IN ('seal','marker_seal') AND a.state='verified'
            AND ar.outcome='verified' AND w.evidence_sha256_hex=e.receipt_sha256_hex
            AND e.bucket=?2 AND e.physical_key=?3 AND e.incarnation_id=?4 AND e.r2_etag=?5 AND e.encoded_bytes=?6
            AND EXISTS(SELECT 1 FROM v2_shadow_attempt_grants gr JOIN v2_shadow_grant_reconciliations rec USING(grant_id)
              WHERE gr.attempt_id=a.attempt_id AND rec.evidence_sha256_hex=e.receipt_sha256_hex)")
          .bind(&[value_string(&copy.attempt_id),value_string(&copy.bucket),value_string(&copy.physical_key),
            value_string(&copy.incarnation_id),value_opt_string(copy.r2_etag.as_deref()),value_u64(copy.encoded_bytes)?])?.first::<phase1::Presence>(None)).await?.is_some())
    }

    #[derive(Clone, Copy)]
    enum Lane {
        Staging,
        Ciphertext,
    }

    fn absence_allowed(
        class: Class,
        lane: Lane,
        head_absent: bool,
        inventory_empty: bool,
        completed_session: bool,
        now: u64,
        late_write_end: u64,
    ) -> bool {
        head_absent
            && now
                >= late_write_end.saturating_add(if class == Class::DeadOrphan {
                    DAY_MS
                } else {
                    DRAIN_MS
                })
            && match lane {
                Lane::Staging => inventory_empty,
                Lane::Ciphertext => completed_session || class == Class::DeadOrphan,
            }
    }

    async fn confirm_absence(
        env: &Env,
        db: &D1Database,
        lease: &Lease,
        charges: &mut MandatoryCharges,
        row: &Started,
    ) -> Result<bool> {
        let copy = &row.copy;
        if head(env, copy).await?.is_some() {
            return Ok(false);
        }
        let buckets = Buckets::load(env)?;
        let (lane, empty, completed) = if copy.bucket == buckets.staging {
            (Lane::Staging, staging_empty(env, db, copy).await?, false)
        } else if copy.bucket == buckets.ciphertext {
            (
                Lane::Ciphertext,
                false,
                copy.class != Class::DeadOrphan && completed_ciphertext(db, copy).await?,
            )
        } else {
            return Ok(false);
        };
        let absent = head(env, copy).await?.is_none();
        let now = common::now(db).await?;
        if !absence_allowed(
            copy.class,
            lane,
            absent,
            empty,
            completed,
            now,
            copy.late_write_ends_at_ms,
        ) || !lease.held(db).await?
        {
            return Ok(false);
        }
        let digest = canonical_digest(&(
            "carrack-v2-shadow-absence/v1",
            copy,
            row.fence_seq,
            &row.decision_sha256_hex,
            empty,
            completed,
            now,
        ))?;
        let receipt=db.prepare("INSERT INTO v2_shadow_absence_receipts
          VALUES(CASE WHEN EXISTS(SELECT 1 FROM v2_shadow_retirement_lock WHERE lease_id=?10 AND lease_expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)+5000)
          THEN ?1 ELSE NULL END,?2,?3,?4,?5,1,?6,?7,?8,?9)")
          .bind(&[value_string(&copy.attempt_id),value_u64(row.fence_seq)?,value_string(&copy.bucket),value_string(&copy.physical_key),
            value_string(&copy.incarnation_id),value_u64(u64::from(empty))?,value_u64(u64::from(completed))?,value_u64(now)?,value_string(&digest),value_string(&lease.id)])?;
        let release = db
            .prepare(
                "UPDATE v2_shadow_occupancy SET released_at_ms=?2,absence_evidence_sha256_hex=?3
          WHERE attempt_id=?1 AND released_at_ms IS NULL",
            )
            .bind(&[
                value_string(&copy.attempt_id),
                value_u64(now)?,
                value_string(&digest),
            ])?;
        let cost = charges
            .statement(
                db,
                copy,
                RolloutMeters {
                    r2_class_b_ops: 2,
                    r2_class_a_ops: u64::from(empty),
                    ..Default::default()
                },
                &phase1::random_operation_id("shadow-absence")?,
                now,
            )
            .await?;
        let written = bounded(batch_changes(db, vec![receipt, release, cost])).await?;
        Ok(written.first() == Some(&1) && written.get(1).is_some_and(|n| *n > 0))
    }

    // Bind the actual decision receipt, not any older verification of
    // the same ordinal that happens to satisfy the D1 minimum delay.
    const EARLY_FENCE: &str = "AND (c.class!='early' OR EXISTS(
      SELECT 1 FROM v2_shadow_retirement_lookups k
      JOIN v2_shadow_precommit_verifications v ON v.receipt_sha256_hex=k.authority_digest_hex
      JOIN v2_shadow_precommit_executions x USING(verification_id)
      JOIN v2_shadow_windows win ON win.reservation_id=v.reservation_id
      WHERE k.lookup_id=c.lookup_id AND v.reservation_id=o.reservation_id AND v.ordinal=o.ordinal
        AND v.revision=o.attempt_set_revision AND v.grant_revision=c.token_grant_revision
        AND v.source_retained_until_ms=win.retained_until_ms AND win.retained_until_ms>?1+90000
        AND x.issued_at_ms>=a.late_write_ends_at_ms+660000
        AND v.verified_at_ms+60000<=c.decided_at_ms AND v.verified_at_ms+1800000>?1))";

    fn live_sql() -> String {
        format!(
            "SELECT 1 AS allowed FROM v2_shadow_retirement_live c {COPY_JOINS}
          JOIN v2_shadow_started_retirements started ON started.decision_id=c.decision_id
          JOIN v2_shadow_retirement_lock lock ON lock.singleton=1
          WHERE c.decision_id=?3 AND c.decision_sha256_hex=?4 AND started.fence_seq=?5
           AND lock.lease_id=?6 AND lock.lease_expires_at_ms=?7
           AND lock.lease_expires_at_ms>CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)+5000
           {CLASS_GATES} {EXTRA_GATES} {EARLY_FENCE}"
        )
    }

    async fn live(env: &Env, db: &D1Database, lease: &Lease, row: &Started) -> Result<bool> {
        let now = common::now(db).await?;
        Ok(bounded(
            db.prepare(live_sql())
                .bind(&[
                    value_u64(now)?,
                    value_u64(crate::cf_v2_early_retirement::worker_level(env))?,
                    value_string(&row.decision_id),
                    value_string(&row.decision_sha256_hex),
                    value_u64(row.fence_seq)?,
                    value_string(&lease.id),
                    value_u64(lease.expires)?,
                ])?
                .first::<phase1::Presence>(None),
        )
        .await?
        .is_some())
    }

    async fn acknowledged(db: &D1Database, row: &Started) -> Result<bool> {
        Ok(bounded(
            db.prepare(
                "SELECT 1 AS allowed FROM v2_shadow_fence_acknowledgements
            WHERE fence_seq=?1 AND chain_sha256_hex=?2 AND epoch=?3 AND nonce_sha256_hex=?4",
            )
            .bind(&[
                value_u64(row.fence_seq)?,
                value_string(&row.chain_sha256_hex),
                value_u64(row.epoch)?,
                value_string(&row.nonce_sha256_hex),
            ])?
            .first::<phase1::Presence>(None),
        )
        .await?
        .is_some())
    }

    async fn ack(
        env: &Env,
        db: &D1Database,
        lease: &Lease,
        row: &Started,
        fence: &LiveFence,
    ) -> Result<bool> {
        if acknowledged(db, row).await? {
            return Ok(true);
        }
        if fence.document.fence_seq < row.fence_seq
            || (fence.document.fence_seq == row.fence_seq
                && fence.document.chain_sha256_hex != row.chain_sha256_hex)
            || fence.document.header.epoch != row.epoch
            || fence.document.header.nonce_sha256_hex != row.nonce_sha256_hex
            || !live(env, db, lease, row).await?
        {
            return Ok(false);
        }
        let now = common::now(db).await?;
        let write = db
            .prepare("INSERT INTO v2_shadow_fence_acknowledgements VALUES(?1,?2,?3,?4,?5,?6)")
            .bind(&[
                value_u64(row.fence_seq)?,
                value_string(&row.chain_sha256_hex),
                value_u64(row.epoch)?,
                value_string(&row.nonce_sha256_hex),
                value_string(&fence.etag),
                value_u64(now)?,
            ])?;
        bounded(batch_changes(db, vec![write])).await?;
        Ok(true)
    }

    fn retained_key(fence_seq: u64) -> String {
        format!("control/v2-shadow-retained-starts/{fence_seq}.json")
    }

    async fn external_retained(env: &Env, fence_seq: u64) -> Result<bool> {
        let bucket = super::ciphertext_bucket(env)?;
        Ok(bounded(bucket.head(&retained_key(fence_seq)))
            .await?
            .is_some())
    }

    #[derive(Deserialize)]
    struct SealedLookup {
        receipt_sha256_hex: String,
        verified_at_ms: u64,
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exact replay, token, live authority and physical fence checks"
    )]
    async fn execute_started(
        env: &Env,
        db: &D1Database,
        lease: &Lease,
        charges: &mut MandatoryCharges,
        row: &Started,
    ) -> Result<()> {
        let copy = &row.copy;
        let Some(fence) = reconcile_fence(env, db, lease).await? else {
            return Ok(());
        };
        if fence.document.fence_seq < row.fence_seq
            || !copy.canonical(&Buckets::load(env)?)
            || (copy.class == Class::DeadOrphan) != row.inspection_id.is_some()
        {
            return Ok(());
        }
        if external_retained(env, row.fence_seq).await? {
            reconcile_retained(env, db, lease, charges, row).await?;
            return Ok(());
        }
        let observed = head(env, copy).await?;
        if observed.is_none() && acknowledged(db, row).await? {
            confirm_absence(env, db, lease, charges, row).await?;
            return Ok(());
        }
        if !copy.matches(observed.as_ref()) {
            return Ok(());
        }
        if fence.document.header.state != "armed" || !live(env, db, lease, row).await? {
            reconcile_retained(env, db, lease, charges, row).await?;
            return Ok(());
        }
        // Every retry rechecks the token and the per-object post-drain
        // lookup evidence, rather than treating the aggregate lookup row
        // (or a prior external acknowledgement) as a permanent permit.
        let mut actual_token_expiry = None;
        let mut lookup_valid_until = None;
        if copy.class.requires_lookup() {
            let Some(target) = lookup_scope(db, copy).await? else {
                return Ok(());
            };
            let Some(token) = token_status(env, db, charges, copy, &target).await? else {
                return Ok(());
            };
            let now = common::now(db).await?;
            if !token.live(now, DELETE_TOKEN_MS)
                || row.token_grant_revision != Some(token.grant_revision)
                || row
                    .token_expires_at_ms
                    .is_none_or(|expiry| expiry <= now + DELETE_TOKEN_MS)
            {
                return Ok(());
            }
            let expected = bounded(
                db.prepare(
                    "SELECT receipt_sha256_hex,verified_at_ms FROM v2_shadow_retirement_lookups
                WHERE lookup_id=?1 AND attempt_id=?2 AND grant_revision=?3 AND reservation_id=?4",
                )
                .bind(&[
                    value_opt_string(row.lookup_id.as_deref()),
                    value_string(&copy.attempt_id),
                    value_u64(token.grant_revision)?,
                    value_string(&target.reservation_id),
                ])?
                .first::<SealedLookup>(None),
            )
            .await?;
            let Some(expected) = expected else {
                return Ok(());
            };
            let rows = lookups(
                db,
                &target,
                copy,
                token.grant_revision,
                now,
                expected.verified_at_ms,
            )
            .await?;
            if rows.iter().any(|r| r.scrub_id.is_none())
                || expected.receipt_sha256_hex != lookup_digest(&rows)?
            {
                return Ok(());
            }
            actual_token_expiry = Some(token.access_expires_at_ms);
            lookup_valid_until = rows
                .iter()
                .filter_map(|r| r.recorded_at_ms)
                .min()
                .and_then(|at| at.checked_add(LOOKUP_AGE_MS));
            if lookup_valid_until.is_none() {
                return Ok(());
            }
        }
        if !ack(env, db, lease, row, &fence).await? {
            return Ok(());
        }
        if observed.is_none() {
            confirm_absence(env, db, lease, charges, row).await?;
            return Ok(());
        }
        if copy.bucket == Buckets::load(env)?.ciphertext
            && copy.class != Class::DeadOrphan
            && !completed_ciphertext(db, copy).await?
        {
            return Ok(());
        }
        let now = common::now(db).await?;
        let cost = charges
            .statement(
                db,
                copy,
                RolloutMeters {
                    r2_class_b_ops: 3,
                    ..Default::default()
                },
                &phase1::random_operation_id("shadow-physical-delete")?,
                now,
            )
            .await?;
        bounded(run_changes(&cost)).await?;
        // The immutable decision, external CAS and current authority must
        // still match immediately before the only irreversible operation.
        let Some(current) = external_read(env).await? else {
            return Ok(());
        };
        if current.etag != fence.etag
            || current.document != fence.document
            || !live(env, db, lease, row).await?
        {
            return Ok(());
        }
        if head(env, copy).await?.as_ref() != observed.as_ref()
            || external_retained(env, row.fence_seq).await?
            || !live(env, db, lease, row).await?
        {
            return Ok(());
        }
        let final_now = worker::Date::now().as_millis();
        if lease.expires <= final_now + 5_000
            || actual_token_expiry.is_some_and(|expiry| expiry <= final_now + DELETE_TOKEN_MS)
            || lookup_valid_until.is_some_and(|expiry| expiry <= final_now)
        {
            return Ok(());
        }
        let bucket = payload_bucket(env, &copy.bucket)?;
        bounded(bucket.delete(&copy.physical_key)).await?;
        confirm_absence(env, db, lease, charges, row).await?;
        Ok(())
    }

    #[derive(Debug, Serialize)]
    #[expect(
        clippy::struct_field_names,
        reason = "canonical retirement decision commitment"
    )]
    struct Decision<'a> {
        copy: &'a Copy,
        epochs: &'a DecisionEpochs,
        header: &'a Header,
        token: Option<&'a Token>,
        lookup_id: Option<String>,
        inspection_id: Option<String>,
        decided_at_ms: u64,
        decision_id: String,
    }

    async fn epochs(db: &D1Database, copy: &Copy) -> Result<DecisionEpochs> {
        bounded(db.prepare("SELECT h.revision AS hold_revision,ch.hold_epoch AS control_hold_epoch,ch.policy_epoch AS control_policy_epoch,
          p.revision AS policy_revision,c.revision AS capability_revision
          FROM v2_shadow_integrity_holds h JOIN v2_shadow_current_policies p USING(enrollment_id)
          JOIN v2_shadow_capabilities c USING(enrollment_id,activation_seq) CROSS JOIN control_hold_state ch WHERE h.enrollment_id=?1 AND ch.singleton=1")
          .bind(&[value_string(&copy.scope.enrollment_id)])?.first::<DecisionEpochs>(None)).await?
          .ok_or_else(||phase1::invalid("Shadow retirement epochs unavailable"))
    }

    fn optional(value: Option<u64>) -> Result<worker::wasm_bindgen::JsValue> {
        value.map_or(Ok(worker::wasm_bindgen::JsValue::NULL), value_u64)
    }

    const INSERT_CURSOR_SQL:&str="INSERT INTO v2_shadow_retirement_cursors(attempt_id,last_inspected_at_ms)
        SELECT ?1,?2 WHERE NOT EXISTS(SELECT 1 FROM v2_shadow_retirement_cursors WHERE attempt_id=?1)";
    const ADVANCE_CURSOR_SQL: &str =
        "UPDATE v2_shadow_retirement_cursors SET last_inspected_at_ms=?2
        WHERE attempt_id=?1 AND last_inspected_at_ms<?2";

    /// A scheduling cursor, not an audit or billable operation. Repeated
    /// blocked inspections advance this one row in place. Actual work is
    /// accounted by the decision/start, delete, absence and scrub paths.
    async fn inspect_candidate(db: &D1Database, copy: &Copy) -> Result<()> {
        let now = common::now(db).await?;
        let bindings = [value_string(&copy.attempt_id), value_u64(now)?];
        bounded(batch_changes(
            db,
            vec![
                db.prepare(INSERT_CURSOR_SQL).bind(&bindings)?,
                db.prepare(ADVANCE_CURSOR_SQL).bind(&bindings)?,
            ],
        ))
        .await?;
        Ok(())
    }

    async fn audit_noncanonical(db: &D1Database, copy: &Copy) -> Result<()> {
        // The exact physical identity is immutable. Record the integrity
        // violation once, without printing an untrusted physical key or
        // opening a global hold that would block unrelated enrollments.
        let id = format!(
            "audit_shadow_retirement_noncanonical:{}",
            canonical_digest(&copy.attempt_id)?
        );
        let now = common::now(db).await?;
        let audit=db.prepare("INSERT INTO audit_events(audit_event_id,actor,action,resource_kind,resource_id,detail_json,created_at_ms)
            SELECT ?1,'control-cron','shadow_retirement_noncanonical','v2_shadow',?2,?3,?4
            WHERE NOT EXISTS(SELECT 1 FROM audit_events WHERE audit_event_id=?1)")
            .bind(&[value_string(&id),value_string(&copy.attempt_id),value_string(&serde_json::to_string(&json!({
                "reservation_id":&copy.scope.reservation_id,"class":copy.class,
                "reason":"Noncanonical exact shadow retirement identity; copy retained without physical I/O"
            }))?),value_u64(now)?])?;
        if bounded(run_changes(&audit)).await? == 1 {
            worker::console_error!(
                "Noncanonical shadow retirement identity; copy retained (audit {})",
                id
            );
        }
        Ok(())
    }

    const LOOKUP_INSERT_SQL:&str="INSERT INTO v2_shadow_retirement_lookups
        SELECT ?1,?2,p.reservation_id,?3,?4,p.authority_digest_hex,?5,?6 FROM v2_shadow_proofs p WHERE p.reservation_id=?7";

    const EARLY_INSERT_SQL: &str = "INSERT INTO v2_shadow_retirement_lookups
        VALUES(?1,?2,?7,?3,?4,?8,?5,?6)";

    const DECISION_SQL: &str = "INSERT INTO v2_shadow_retirement_decisions
        VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23,
          'Exact shadow temporary-copy decision')";

    // Repeat the Worker gates in the transaction. The start trigger already
    // evaluates v2_shadow_retirement_live. Expanding it again here would
    // risk D1's expression depth limit.
    fn append_sql() -> String {
        format!("INSERT INTO v2_shadow_retirement_fence_log
          VALUES(CASE WHEN EXISTS(SELECT 1 FROM v2_shadow_retirement_decisions c {COPY_JOINS}
             WHERE c.decision_id=?4 {CLASS_GATES} {EXTRA_GATES} {EARLY_FENCE}) THEN ?3 ELSE NULL END,?4,?5,?6,?7,?1)")
    }

    #[expect(
        clippy::too_many_lines,
        reason = "linearize the exact typed candidate and its append before external acknowledgement"
    )]
    async fn begin(
        env: &Env,
        db: &D1Database,
        lease: &Lease,
        charges: &mut MandatoryCharges,
        mut copy: Copy,
    ) -> Result<()> {
        // Rotate even malformed immutable identities and every early exit.
        inspect_candidate(db, &copy).await?;
        if !copy.canonical(&Buckets::load(env)?) {
            return audit_noncanonical(db, &copy).await;
        }
        let Some(fence) = reconcile_fence(env, db, lease).await? else {
            return Ok(());
        };
        if fence.document.header.state != "armed" {
            return Ok(());
        }
        let observed = head(env, &copy).await?;
        let mut writes = Vec::new();
        let mut inspection_id = None;
        if copy.class == Class::DeadOrphan {
            copy.r2_etag = observed.as_ref().map(|h| h.etag.clone());
            copy.encoded_bytes = observed.as_ref().map_or(0, |h| h.bytes);
            let id = phase1::random_operation_id("shadow-orphan-inspection")?;
            let now = common::now(db).await?;
            let evidence = canonical_digest(&(
                "carrack-v2-shadow-orphan-inspection/v1",
                &copy,
                &observed,
                now,
            ))?;
            writes.push(db.prepare("INSERT INTO v2_shadow_retirement_inspections VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)")
                .bind(&[value_string(&id),value_string(&copy.attempt_id),value_string(&copy.bucket),value_string(&copy.physical_key),
                    value_string(&copy.incarnation_id),value_string(if observed.is_some(){"present"}else{"absent"}),
                    value_opt_string(copy.r2_etag.as_deref()),value_u64(copy.encoded_bytes)?,value_string(&evidence),value_u64(now)?])?);
            inspection_id = Some(id);
        } else if !copy.matches(observed.as_ref()) {
            return Ok(());
        }
        let mut lookup_id = None;
        let mut token = None;
        if copy.class.requires_lookup() {
            let Some(target) = lookup_scope(db, &copy).await? else {
                return Ok(());
            };
            let Some(t) = token_status(env, db, charges, &copy, &target).await? else {
                return Ok(());
            };
            let now = common::now(db).await?;
            if !t.live(now, LOOKUP_TOKEN_MS) {
                return Ok(());
            }
            // The exact target is the resolved successor for an incident.
            // Its evidence must postdate the affected copy's own write drain.
            let rows = lookups(db, &target, &copy, t.grant_revision, now, now).await?;
            if rows.iter().any(|r| r.scrub_id.is_none()) {
                // Read-only lookups have a separate finite wave. Up to
                // four per selected copy lets a 25-object generation
                // finish its pinned target set within the short 50-minute
                // decision reserve of a fresh hour token. Do not reserve
                // a deletion decision or credit speculative release.
                for missing in rows.iter().filter(|r| r.scrub_id.is_none()).take(4) {
                    if !lease.held(db).await?
                        || t.access_expires_at_ms <= common::now(db).await? + LOOKUP_TOKEN_MS
                    {
                        break;
                    }
                    dispatch_lookup(env, db, &target, missing).await?;
                }
                return Ok(());
            }
            if copy.class == Class::Early
                && rows[0]
                    .recorded_at_ms
                    .is_none_or(|at| at.saturating_add(60_000) > now)
            {
                return Ok(());
            }
            if !t.live(now, MIN_WAVE_TOKEN_MS) {
                return Ok(());
            }
            let id = phase1::random_operation_id("shadow-retirement-lookup")?;
            let target_digest = canonical_digest(
                &rows
                    .iter()
                    .map(|r| {
                        (
                            &r.ordinal,
                            &r.copy_attempt_id,
                            &r.provider_file_id,
                            &r.head_revision_id,
                            r.encoded_bytes,
                            &r.cipher_sha256_hex,
                        )
                    })
                    .collect::<Vec<_>>(),
            )?;
            let receipt_digest = lookup_digest(&rows)?;
            let mut lookup_args = vec![
                value_string(&id),
                value_string(&copy.attempt_id),
                value_u64(t.grant_revision)?,
                value_string(&target_digest),
                value_string(&receipt_digest),
                value_u64(now)?,
                value_string(&target.reservation_id),
            ];
            let insert = if copy.class == Class::Early {
                lookup_args.push(value_opt_string(rows[0].receipt_sha256_hex.as_deref()));
                EARLY_INSERT_SQL
            } else {
                LOOKUP_INSERT_SQL
            };
            writes.push(db.prepare(insert).bind(&lookup_args)?);
            lookup_id = Some(id);
            token = Some(t);
        }
        if !lease.held(db).await? {
            return Ok(());
        }
        let now = common::now(db).await?;
        if token
            .as_ref()
            .is_some_and(|t| !t.live(now, MIN_WAVE_TOKEN_MS))
        {
            return Ok(());
        }
        let epochs = epochs(db, &copy).await?;
        let id = phase1::random_operation_id("shadow-retire-decision")?;
        let decision = Decision {
            copy: &copy,
            epochs: &epochs,
            header: &fence.document.header,
            token: token.as_ref(),
            lookup_id: lookup_id.clone(),
            inspection_id: inspection_id.clone(),
            decided_at_ms: now,
            decision_id: id.clone(),
        };
        let digest = canonical_digest(&("carrack-v2-shadow-retirement-decision/v1", &decision))?;
        writes.push(db.prepare(DECISION_SQL).bind(&[
            value_string(&id),
            value_string(&copy.attempt_id),
            value_string(copy.class.as_str()),
            value_opt_string(copy.incident_id.as_deref()),
            value_string(&copy.bucket),
            value_string(&copy.physical_key),
            value_string(&copy.incarnation_id),
            value_opt_string(copy.r2_etag.as_deref()),
            value_u64(copy.encoded_bytes)?,
            value_opt_string(inspection_id.as_deref()),
            value_u64(fence.document.header.epoch)?,
            value_string(&fence.document.header.nonce_sha256_hex),
            value_u64(epochs.hold_revision)?,
            value_u64(epochs.control_hold_epoch)?,
            value_u64(epochs.control_policy_epoch)?,
            value_u64(epochs.policy_revision)?,
            value_u64(epochs.capability_revision)?,
            optional(token.as_ref().map(|t| t.grant_revision))?,
            optional(token.as_ref().map(|t| t.access_expires_at_ms))?,
            optional(token.as_ref().map(|t| t.observed_at_ms))?,
            value_opt_string(lookup_id.as_deref()),
            value_string(&digest),
            value_u64(now)?,
        ])?);
        let seq = fence
            .document
            .fence_seq
            .checked_add(1)
            .ok_or_else(|| phase1::invalid("Shadow fence sequence overflow"))?;
        let chain = chain_hash(&fence.document.chain_sha256_hex, &digest)?;
        writes.push(db.prepare(append_sql()).bind(&[
            value_u64(now)?,
            value_u64(crate::cf_v2_early_retirement::worker_level(env))?,
            value_u64(seq)?,
            value_string(&id),
            value_string(&fence.document.chain_sha256_hex),
            value_string(&chain),
            value_string(&lease.id),
        ])?);
        writes.push(
            charges
                .statement(
                    db,
                    &copy,
                    RolloutMeters {
                        r2_class_a_ops: 1,
                        r2_class_b_ops: 3,
                        ..Default::default()
                    },
                    &format!("shadow-retire-start:{id}"),
                    now,
                )
                .await?,
        );
        bounded(batch_changes(db, writes)).await?;
        let next = ExternalFence {
            fence_seq: seq,
            chain_sha256_hex: chain.clone(),
            ..fence.document
        };
        if !lease.held(db).await? || external_put(env, &next, Some(&fence.etag)).await?.is_none() {
            return Ok(());
        }
        let started = Started {
            decision_id: id,
            decision_sha256_hex: digest,
            fence_seq: seq,
            epoch: next.header.epoch,
            nonce_sha256_hex: next.header.nonce_sha256_hex.clone(),
            chain_sha256_hex: chain,
            token_grant_revision: token.as_ref().map(|t| t.grant_revision),
            token_expires_at_ms: token.as_ref().map(|t| t.access_expires_at_ms),
            lookup_id,
            inspection_id,
            copy,
        };
        execute_started(env, db, lease, charges, &started).await
    }

    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[serde(deny_unknown_fields)]
    struct RetainedStart {
        schema: String,
        fence_seq: u64,
        decision_sha256_hex: String,
        copy: Copy,
        head: Option<R2Identity>,
    }

    /// Reconcile a timed-out start WITHOUT deleting its surviving object.
    /// Require a different lease, expired start/token and exact retained
    /// identity. The independent create-only abandonment record preserves
    /// the old start forever. An unacknowledged, originally absent dead
    /// orphan has no possible dispatched delete: exact absence can settle
    /// that old start without releasing occupancy. A changed identity, or
    /// absence after an acknowledged start, must not use that disposition.
    async fn reconcile_retained(
        env: &Env,
        db: &D1Database,
        lease: &Lease,
        charges: &mut MandatoryCharges,
        row: &Started,
    ) -> Result<bool> {
        let now = common::now(db).await?;
        let eligible=bounded(db.prepare("SELECT 1 AS allowed FROM v2_shadow_started_retirements d
          JOIN v2_shadow_retirement_fence_log l USING(fence_seq)
          WHERE d.fence_seq=?1 AND d.decision_sha256_hex=?2 AND l.lease_id!=?3
            AND l.started_at_ms+90000<=?4 AND (d.token_expires_at_ms IS NULL OR d.token_expires_at_ms<=?4)")
          .bind(&[value_u64(row.fence_seq)?,value_string(&row.decision_sha256_hex),value_string(&lease.id),value_u64(now)?])?
          .first::<phase1::Presence>(None)).await?.is_some();
        if !eligible || !lease.held(db).await? {
            return Ok(false);
        }
        let Some(fence) = reconcile_fence(env, db, lease).await? else {
            return Ok(false);
        };
        if fence.document.fence_seq < row.fence_seq {
            return Ok(false);
        }
        let observed = head(env, &row.copy).await?;
        // matches(None) is exclusively the exact zero-byte, unobserved
        // DeadOrphan decision. A reappeared HEAD never matches it. The
        // absence arm also needs proof that no delete was acknowledged.
        if !row.copy.matches(observed.as_ref())
            || (observed.is_none() && acknowledged(db, row).await?)
        {
            return Ok(false);
        }
        let evidence = RetainedStart {
            schema: "carrack-v2-shadow-retained-start/v1".into(),
            fence_seq: row.fence_seq,
            decision_sha256_hex: row.decision_sha256_hex.clone(),
            copy: row.copy.clone(),
            head: observed,
        };
        let digest = canonical_digest(&evidence)?;
        let key = retained_key(row.fence_seq);
        let bucket = super::ciphertext_bucket(env)?;
        let put = bounded(
            bucket
                .put(&key, serde_json::to_vec(&evidence)?)
                .only_if(Conditional {
                    etag_does_not_match: Some("*".into()),
                    ..Default::default()
                })
                .execute(),
        )
        .await?;
        if put.is_none() {
            let found = bounded(async {
                let Some(object) = bucket.get(&key).execute().await? else {
                    return Ok(None);
                };
                if object.size() > 8192 {
                    return Ok(None);
                }
                let Some(body) = object.body() else {
                    return Ok(None);
                };
                let parsed: RetainedStart = serde_json::from_slice(&body.bytes().await?)?;
                Ok(Some(parsed))
            })
            .await?;
            if found.as_ref() != Some(&evidence) {
                return Ok(false);
            }
        }
        if !lease.held(db).await?
            || head(env, &row.copy).await? != evidence.head
            || (evidence.head.is_none() && acknowledged(db, row).await?)
        {
            return Ok(false);
        }
        let now = common::now(db).await?;
        let observation =
            canonical_digest(&("carrack-v2-shadow-retained-observation/v1", &evidence, now))?;
        let write=db.prepare("INSERT INTO v2_shadow_fence_start_reconciliations
            VALUES(?1,?2,?3,?4,?5,?6,?7,?8,'control-cron','Expired fenced start reconciled with exact external identity or unacknowledged absence')")
            .bind(&[value_u64(row.fence_seq)?,value_string(&row.copy.attempt_id),value_opt_string(evidence.head.as_ref().map(|h|h.etag.as_str())),
                value_u64(evidence.head.as_ref().map_or(0,|h|h.bytes))?,value_string(&observation),value_string(&digest),value_string(&lease.id),value_u64(now)?])?;
        let cost = charges
            .statement(
                db,
                &row.copy,
                RolloutMeters {
                    r2_class_a_ops: 1,
                    r2_class_b_ops: 2,
                    ..Default::default()
                },
                &format!("shadow-retained:{}", row.fence_seq),
                now,
            )
            .await?;
        bounded(batch_changes(db, vec![write, cost])).await?;
        Ok(true)
    }

    /// A separate epoch fence can be armed or disarmed only by an exact
    /// audited Control operation. This is an internal interface for
    /// P2-11, not a public route or an authorization from configuration.
    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct FenceTransitionRequest {
        pub(crate) expected_epoch: u64,
        pub(crate) expected_authority_sha256_hex: String,
        pub(crate) new_nonce_sha256_hex: String,
        // Each tuple is (enrollment, current capability revision).
        pub(crate) allowlist: Vec<(String, u64)>,
        pub(crate) audit_reason: String,
    }

    #[derive(Deserialize)]
    struct PendingTransition {
        transition_id: String,
        from_epoch: u64,
        from_nonce_sha256_hex: String,
        from_external_sha256_hex: String,
        to_epoch: u64,
        to_nonce_sha256_hex: String,
        to_state: String,
        to_external_sha256_hex: String,
        allowlist_sha256_hex: String,
        audit_reason: String,
    }

    #[expect(
        clippy::too_many_lines,
        reason = "audited epoch transition and durable intent ordering"
    )]
    pub(crate) async fn transition(
        env: &Env,
        db: &D1Database,
        key: &str,
        input: &FenceTransitionRequest,
    ) -> Result<bool> {
        use crate::cf_v2_phase1_common::shadow::Operation;
        require(
            enabled(env),
            "Legacy GC or committed delete permit prevents shadow fence transition",
        )?;
        common::valid_reason(&input.audit_reason)?;
        require(
            phase1::digest(&input.new_nonce_sha256_hex)
                && phase1::digest(&input.expected_authority_sha256_hex)
                && input.allowlist.len() <= PAGE
                && input
                    .allowlist
                    .iter()
                    .all(|(en, rev)| common::safe_id(en) && *rev > 0)
                && input.allowlist.windows(2).all(|p| p[0].0 < p[1].0),
            "Invalid exact shadow fence allowlist",
        )?;
        let op = Operation::new("shadow-retirement-fence-transition", key, input)?;
        if op.replay(db).await?.is_some() {
            return resume_transition(env, db, op.id()).await;
        }
        reclaim_expired_lease(db).await?;
        let prior=db.prepare("SELECT state,epoch,nonce_sha256_hex,external_fence_sha256_hex FROM v2_shadow_retirement_authority WHERE singleton=1")
            .first::<Authority>(None).await?.ok_or_else(||phase1::invalid("Missing shadow fence authority"))?;
        require(
            prior.epoch == input.expected_epoch
                && prior.external_fence_sha256_hex == input.expected_authority_sha256_hex,
            "Shadow fence epoch or authority changed",
        )?;
        if prior.epoch == 0 {
            require(
                prior.state == "disarmed"
                    && prior.external_fence_sha256_hex == ZERO
                    && external_read(env).await?.is_none()
                    && log(db).await?.fence_seq == 0,
                "Initial shadow fence is not empty",
            )?;
            if !drained_lock(db).await? {
                return Ok(false);
            }
        } else if !disarm_ready(env, db).await? {
            return Ok(false);
        }
        let now = common::now(db).await?;
        let allow: Vec<_> = input
            .allowlist
            .iter()
            .map(|(en, rev)| Allow {
                enrollment_id: en.clone(),
                capability_revision: *rev,
            })
            .collect();
        let header = Header {
            state: if allow.is_empty() {
                "disarmed"
            } else {
                "armed"
            }
            .into(),
            epoch: prior
                .epoch
                .checked_add(1)
                .ok_or_else(|| phase1::invalid("Fence epoch overflow"))?,
            nonce_sha256_hex: input.new_nonce_sha256_hex.clone(),
            allowlist_sha256_hex: canonical_digest(&allow)?,
        };
        let target_digest = canonical_digest(&header)?;
        let mut writes = Vec::new();
        for row in allow {
            writes.push(
                db.prepare("INSERT INTO v2_shadow_retirement_allowlist VALUES(?1,?2,?3,?4,?5)")
                    .bind(&[
                        value_string(&row.enrollment_id),
                        value_u64(header.epoch)?,
                        value_string(&header.nonce_sha256_hex),
                        value_u64(row.capability_revision)?,
                        value_string(&input.audit_reason),
                    ])?,
            );
        }
        writes.push(
            db.prepare(
                "INSERT INTO v2_shadow_fence_transitions
          VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,'control-api-token',?11,?12)",
            )
            .bind(&[
                value_string(op.id()),
                value_u64(prior.epoch)?,
                value_string(&prior.nonce_sha256_hex),
                value_string(&prior.external_fence_sha256_hex),
                value_u64(header.epoch)?,
                value_string(&header.nonce_sha256_hex),
                value_string(&header.state),
                value_string(&target_digest),
                value_string(&header.allowlist_sha256_hex),
                value_string(op.request_digest()),
                value_string(&input.audit_reason),
                value_u64(now)?,
            ])?,
        );
        op.complete_checked(
            db,
            &mut writes,
            "shadow_fence_transition_intent",
            op.id(),
            &input.audit_reason,
            now,
            json!({"epoch":header.epoch,"authority_sha256_hex":target_digest}),
            Some(1),
        )
        .await?;
        resume_transition(env, db, op.id()).await
    }

    async fn resume_transition(env: &Env, db: &D1Database, id: &str) -> Result<bool> {
        if !enabled(env) {
            return Ok(false);
        }
        let Some(t) = db
            .prepare("SELECT * FROM v2_shadow_pending_fence_transitions WHERE transition_id=?1")
            .bind(&[value_string(id)])?
            .first::<PendingTransition>(None)
            .await?
        else {
            return Ok(db.prepare("SELECT 1 AS allowed FROM v2_shadow_fence_transition_completions WHERE transition_id=?1")
                    .bind(&[value_string(id)])?.first::<phase1::Presence>(None).await?.is_some());
        };
        let head = log(db).await?;
        let header = Header {
            state: t.to_state.clone(),
            epoch: t.to_epoch,
            nonce_sha256_hex: t.to_nonce_sha256_hex.clone(),
            allowlist_sha256_hex: t.allowlist_sha256_hex.clone(),
        };
        require(
            canonical_digest(&header)? == t.to_external_sha256_hex,
            "Shadow fence transition target commitment changed",
        )?;
        let next = ExternalFence {
            schema: "carrack-v2-shadow-retirement-fence/v1".into(),
            header,
            fence_seq: head.fence_seq,
            chain_sha256_hex: head.chain_sha256_hex.clone(),
        };
        let live = external_read(env).await?;
        let ack = if let Some(ref old) = live {
            if old.document == next {
                Some(old.clone())
            } else if old.document.header.epoch == t.from_epoch
                && old.document.header.nonce_sha256_hex == t.from_nonce_sha256_hex
                && canonical_digest(&old.document.header)? == t.from_external_sha256_hex
                && old.document.at_head(&head)
            {
                external_put(env, &next, Some(&old.etag)).await?
            } else {
                None
            }
        } else if t.from_epoch == 0 && t.from_external_sha256_hex == ZERO && head.fence_seq == 0 {
            external_put(env, &next, None).await?
        } else {
            None
        };
        let Some(ack) = ack else {
            return Ok(false);
        };
        let now = common::now(db).await?;
        let insert = db
            .prepare("INSERT INTO v2_shadow_fence_transition_acks VALUES(?1,?2,?3,?4)")
            .bind(&[
                value_string(&t.transition_id),
                value_string(&ack.etag),
                value_string(&t.to_external_sha256_hex),
                value_u64(now)?,
            ])?;
        let update=db.prepare("UPDATE v2_shadow_retirement_authority
          SET epoch=?2,nonce_sha256_hex=?3,state=?4,external_fence_sha256_hex=?5,updated_at_ms=?6,audit_reason=?7
          WHERE singleton=1 AND epoch=?1 AND nonce_sha256_hex=?8 AND external_fence_sha256_hex=?9")
          .bind(&[value_u64(t.from_epoch)?,value_u64(t.to_epoch)?,value_string(&t.to_nonce_sha256_hex),value_string(&t.to_state),
            value_string(&t.to_external_sha256_hex),value_u64(now)?,value_string(&t.audit_reason),
            value_string(&t.from_nonce_sha256_hex),value_string(&t.from_external_sha256_hex)])?;
        bounded(batch_changes(db, vec![insert, update])).await?;
        Ok(true)
    }

    /// The existing incompatible-rollback status must cover both fences.
    /// An old (pre-shadow) migration graph is harmless; an unavailable or
    /// partially migrated shadow authority is not a proof of disarm.
    pub(crate) async fn rollback_safe(env: &Env, db: &D1Database) -> Result<bool> {
        if !enabled(env)
            || env
                .var("CARRACK_V2_SHADOW_RETIREMENT_ENABLED")
                .is_ok_and(|v| v.to_string() != "false")
        {
            return Ok(false);
        }
        let migrated=db.prepare("SELECT 1 AS allowed FROM sqlite_master WHERE type='table' AND name='v2_shadow_retirement_authority'")
            .first::<phase1::Presence>(None).await?.is_some();
        if !migrated {
            return Ok(true);
        }
        let a=db.prepare("SELECT state,epoch,nonce_sha256_hex,external_fence_sha256_hex FROM v2_shadow_retirement_authority f
            WHERE f.singleton=1 AND f.state='disarmed'
              AND NOT EXISTS(SELECT 1 FROM v2_shadow_retirement_allowlist allow WHERE allow.epoch=f.epoch)
              AND NOT EXISTS(SELECT 1 FROM v2_shadow_started_retirements)
              AND NOT EXISTS(SELECT 1 FROM v2_shadow_pending_fence_transitions)
              AND EXISTS(SELECT 1 FROM v2_shadow_retirement_lock l WHERE l.singleton=1 AND l.lease_id IS NULL
                AND l.free_since_ms+120000<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER))")
            .first::<Authority>(None).await?;
        let Some(a) = a else {
            return Ok(false);
        };
        if a.epoch == 0 {
            // The migration's pristine disarmed state has no external
            // document or historical starts. Do not infer an absent fence
            // from a missing binding or a failed R2 call.
            return Ok(a.external_fence_sha256_hex == ZERO
                && a.nonce_sha256_hex == ZERO
                && log(db).await?.fence_seq == 0
                && external_read(env).await?.is_none());
        }
        disarm_ready(env, db).await
    }

    /// Strict rollback gate, not a permission to discard pending work.
    /// External acknowledgement and D1 epoch/log must agree, and every
    /// irreversible start must be reconciled before the drained lock can
    /// permit a transition to a new empty/disarmed epoch.
    pub(crate) async fn disarm_ready(env: &Env, db: &D1Database) -> Result<bool> {
        let Some(header) = authority(db).await? else {
            return Ok(false);
        };
        let Some(fence) = external_read(env).await? else {
            return Ok(false);
        };
        if fence.document.header != header || !fence.document.at_head(&log(db).await?) {
            return Ok(false);
        }
        drained_lock(db).await
    }

    const DRAINED_LOCK_SQL:&str="SELECT 1 AS allowed FROM v2_shadow_retirement_lock
        WHERE singleton=1 AND lease_id IS NULL AND free_since_ms+120000<=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)
          AND NOT EXISTS(SELECT 1 FROM v2_shadow_started_retirements)
          AND NOT EXISTS(SELECT 1 FROM v2_shadow_pending_fence_transitions)";

    async fn drained_lock(db: &D1Database) -> Result<bool> {
        Ok(
            bounded(db.prepare(DRAINED_LOCK_SQL).first::<phase1::Presence>(None))
                .await?
                .is_some(),
        )
    }

    pub(crate) async fn tick(env: &Env, db: &D1Database, limit: u64) -> Result<()> {
        // Clearing an expired lease is independent of the delete gate.
        // In particular, disabled/disarmed maintenance must not acquire a
        // new lease or repeatedly restart its 120-second drain.
        reclaim_expired_lease(db).await?;
        if !enabled(env)
            || limit == 0
            || !env
                .var("CARRACK_V2_SHADOW_RETIREMENT_ENABLED")
                .is_ok_and(|v| v.to_string() == "true")
        {
            return Ok(());
        }
        if let Err(err) = scrub::reconcile_expired(db, common::now(db).await?).await {
            worker::console_error!("Shadow scrub reconciliation remains pending: {}", err);
        }
        let Some(header) = authority(db).await? else {
            return Ok(());
        };
        if header.state != "armed" {
            return Ok(());
        }
        let Some(lease) = Lease::acquire(db).await? else {
            return Ok(());
        };
        let result = tick_locked(env, db, &lease, limit.min(MAX_WAVE_COPIES)).await;
        let released = lease.release(db).await;
        result.and(released)
    }

    async fn tick_locked(env: &Env, db: &D1Database, lease: &Lease, limit: u64) -> Result<()> {
        if reconcile_fence(env, db, lease).await?.is_none() {
            return Ok(());
        }
        let mut remaining = limit;
        let mut charges = MandatoryCharges::default();
        // Reserve a slot for new unrelated work even if a prior start is
        // temporarily held. Never let a held copy authorize its own retry.
        for row in started(db).await? {
            if remaining <= u64::from(limit > 1) || !lease.held(db).await? {
                break;
            }
            // Count even an inconclusive physical observation against the
            // finite page, and rotate permanently held/changed copies.
            remaining -= 1;
            if let Err(err) = inspect_candidate(db, &row.copy).await {
                worker::console_error!("Shadow started inspection held: {}", err);
                continue;
            }
            if !row.copy.canonical(&Buckets::load(env)?) {
                if let Err(err) = audit_noncanonical(db, &row.copy).await {
                    worker::console_error!(
                        "Shadow started integrity audit remains pending: {}",
                        err
                    );
                }
                continue;
            }
            let result = if live(env, db, lease, &row).await? || acknowledged(db, &row).await? {
                execute_started(env, db, lease, &mut charges, &row).await
            } else {
                reconcile_retained(env, db, lease, &mut charges, &row)
                    .await
                    .map(|_| ())
            };
            if let Err(err) = result {
                worker::console_error!("Shadow started retirement held: {}", err);
            }
        }
        let now = common::now(db).await?;
        let candidates = bounded(async {
            db.prepare(candidates_sql())
                .bind(&[
                    value_u64(now)?,
                    value_u64(crate::cf_v2_early_retirement::worker_level(env))?,
                ])?
                .all()
                .await?
                .results::<Copy>()
        })
        .await?;
        // Page interleaves enrollments. Exact D1 CAS and fences remain the
        // final authority; a held/error row cannot block a different scope.
        for copy in candidates
            .into_iter()
            .take(usize::try_from(remaining).unwrap_or(0))
        {
            if !lease.held(db).await? {
                break;
            }
            if let Err(err) = begin(env, db, lease, &mut charges, copy).await {
                worker::console_error!("Shadow retirement candidate held: {}", err);
            }
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn retirement_inspection_cursor_is_bounded_and_monotonic() {
            let db = rusqlite::Connection::open_in_memory().unwrap();
            db.execute_batch("CREATE TABLE v2_shadow_retirement_cursors(attempt_id TEXT PRIMARY KEY,last_inspected_at_ms INTEGER NOT NULL);
                CREATE TRIGGER no_replace BEFORE INSERT ON v2_shadow_retirement_cursors
                WHEN EXISTS(SELECT 1 FROM v2_shadow_retirement_cursors WHERE attempt_id=NEW.attempt_id)
                BEGIN SELECT RAISE(ABORT,'replacement'); END;
                CREATE TRIGGER monotonic BEFORE UPDATE ON v2_shadow_retirement_cursors
                WHEN NEW.last_inspected_at_ms<OLD.last_inspected_at_ms
                BEGIN SELECT RAISE(ABORT,'rollback'); END;").unwrap();
            for now in [10, 20, 20, 19, 30] {
                db.execute(INSERT_CURSOR_SQL, rusqlite::params!["copy", now])
                    .unwrap();
                db.execute(ADVANCE_CURSOR_SQL, rusqlite::params!["copy", now])
                    .unwrap();
            }
            assert_eq!(
                db.query_row(
                    "SELECT COUNT(*),MAX(last_inspected_at_ms) FROM v2_shadow_retirement_cursors",
                    [],
                    |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
                )
                .unwrap(),
                (1, 30)
            );
        }

        #[test]
        fn expired_lease_reclamation_preserves_live_and_pending_leases_and_drain() {
            let db = rusqlite::Connection::open_in_memory().unwrap();
            db.execute_batch("CREATE TABLE v2_shadow_retirement_lock(singleton,lease_id,lease_expires_at_ms,free_since_ms);
                CREATE TABLE v2_shadow_pending_fence_transitions(id);
                CREATE TABLE v2_shadow_started_retirements(id);
                INSERT INTO v2_shadow_retirement_lock VALUES(1,'live',CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)+90000,0);").unwrap();
            assert_eq!(db.execute(RECLAIM_EXPIRED_LEASE_SQL, []).unwrap(), 0);
            db.execute_batch("UPDATE v2_shadow_retirement_lock SET lease_id='crashed',lease_expires_at_ms=1; INSERT INTO v2_shadow_pending_fence_transitions VALUES(1);").unwrap();
            assert_eq!(db.execute(RECLAIM_EXPIRED_LEASE_SQL, []).unwrap(), 0);
            db.execute("DELETE FROM v2_shadow_pending_fence_transitions", [])
                .unwrap();
            assert_eq!(db.execute(RECLAIM_EXPIRED_LEASE_SQL, []).unwrap(), 1);
            let lock = || {
                db.query_row("SELECT lease_id,lease_expires_at_ms,free_since_ms FROM v2_shadow_retirement_lock", [], |r| Ok((r.get::<_,Option<String>>(0)?,r.get::<_,i64>(1)?,r.get::<_,i64>(2)?))).unwrap()
            };
            let reclaimed = lock();
            assert!(reclaimed.0.is_none() && reclaimed.1 == 0 && reclaimed.2 > 0);
            assert_eq!(db.execute(RECLAIM_EXPIRED_LEASE_SQL, []).unwrap(), 0);
            assert_eq!(lock(), reclaimed);
            assert!(matches!(
                db.query_row(DRAINED_LOCK_SQL, [], |r| r.get::<_, bool>(0)),
                Err(rusqlite::Error::QueryReturnedNoRows)
            ));
            db.execute("UPDATE v2_shadow_retirement_lock SET free_since_ms=CAST(round(unixepoch('now','subsec')*1000) AS INTEGER)-120000", []).unwrap();
            assert!(
                db.query_row(DRAINED_LOCK_SQL, [], |r| r.get::<_, bool>(0))
                    .unwrap()
            );
            db.execute("INSERT INTO v2_shadow_started_retirements VALUES(1)", [])
                .unwrap();
            assert!(matches!(
                db.query_row(DRAINED_LOCK_SQL, [], |r| r.get::<_, bool>(0)),
                Err(rusqlite::Error::QueryReturnedNoRows)
            ));
        }

        #[test]
        fn absence_requires_complete_inventory_or_completed_session_and_drain() {
            let late = 1000;
            let now = late + DRAIN_MS;
            assert!(!absence_allowed(
                Class::Abandoned,
                Lane::Staging,
                true,
                true,
                false,
                now - 1,
                late
            ));
            assert!(!absence_allowed(
                Class::Abandoned,
                Lane::Staging,
                true,
                false,
                false,
                now,
                late
            ));
            assert!(absence_allowed(
                Class::Abandoned,
                Lane::Staging,
                true,
                true,
                false,
                now,
                late
            ));
            assert!(!absence_allowed(
                Class::RecoveryProven,
                Lane::Ciphertext,
                true,
                false,
                false,
                now,
                late
            ));
            assert!(absence_allowed(
                Class::RecoveryProven,
                Lane::Ciphertext,
                true,
                false,
                true,
                now,
                late
            ));
            assert!(!absence_allowed(
                Class::RecoveryProven,
                Lane::Ciphertext,
                false,
                false,
                true,
                now,
                late
            ));
            assert!(!absence_allowed(
                Class::DeadOrphan,
                Lane::Ciphertext,
                true,
                false,
                false,
                late + DAY_MS - 1,
                late
            ));
            assert!(absence_allowed(
                Class::DeadOrphan,
                Lane::Ciphertext,
                true,
                false,
                false,
                late + DAY_MS,
                late
            ));
        }

        #[test]
        fn token_requires_live_exact_reserves() {
            let now = 1_000_000;
            let mut t = Token {
                account_id: "account".into(),
                sink_id: "sink".into(),
                grant_id: "credential".into(),
                endpoint_generation: "endpoint".into(),
                drive_id: "my_drive".into(),
                root_folder_id: "root".into(),
                grant_revision: 1,
                access_expires_at_ms: now + MIN_WAVE_TOKEN_MS,
                observed_at_ms: now,
                has_access_token: true,
                activity_busy: false,
            };
            assert!(t.live(now, MIN_WAVE_TOKEN_MS));
            assert!(!t.live(now + 1, MIN_WAVE_TOKEN_MS));
            t.access_expires_at_ms = now + LOOKUP_TOKEN_MS;
            assert!(!t.live(now, LOOKUP_TOKEN_MS));
            t.access_expires_at_ms = now + DELETE_TOKEN_MS;
            assert!(!t.live(now, DELETE_TOKEN_MS));
            t.access_expires_at_ms += 1;
            assert!(t.live(now, DELETE_TOKEN_MS));
            t.activity_busy = true;
            assert!(!t.live(now, DELETE_TOKEN_MS));
        }

        #[test]
        fn external_append_reconciles_only_the_single_exact_chain_extension() {
            let mut fence = ExternalFence {
                schema: "carrack-v2-shadow-retirement-fence/v1".into(),
                header: Header {
                    epoch: 1,
                    state: "armed".into(),
                    nonce_sha256_hex: "a".repeat(64),
                    allowlist_sha256_hex: "b".repeat(64),
                },
                fence_seq: 1,
                chain_sha256_hex: "c".repeat(64),
            };
            let digest = "d".repeat(64);
            let mut head = LogHead {
                fence_seq: 2,
                previous_chain_sha256_hex: fence.chain_sha256_hex.clone(),
                chain_sha256_hex: chain_hash(&fence.chain_sha256_hex, &digest).unwrap(),
                decision_sha256_hex: digest,
            };
            assert!(fence.valid());
            assert!(fence.extends(&head));
            head.fence_seq = 3;
            assert!(!fence.extends(&head));
            head.fence_seq = 2;
            fence.chain_sha256_hex = "e".repeat(64);
            assert!(!fence.extends(&head));
            fence.fence_seq = 2;
            assert!(!fence.at_head(&head));
            fence.chain_sha256_hex = head.chain_sha256_hex.clone();
            assert!(fence.at_head(&head));
        }
    }
}
