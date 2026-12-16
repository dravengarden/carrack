//! Fixed Phase 1 identity and audited mutation helpers.

use futures_util::StreamExt as _;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use worker::d1::{D1Database, D1PreparedStatement};
use worker::{Env, Request, Response, Result};

use crate::dataset_policy_support::{
    IDEMPOTENCY_TTL_MS, find_idempotency, json_response, replay_idempotency, sha256_hex,
    valid_idempotency_key, value_string, value_u64,
};

pub(crate) const CANARY_ID: &str = "canary-v2-google-001";
pub(crate) struct Buckets {
    pub(crate) staging: String,
    pub(crate) ciphertext: String,
}

impl Buckets {
    pub(crate) fn load(env: &Env) -> Result<Self> {
        Self::resolve(|k| env.var(k).ok().map(|v| v.to_string()))
            .ok_or_else(|| invalid("Missing or ambiguous V2 bucket configuration"))
    }

    fn resolve(get: impl Fn(&str) -> Option<String>) -> Option<Self> {
        use crate::cf_data_plane_attempts_routes::{
            ENV_V2_CIPHERTEXT_R2_BUCKET_NAME, ENV_V2_STAGING_R2_BUCKET,
            ENV_V2_STAGING_R2_BUCKET_NAME,
        };
        let primary = get(ENV_V2_STAGING_R2_BUCKET_NAME);
        let alias = get(ENV_V2_STAGING_R2_BUCKET);
        if primary.is_some() && alias.is_some() && primary != alias {
            return None;
        }
        let staging = primary.or(alias)?;
        let ciphertext = get(ENV_V2_CIPHERTEXT_R2_BUCKET_NAME)?;
        if staging == ciphertext
            || [&staging, &ciphertext]
                .iter()
                .any(|s| s.is_empty() || s.contains(char::is_whitespace))
        {
            return None;
        }
        Some(Self {
            staging,
            ciphertext,
        })
    }
}

#[test]
fn dedicated_buckets_require_distinct_explicit_names() {
    let lookup = |k: &str| match k {
        "CARRACK_V2_STAGING_R2_BUCKET" => Some("stage".to_owned()),
        "CARRACK_V2_CIPHERTEXT_R2_BUCKET_NAME" => Some("cipher".to_owned()),
        _ => None,
    };
    assert_eq!(Buckets::resolve(lookup).unwrap().staging, "stage");
    assert!(Buckets::resolve(|_| None).is_none());
    assert!(Buckets::resolve(|_| Some("same".into())).is_none());
    for invalid in ["", " ", "different"] {
        assert!(Buckets::resolve(|k| lookup(k).or_else(|| Some(invalid.into()))).is_none());
    }
}

pub(crate) const SINK_ID: &str = "gdrive-canary";
pub(crate) const ACCOUNT_ID: &str = "gdrive-acct-1";
pub(crate) const GRANT_ID: &str = "gdrive-grant-1";
pub(crate) const ENDPOINT: &str = "gdrive-canary-eg1";
pub(crate) const OBJECT_PREFIX: &str = "carrack-v2-canary-";
pub(crate) const DAY_MS: u64 = 86_400_000;

pub(crate) fn enabled(env: &Env, dataset: &str) -> bool {
    dataset == CANARY_ID
        && env
            .var("CARRACK_V2_CANARY_DATASET_ID")
            .is_ok_and(|v| v.to_string() == CANARY_ID)
}

pub(crate) fn development(env: &Env) -> bool {
    env.var("CARRACK_ENVIRONMENT")
        .is_ok_and(|v| v.to_string() == "development")
}

pub(crate) fn digest(v: &str) -> bool {
    v.len() == 64
        && v.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn invalid(message: &str) -> worker::Error {
    worker::Error::RustError(message.to_owned())
}

pub(crate) struct Mutation {
    scope: String,
    key: String,
    hash: String,
}

impl Mutation {
    pub(crate) async fn read<T: DeserializeOwned + Serialize>(
        request: &mut Request,
        scope: &str,
        max_bytes: usize,
    ) -> Result<std::result::Result<(Self, T), Response>> {
        let content_type = request.headers().get("content-type")?;
        if content_type
            .as_deref()
            .and_then(|v| v.split(';').next())
            .map(str::trim)
            != Some("application/json")
        {
            return Ok(Err(crate::http::error_response(
                "unsupported_media_type",
                "Content-Type must be application/json",
                415,
            )?));
        }
        let key = request.headers().get("idempotency-key")?;
        let Some(key) = key.filter(|k| valid_idempotency_key(k)) else {
            return Ok(Err(crate::http::error_response(
                "invalid_idempotency_key",
                "A 16-128 character Idempotency-Key is required",
                400,
            )?));
        };
        let Ok(mut stream) = request.stream() else {
            return Ok(Err(crate::http::error_response(
                "invalid_body",
                "Request body stream unavailable",
                400,
            )?));
        };
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            let Ok(chunk) = chunk else {
                return Ok(Err(crate::http::error_response(
                    "invalid_body",
                    "Failed reading request body",
                    400,
                )?));
            };
            if bytes.len().saturating_add(chunk.len()) > max_bytes {
                return Ok(Err(crate::http::error_response(
                    "request_too_large",
                    "Phase 1 request exceeds bound",
                    413,
                )?));
            }
            bytes.extend_from_slice(&chunk);
        }
        let Ok(body) = serde_json::from_slice::<T>(&bytes) else {
            return Ok(Err(crate::http::error_response(
                "invalid_v2_phase1_request",
                "Invalid closed Phase 1 request",
                400,
            )?));
        };
        let hash = sha256_hex(serde_json::to_vec(&body)?);
        Ok(Ok((
            Self {
                scope: scope.to_owned(),
                key,
                hash,
            },
            body,
        )))
    }

    pub(crate) fn request_hash(&self) -> &str {
        &self.hash
    }

    pub(crate) fn identity(&self) -> String {
        sha256_hex(format!("{}\0{}", self.scope, self.key))
    }

    pub(crate) async fn replay(&self, db: &D1Database) -> Result<Option<Response>> {
        find_idempotency(db, &self.scope, &self.key)
            .await?
            .map(|row| replay_idempotency(&row, &self.hash))
            .transpose()
    }

    pub(crate) fn finish(
        &self,
        db: &D1Database,
        action: &str,
        resource: &str,
        reason: &str,
        now: u64,
        response: &Value,
    ) -> Result<[D1PreparedStatement; 2]> {
        let audit = db.prepare(
            "INSERT INTO audit_events (audit_event_id,actor,action,resource_kind,resource_id,detail_json,created_at_ms)
             VALUES (?1,'control-api-token',?2,'v2_phase1',?3,?4,?5)"
        ).bind(&[value_string(&format!("audit_v2_{}", self.identity())),
            value_string(action),value_string(resource),
            value_string(&serde_json::to_string(&json!({"audit_reason":reason,"disposition":response}))?),
            value_u64(now)?])?;
        let idem = db.prepare(
            "INSERT INTO idempotency_records(scope,idempotency_key,request_sha256_hex,response_status,response_json,created_at_ms,expires_at_ms)
             VALUES (?1,?2,?3,200,?4,?5,?6)"
        ).bind(&[value_string(&self.scope),value_string(&self.key),value_string(&self.hash),
            value_string(&serde_json::to_string(response)?),value_u64(now)?,
            value_u64(now.saturating_add(IDEMPOTENCY_TTL_MS))?])?;
        Ok([audit, idem])
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "atomic mutations include explicit audit identity and response"
    )]
    pub(crate) async fn complete(
        &self,
        db: &D1Database,
        mut writes: Vec<D1PreparedStatement>,
        action: &str,
        resource: &str,
        reason: &str,
        now: u64,
        response: &Value,
    ) -> Result<Response> {
        writes.extend(self.finish(db, action, resource, reason, now, response)?);
        match crate::d1_compat::batch_changes(db, writes).await {
            Ok(_) => json_response(response, 200),
            Err(error) => {
                if let Some(replay) = self.replay(db).await? {
                    return Ok(replay);
                }
                worker::console_error!("Phase 1 mutation {} failed: {}", action, error);
                crate::http::error_response(
                    "v2_phase1_conflict",
                    "The exact live Phase 1 state did not permit this mutation",
                    409,
                )
            }
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct Presence {
    #[serde(rename = "allowed")]
    _allowed: u64,
}

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct ObjectPlanRow {
    pub ordinal: String,
    pub role: String,
    pub plaintext_sha256_hex: String,
    pub plaintext_bytes: u64,
    pub ciphertext_bytes: u64,
    pub wire_version: u16,
    pub frozen_manifest_sha256_hex: String,
    pub member_range_digest_hex: Option<String>,
    pub frame_manifest_digest_hex: String,
    pub plan_binding_digest_hex: String,
}

pub(crate) async fn object_plan(
    db: &D1Database,
    dataset: &str,
    generation: u64,
    ordinal: &str,
) -> Result<Option<ObjectPlanRow>> {
    db.prepare("SELECT ordinal,role,plaintext_sha256_hex,plaintext_bytes,ciphertext_bytes,wire_version,
        frozen_manifest_sha256_hex,member_range_digest_hex,frame_manifest_digest_hex,plan_binding_digest_hex
        FROM v2_generation_object_plan WHERE dataset_id=?1 AND generation_seq=?2 AND ordinal=?3")
        .bind(&[value_string(dataset),value_u64(generation)?,value_string(ordinal)])?.first(None).await
}

pub(crate) fn random_operation_id(prefix: &str) -> Result<String> {
    let mut v = [0u8; 16];
    getrandom::getrandom(&mut v).map_err(|_| invalid("Phase 1 operation identity unavailable"))?;
    Ok(format!("{prefix}:{}", hex::encode(v)))
}

/// Phase 2 uses independent operation identities and durable audit dispositions.
/// In particular, the expiry of the ordinary HTTP idempotency cache must not
/// permit a second admission or terminal disposition.
#[allow(
    dead_code,
    reason = "P2-11 wires shadow handlers; P2-08 uses internal operations"
)]
pub(crate) mod shadow {
    use super::*;
    use crate::dataset_policy_support::valid_audit_reason;
    use carrack_backup_pack::recovery_v2::{MAX_D1_SAFE_INTEGER, canonical_json_bytes};

    pub(crate) const ACTOR: &str = "control-api-token";
    pub(crate) const MAX_MEMBERS: usize = 4096;
    pub(crate) const MAX_PAGE: usize = 256;
    pub(crate) const MAX_BASELINE_PAIRS: u64 = 262_144;

    pub(crate) fn admission_enabled(env: &Env) -> bool {
        env.var("CARRACK_V2_SHADOW_ADMISSION_ENABLED")
            .is_ok_and(|v| v.to_string() == "true")
    }

    pub(crate) fn repair_enabled(env: &Env) -> bool {
        let setting = env.var("CARRACK_V2_SHADOW_REPAIR_ENABLED").ok();
        repair_switch(setting.as_ref().map(ToString::to_string).as_deref())
    }

    fn repair_switch(setting: Option<&str>) -> bool {
        setting == Some("true")
    }

    pub(crate) fn safe_id(value: &str) -> bool {
        carrack_cf_data_plane::auth::valid_safe_id(value, 128)
    }

    pub(crate) fn exact_integer(value: u64) -> bool {
        value <= MAX_D1_SAFE_INTEGER
    }

    pub(crate) fn canonical<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>> {
        canonical_json_bytes(value).map_err(|_| invalid("Invalid canonical shadow document"))
    }

    pub(crate) fn canonical_digest<T: Serialize + ?Sized>(value: &T) -> Result<String> {
        Ok(sha256_hex(canonical(value)?))
    }

    pub(crate) fn require(condition: bool, message: &str) -> Result<()> {
        if condition {
            Ok(())
        } else {
            Err(invalid(message))
        }
    }

    pub(crate) fn valid_reason(reason: &str) -> Result<()> {
        require(valid_audit_reason(reason), "Invalid shadow audit reason")
    }

    pub(crate) async fn now(db: &D1Database) -> Result<u64> {
        db.prepare("SELECT CAST(round(unixepoch('now','subsec')*1000) AS INTEGER) AS now_ms")
            .first::<u64>(Some("now_ms"))
            .await?
            .ok_or_else(|| invalid("D1 live clock unavailable"))
    }

    #[derive(Clone, Debug)]
    pub(crate) struct Operation {
        id: String,
        request_digest: String,
        actor: &'static str,
    }

    #[derive(Deserialize)]
    struct Recorded {
        request_sha256_hex: String,
        disposition: Value,
    }

    impl Operation {
        /// A scope includes the operation kind and the exact resource. Callers
        /// must use the same operation key and typed input on every retry.
        pub(crate) fn new<T: Serialize>(scope: &str, key: &str, input: &T) -> Result<Self> {
            require(valid_idempotency_key(key), "Invalid shadow operation key")?;
            Ok(Self {
                id: sha256_hex(format!("v2:shadow:{scope}\0{key}")),
                request_digest: canonical_digest(input)?,
                actor: ACTOR,
            })
        }

        /// Called only by the separately authenticated policy-approval route.
        pub(crate) fn policy_approval(mut self) -> Self {
            self.actor = "dataset-policy-approval-token";
            self
        }

        pub(crate) fn id(&self) -> &str {
            &self.id
        }

        pub(crate) fn request_digest(&self) -> &str {
            &self.request_digest
        }

        pub(crate) async fn replay(&self, db: &D1Database) -> Result<Option<Value>> {
            let detail = db.prepare("SELECT detail_json FROM audit_events WHERE audit_event_id=?1 AND resource_kind='v2_shadow'")
                .bind(&[value_string(&format!("audit_shadow_{}",self.id))])?
                .first::<String>(Some("detail_json")).await?;
            detail
                .map(|detail| {
                    let row: Recorded = serde_json::from_str(&detail)?;
                    require(
                        row.request_sha256_hex == self.request_digest,
                        "Changed shadow operation replay",
                    )?;
                    Ok(row.disposition)
                })
                .transpose()
        }

        /// Use only after the exact primary CAS guard(s) have been placed in
        /// this batch. All statements must either have their intended effect
        /// or abort; a zero-row conditional write is not a successful CAS.
        #[expect(clippy::too_many_arguments, reason = "complete audited D1 mutation")]
        pub(crate) async fn complete(
            &self,
            db: &D1Database,
            mut writes: Vec<D1PreparedStatement>,
            action: &str,
            resource: &str,
            reason: &str,
            now_ms: u64,
            result: Value,
        ) -> Result<Value> {
            self.complete_checked(
                db,
                &mut writes,
                action,
                resource,
                reason,
                now_ms,
                result,
                None,
            )
            .await
        }

        /// The optional final row count check uses `SQLite` `changes()` in the
        /// audit insertion itself (BEFORE returning an acknowledged result).
        /// NOT NULL on actor aborts the D1 batch if the final CAS was stale.
        #[expect(clippy::too_many_arguments, reason = "complete audited D1 mutation")]
        pub(crate) async fn complete_checked(
            &self,
            db: &D1Database,
            writes: &mut Vec<D1PreparedStatement>,
            action: &str,
            resource: &str,
            reason: &str,
            now_ms: u64,
            result: Value,
            final_changes: Option<u64>,
        ) -> Result<Value> {
            valid_reason(reason)?;
            let data = json!({
                "request_sha256_hex":self.request_digest,
                "audit_reason":reason,
                "disposition":result
            });
            writes.push(db.prepare(
                "INSERT INTO audit_events(audit_event_id,actor,action,resource_kind,resource_id,detail_json,created_at_ms)
                 VALUES(?1,CASE WHEN ?6 IS NULL OR changes()=?6 THEN ?7 ELSE NULL END,
                    ?2,'v2_shadow',?3,?4,?5)"
            ).bind(&[value_string(&format!("audit_shadow_{}",self.id)),value_string(action),
                value_string(resource),value_string(&serde_json::to_string(&data)?),value_u64(now_ms)?,
                final_changes.map_or(Ok(worker::wasm_bindgen::JsValue::NULL),value_u64)?,value_string(self.actor)])?);
            let outcome = crate::d1_compat::batch_changes(db, std::mem::take(writes)).await;
            // Both duplicate requests and lost responses are resolved by the
            // durable record, not by consulting current mutable authority.
            if let Some(replay) = self.replay(db).await? {
                return Ok(replay);
            }
            outcome?;
            Err(invalid("Shadow mutation did not record a disposition"))
        }
    }

    /// Separate public route contract. Internal orchestration calls typed
    /// operations directly; it never synthesizes HTTP operator requests.
    pub(crate) async fn read<T: DeserializeOwned + Serialize>(
        request: &mut Request,
        max_bytes: usize,
    ) -> Result<std::result::Result<(String, T), Response>> {
        match Mutation::read::<T>(request, "v2:shadow", max_bytes).await? {
            Ok((mutation, input)) => Ok(Ok((mutation.key, input))),
            Err(response) => Ok(Err(response)),
        }
    }

    pub(crate) fn response(result: Result<Value>) -> Result<Response> {
        match result {
            Ok(value) => json_response(&value, 200),
            Err(error) => {
                // Do not return D1 statements, credentials or raw signed
                // documents in frontend diagnostics. The authority is held.
                worker::console_error!("Shadow authority mutation held: {}", error);
                crate::http::error_response(
                    "v2_shadow_conflict",
                    "Exact shadow authority did not permit the operation",
                    409,
                )
            }
        }
    }

    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct ReservationRef {
        pub(crate) enrollment_id: String,
        pub(crate) reservation_id: String,
        pub(crate) generation_seq: u64,
    }

    impl ReservationRef {
        pub(crate) fn valid(&self) -> bool {
            safe_id(&self.enrollment_id)
                && safe_id(&self.reservation_id)
                && self.generation_seq > 0
                && exact_integer(self.generation_seq)
        }
    }

    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct HeadRef {
        pub(crate) generation_seq: u64,
        pub(crate) reservation_id: Option<String>,
        pub(crate) checkpoint_sha256: String,
    }

    impl HeadRef {
        pub(crate) fn valid(&self) -> bool {
            exact_integer(self.generation_seq)
                && digest(&self.checkpoint_sha256)
                && if self.generation_seq == 0 {
                    self.reservation_id.is_none()
                        && self.checkpoint_sha256 == carrack_backup_pack::recovery_v2::ZERO_SHA256
                } else {
                    self.reservation_id.as_deref().is_some_and(safe_id)
                        && self.checkpoint_sha256 != carrack_backup_pack::recovery_v2::ZERO_SHA256
                }
        }
    }

    /// The affected proof can be older than the committed head. Its original
    /// window remains the same even when the affected proof is itself a repair.
    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct SupersessionTarget {
        pub(crate) incident_id: String,
        pub(crate) superseded_reservation_id: String,
        pub(crate) superseded_generation_seq: u64,
        pub(crate) affected_proof_id: String,
        pub(crate) original_window_reservation_id: String,
    }

    impl SupersessionTarget {
        pub(crate) fn valid(&self) -> bool {
            [
                &self.incident_id,
                &self.superseded_reservation_id,
                &self.affected_proof_id,
                &self.original_window_reservation_id,
            ]
            .into_iter()
            .all(|id| safe_id(id))
                && self.superseded_generation_seq > 0
                && exact_integer(self.superseded_generation_seq)
        }
    }

    pub(crate) fn valid_ordinal(ordinal: &str) -> bool {
        use carrack_backup_pack::recovery_v2::{ObjectRole, ordinal_index};
        let role = if ordinal.starts_with('D') {
            ObjectRole::Data
        } else {
            ObjectRole::Recovery
        };
        ordinal_index(ordinal, role).is_ok_and(|index| index < 24)
    }

    #[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct AttemptSlotRef {
        pub(crate) reservation: ReservationRef,
        pub(crate) ordinal: String,
        pub(crate) revision: u64,
    }

    impl AttemptSlotRef {
        pub(crate) fn valid(&self) -> bool {
            self.reservation.valid()
                && valid_ordinal(&self.ordinal)
                && self.revision > 0
                && exact_integer(self.revision)
        }

        pub(crate) fn next_revision(&self) -> Result<u64> {
            require(
                self.valid() && exact_integer(self.revision + 1),
                "Invalid replacement slot revision",
            )?;
            Ok(self.revision + 1)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn repair_environment_switch_is_literal_and_default_disabled() {
            for disabled in [None, Some("false"), Some("True"), Some("1"), Some(" true")] {
                assert!(!repair_switch(disabled));
            }
            assert!(repair_switch(Some("true")));
        }

        #[test]
        fn attempt_slot_revision_stays_positive_and_d1_exact() {
            let mut slot = AttemptSlotRef {
                reservation: ReservationRef {
                    enrollment_id: "enrollment".into(),
                    reservation_id: "reservation".into(),
                    generation_seq: 1,
                },
                ordinal: "D0".into(),
                revision: 1,
            };
            assert_eq!(slot.next_revision().unwrap(), 2);
            slot.revision = MAX_D1_SAFE_INTEGER;
            assert!(slot.next_revision().is_err());
            slot.revision = u64::MAX;
            assert!(slot.next_revision().is_err());
            slot.revision = 0;
            assert!(slot.next_revision().is_err());
        }

        #[test]
        fn operation_key_is_scoped_and_changed_payload_changes_digest_only() {
            let a =
                Operation::new("reserve:e1", "local-operation-123", &json!({"a":1,"b":2})).unwrap();
            let b =
                Operation::new("reserve:e1", "local-operation-123", &json!({"b":2,"a":1})).unwrap();
            let changed =
                Operation::new("reserve:e1", "local-operation-123", &json!({"a":2,"b":2})).unwrap();
            let other =
                Operation::new("reserve:e2", "local-operation-123", &json!({"a":1,"b":2})).unwrap();
            assert_eq!(a.id(), b.id());
            assert_eq!(a.request_digest(), b.request_digest());
            assert_eq!(a.id(), changed.id());
            assert_ne!(a.request_digest(), changed.request_digest());
            assert_ne!(a.id(), other.id());
        }
    }
}
